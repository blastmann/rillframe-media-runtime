"""Synthetic profile policy and exact configure changes; no build."""
from pathlib import Path
from unittest import TestCase, mock
import tempfile
import licence_profile as profile
import candidate_manifest as candidate


class LicenceProfileTests(TestCase):
    def env(self):
        return {"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime",
                "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/main",
                "GITHUB_WORKFLOW_REF":profile.CALLER,"GITHUB_RUN_ATTEMPT":"1",
                "GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"123","RILLFRAME_CANDIDATE_VERSION":"0.5.0"}

    def test_default_and_distinct_experimental_scope(self):
        env=self.env()
        self.assertEqual(profile.profile_identity(env),"gpl")
        default=candidate.identity(env)["runtime_artifact_name"]
        experimental={**env,"RILLFRAME_ANDROID_PROFILE":"lgpl"}
        self.assertEqual(profile.profile_identity(experimental),"lgpl")
        self.assertEqual(default,"rillframe-media-android-candidate-0.5.0-"+ "a"*40)
        self.assertEqual(candidate.identity(experimental)["runtime_artifact_name"],
                         "rillframe-media-android-candidate-lgpl-0.5.0-"+ "a"*40)
        for k,v in (("GITHUB_WORKFLOW_REF","blastmann/rillframe-media-runtime/.github/workflows/build-runtime-candidate.yml@refs/heads/main"),
                    ("GITHUB_REF","refs/heads/topic"),("GITHUB_RUN_ATTEMPT","2"),("RILLFRAME_CANDIDATE_VERSION",""),
                    ("RILLFRAME_ANDROID_PROFILE","LGPL")):
            with self.assertRaises(ValueError): profile.profile_identity({**experimental,k:v})

    def test_transform_matches_only_single_exact_original(self):
        name="ffmpeg.sh"
        _,_,old,new=profile.SCRIPTS[name]
        raw=b"preserved "+old+b" flags"
        changed=raw.replace(old,new)
        with mock.patch.dict(profile.SCRIPTS,{name:(profile.sha(raw),profile.sha(changed),old,new)}):
            self.assertEqual(profile.transform(name,raw),changed)
            for bad in (raw+b"!",changed,raw+old):
                with self.assertRaises(ValueError): profile.transform(name,bad)
        self.assertIn(b"--enable-version3",new)
        self.assertIn(b"--disable-gpl",new)
        self.assertIn(b"--disable-nonfree",new)

    def test_config_mandatory_flags_fail_closed(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            arch="arm64"
            for filename,flags in ((f"ffmpeg-{arch}.h",profile.FFMPEG_FLAGS),(f"ffmpeg-components-{arch}.h",profile.COMPONENT_FLAGS),(f"mpv-{arch}.h",profile.CURRENT_MPV_FLAGS)):
                (p/filename).write_text("".join(f"#define {k} {v}\n" for k,v in flags.items()),encoding="ascii")
            self.assertEqual(len(profile.config_receipt(p,arch)),3)
            f=p/f"ffmpeg-{arch}.h";raw=f.read_bytes()
            for bad in (raw.replace(b"CONFIG_GPL 0",b"CONFIG_GPL 1"),
                        raw.replace(b"CONFIG_MEDIACODEC 1",b"CONFIG_MEDIACODEC 0"),
                        raw+b"#define CONFIG_GPL 0\n"):
                f.write_bytes(bad)
                with self.assertRaises(ValueError): profile.config_receipt(p,arch)
            with self.assertRaises(ValueError): profile.config_receipt(p,"unknown")

    def test_final_actual_scoped_git_diff_must_match_retained(self):
        with tempfile.TemporaryDirectory() as temp:
            build=Path(temp)
            patch=build/"android-lgpl-applied.patch"
            patch.write_bytes(b"exact diff")
            with mock.patch.object(profile,"verify_provenance") as provenance, mock.patch.object(profile,"verify_jni_patch") as jni:
                with mock.patch.object(profile,"scoped_diff",return_value=b"exact diff") as read:
                    profile.verify_diff(build,build)
                    read.assert_called_once_with(build)
                    provenance.assert_called_once_with(build)
                    jni.assert_called_once_with(build,build)
                with mock.patch.object(profile,"scoped_diff",return_value=b"different diff"):
                    with self.assertRaises(ValueError): profile.verify_diff(build,build)
                patch.write_bytes(b"modified retained patch")
                with mock.patch.object(profile,"scoped_diff",return_value=b"exact diff"):
                    with self.assertRaises(ValueError): profile.verify_diff(build,build)

    def test_final_provenance_requires_pinned_head_and_exact_tracked_changes(self):
        head=(profile.PIN+"\n").encode()
        paths=("\n".join([*profile.JNI_PATCH_PATHS,"buildscripts/scripts/ffmpeg.sh","buildscripts/scripts/mpv.sh"])+"\n").encode("ascii")
        with mock.patch.object(profile,"git",side_effect=[head,paths]):
            profile.verify_provenance(Path("."))
        for rows in ([b"0"*40+b"\n",paths], [head,paths+b"unrelated.c\n"], [head,paths.splitlines()[0]+b"\n"]):
            with mock.patch.object(profile,"git",side_effect=rows):
                with self.assertRaises(ValueError): profile.verify_provenance(Path("."))

    def test_workflow_experiment_not_publish_or_default(self):
        root=Path(__file__).resolve().parents[1]
        main=(root/"docs/experiments/workflows/build-runtime-candidate.yml").read_text()
        android=(root/".github/workflows/android.yml").read_text()
        self.assertIn("options: [gpl, lgpl]",main)
        self.assertIn("default: gpl",main)
        self.assertIn("options: [gpl, lgpl]",android)
        self.assertIn("default: gpl",android)
        self.assertIn(' "$PLATFORM" == android ',main)
        self.assertEqual(main.count("publish_release: false"),2)
        self.assertIn("candidate-lgpl-$VERSION-$GITHUB_SHA",android)
        self.assertIn("candidate-$VERSION-$GITHUB_SHA",android)
        build=(root/"android/build.sh").read_text()
        self.assertLess(build.index("source_evidence.py finalize"),build.index("licence_profile.py apply"))
        self.assertLess(build.index("licence_profile.py verify-config"),build.index("ndk-build"))
        self.assertLess(build.index("licence_profile.py verify-final"),build.index("candidate_manifest.py out"))

    def test_current_three_file_jni_patch_provenance(self):
        paths=[b"app/src/main/jni/event.cpp",b"app/src/main/jni/globals.h",b"app/src/main/jni/main.cpp"]
        head=(profile.PIN+"\n").encode()
        post=b"\n".join(paths+[b"buildscripts/scripts/ffmpeg.sh",b"buildscripts/scripts/mpv.sh"])+b"\n"
        with mock.patch.object(profile,"git",side_effect=[head,post]):
            profile.verify_provenance(Path("."))
        for bad in (post.replace(paths[1]+b"\n",b""),post+b"unexpected.cpp\n"):
            with mock.patch.object(profile,"git",side_effect=[head,bad]):
                with self.assertRaises(ValueError):profile.verify_provenance(Path("."))

    def test_retained_current_jni_patch_checked_before_overlay(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp);raw=profile.JNI_PATCH_SOURCE.read_bytes()
            retained=p/"end-file-reason.patch";retained.write_bytes(raw+b"tamper")
            with mock.patch.object(profile,"git") as git:
                with self.assertRaises(ValueError):profile.verify_jni_patch(p,p)
                git.assert_not_called()

    def test_real_git_reverse_check_not_exact_postimage(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve();source=root/"source";source.mkdir();build=root/"build";build.mkdir()
            def git(*args):
                return subprocess.check_output(["git","-C",str(source),*args],stderr=subprocess.DEVNULL)
            git("init","-q");git("config","core.autocrlf","false")
            new={}
            for name in profile.JNI_PATCH_PATHS:
                p=source/name;p.parent.mkdir(parents=True,exist_ok=True)
                old=b"".join(f"line {i}\n".encode() for i in range(40));p.write_bytes(old);git("add",name)
                new[name]=old.replace(b"line 1\n",b"reviewed line 1\n")
            git("-c","user.name=Source test fixture","-c","user.email=fixture@example.invalid","commit","-qm","Synthetic exact source fixture")
            for name,data in new.items():(source/name).write_bytes(data)
            diff=git("diff","--binary","--no-ext-diff","--no-textconv","HEAD","--",*profile.JNI_PATCH_PATHS)
            expected=root/"declared.patch";expected.write_bytes(diff)
            (build/"end-file-reason.patch").write_bytes(diff);(build/"mpv-android-applied.patch").write_bytes(diff)
            pins={name:(len(data),profile.sha(data)) for name,data in new.items()}
            with mock.patch.object(profile,"JNI_PATCH_SOURCE",expected),mock.patch.object(profile,"JNI_PATCH_SHA",profile.sha(diff)),mock.patch.object(profile,"JNI_POSTIMAGES",pins):
                profile.verify_jni_patch(source,build)
                changed=source/profile.JNI_PATCH_PATHS[1]
                changed.write_bytes(new[profile.JNI_PATCH_PATHS[1]].replace(b"line 39\n",b"unreviewed edit\n"))
                # This is the exact old loophole: reverse-check still passes.
                git("apply","--reverse","--check",str((build/"end-file-reason.patch").resolve()))
                with self.assertRaisesRegex(ValueError,"current JNI postimage differs"):
                    profile.verify_jni_patch(source,build)
                changed.write_bytes(new[profile.JNI_PATCH_PATHS[1]])
                (build/"mpv-android-applied.patch").write_bytes(diff+b"tamper")
                with self.assertRaisesRegex(ValueError,"current retained JNI applied diff differs"):
                    profile.verify_jni_patch(source,build)

    def test_overlay_requires_exact_three_jni_paths_before_script_edits(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)
            head=(profile.PIN+"\n").encode();paths=("\n".join(profile.JNI_PATCH_PATHS)+"\n").encode()
            for wrong in (b"app/src/main/jni/event.cpp\n",paths+b"unrelated.cpp\n"):
                with mock.patch.object(profile,"git",side_effect=[head,wrong]),mock.patch.object(profile,"verify_jni_patch") as check:
                    with self.assertRaises(ValueError):profile.apply(p,p)
                    check.assert_not_called()
            with mock.patch.object(profile,"git",side_effect=[head,paths]),mock.patch.object(profile,"verify_jni_patch",side_effect=ValueError("stop before edits")) as check:
                with self.assertRaisesRegex(ValueError,"stop before edits"):profile.apply(p,p)
                check.assert_called_once_with(p,p)
