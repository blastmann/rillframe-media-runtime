import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
import unittest
from unittest.mock import patch

import direct_media_offline_adapter as d
import direct_media_profile as profile


class OfflineAdapter(unittest.TestCase):
    def test_exact_one_seam_refuses_drift(self):
        self.assertEqual(d.replace_one(b"a\nb\n",b"b\n",b"c\n"),b"a\nc\n")
        for raw in (b"a\n",b"b\nb\n"):
            with self.assertRaises(ValueError):d.replace_one(raw,b"b\n",b"c\n")
        with self.assertRaises(ValueError):d.checksum_line("a"*64,"bad;command")

    @unittest.skipUnless(os.name=="posix","requires native Bash, never WSL")
    def test_error_trap_preserves_bash_exit_semantics(self):
        base=b"set -euo pipefail\n"
        for body in (b"false\nprintf unreachable\n",b"false | true\nprintf unreachable\n",
                     b"f() { false; }; f\nprintf unreachable\n",b"if false; then false; fi\nprintf ok\n"):
            normal=subprocess.run(["/bin/bash"],input=base+body,capture_output=True)
            traced=subprocess.run(["/bin/bash"],input=base+d.bash_error_trap("mingw")+body,capture_output=True)
            self.assertEqual((normal.returncode,normal.stdout),(traced.returncode,traced.stdout))
            lines=traced.stderr.splitlines()
            self.assertTrue(all(re.fullmatch(rb"RF_WHOLE_RUNTIME_ERR mingw [1-9][0-9]{0,4} [1-9][0-9]{0,2}",line) for line in lines))
            if body.startswith(b"false"):self.assertEqual(len(lines),1)
            if not normal.returncode:self.assertFalse(lines)

    def test_common_and_nested_cargo(self):
        common=b'    git clone --depth=1 https://github.com/afishhh/subrandr.git\n    cargo xtask install --prefix "$@"\n'
        self.assertEqual(d.transform_common(common),b'    cargo run --locked --offline --package xtask -- install --prefix "$@"\n')
        self.assertEqual(d.transform_rustc(b'        .arg("rustc")\n'),b'        .arg("rustc")\n        .arg("--locked")\n        .arg("--offline")\n')
        self.assertIn(b'directory = "/work/cargo-vendor"',d.CARGO_CONFIG)
        self.assertIn(b'offline = true',d.CARGO_CONFIG)

    def test_mingw_fixed_acquisitions_are_removed(self):
        # Synthetic small seam fixture, not the complete upstream script.
        raw=(b'set -euo pipefail\n'
             b'gitclone="git clone --depth=1 --recursive --shallow-submodules"\n'
             b'$gitclone https://github.com/FFmpeg/FFmpeg.git ffmpeg\n'
             b'$gitclone -b v2.1 https://github.com/LuaJIT/LuaJIT.git\n'
             b'$gitclone https://github.com/saitoha/libsixel.git\n'
             b'$gitclone https://github.com/libarchive/libarchive.git\n'
             b'$gitclone -b v0.0.8 https://gitlab.freedesktop.org/uchardet/uchardet.git\n'
             b'windows_rs_ver=73\n'
             b'wget -q "https://github.com/microsoft/cppwinrt/archive/${cppwinrt_ver}.tar.gz" \\\n'
             b'     -O "cppwinrt-$cppwinrt_ver.tar.gz"\n'
             b'tar -xzf "cppwinrt-$cppwinrt_ver.tar.gz"\n'
             b'git clone --depth=1 --filter=blob:none --sparse -b "$windows_rs_ver" \\\n'
             b'    https://github.com/microsoft/windows-rs.git\n'
             b'git -C windows-rs sparse-checkout set crates/libs/bindgen/default\n'
             b'          -DCPPWINRT_BUILD_VERSION="$cppwinrt_ver" ..\n'
             b'mkdir -p subprojects\nmeson wrap install mujs\nmeson subprojects download\n'
             b'meson setup build "${mpv_args[@]}"\n')
        actual=d.transform_mingw(raw)
        for old in (b'git clone',b'gitclone',b'wget',b'tar -xzf',b'meson wrap install',b'meson subprojects download'):
            self.assertNotIn(old,actual)
        self.assertIn(b'-DEXTERNAL_WINMD_INCLUDE_DIR=/work/producer/work/mpv/winmd/src',actual)
        self.assertIn(b'winmd/src/winmd_reader.h',actual)
        self.assertIn(b'cppwinrt-2.0.250303.1/CMakeLists.txt',actual)
        self.assertIn(b'--wrap-mode=nodownload',actual)
        self.assertIn(d.bash_error_trap("mingw"),actual)
        for n,_,_,digest in profile.WRAP_ASSETS:
            self.assertIn(n.encode(),actual);self.assertIn(digest.encode(),actual)
        self.assertIn(profile.CPP_ARCHIVE[3].encode(),actual)
        with self.assertRaises(ValueError):d.transform_mingw(raw.replace(b'windows_rs_ver=73',b'windows_rs_ver=74'))

    def test_current_tracked_producer_retains_candidate_evidence(self):
        # Real current producer recipe; upstream derived-script bytes are
        # synthetic here to avoid acquiring third-party material in unit tests.
        raw = (Path(__file__).resolve().parent.parent / "docs/experiments/workflows/build.sh").read_bytes()
        profile.verify_small(d.PRODUCER, raw)
        self.assertEqual(len(raw), 5543)
        self.assertEqual(d.sha(raw), "b4e20d2fbc7b4fd16657f96310d70439aefcaaaa545c01f66052df5f5e770987")
        original = {r: b"original fixture\n" for r in (d.MINGW,d.COMMON,d.RUSTC,d.VULKAN)}
        derived = {r: b"derived fixture\n" for r in (d.MINGW,d.COMMON,d.RUSTC)}
        actual = d.transform_producer(raw, original, derived)
        self.assertIn(b"cp docs/experiments/workflows/{build.sh,windows.yml} windows/link_evidence.py windows/archive_evidence.py windows/candidate_manifest.py out/build/",actual)
        self.assertNotIn(b"cp build.sh .github/workflows/windows.yml",actual)
        self.assertIn(b"verify_staged_source mpv", actual)
        self.assertIn(b"verify_staged_source winmd https://github.com/microsoft/winmd.git 0f1eae3bfa63fa2ba3c2912cbfe72a01db94cc5a", actual)
        self.assertLess(actual.index(b"verify_staged_source winmd "),actual.index(b"LC_ALL=C ./ci/build-mingw64-full.sh"))
        self.assertNotIn(b"git -C \"$dir\" fetch", actual)
        self.assertIn(b'export CARGO_NET_OFFLINE=true',actual)
        self.assertIn(b'cp "$root/windows/link_material_preservation.py" "$root/out/build/"',actual)
        positions = [actual.index(x) for x in (
            b'meson test -C build --print-errorlogs',
            b'link_evidence.py" verify-pointer',
            b'link_material_preservation.py" "$root/out" "$root/review-evidence" "$PWD/build" "$FFBUILD_PREFIX"',
            b'candidate_manifest.py" "$root/out" "$root/review-evidence"',
            b'sha256sum -c SHA256SUMS',
        )]
        self.assertEqual(positions, sorted(positions))
        from whole_direct_runtime import RUNTIME_STAGES
        markers=[b"RF_WHOLE_RUNTIME_STAGE "+label.encode("ascii")+b"'" for label in RUNTIME_STAGES]
        self.assertTrue(all(actual.count(marker)==1 for marker in markers))
        self.assertEqual([actual.index(marker) for marker in markers],sorted(actual.index(marker) for marker in markers))
        self.assertIn(d.bash_error_trap("producer"),actual)
        self.assertTrue(actual.endswith(b"printf '%s\\n' 'RF_WHOLE_RUNTIME_STAGE complete'\n"))
        old = raw.replace(b'    cp "$root/windows/link_material_preservation.py" "$root/out/build/"\n'
                          b'    python3 -B "$root/windows/link_material_preservation.py" "$root/out" "$root/review-evidence" "$PWD/build" "$FFBUILD_PREFIX"\n',b'')
        # This is the exact predecessor, not arbitrary malformed input.
        self.assertEqual(len(old),5343)
        self.assertEqual(d.sha(old),"6110e53e546027a4d86ac9e6d733eb50e8600de3cca72a825f21087a28ecb268")
        with self.assertRaises(ValueError):profile.verify_small(d.PRODUCER,old)
        with self.assertRaises(ValueError):d.transform_producer(old,original,derived)

    def test_archived_workflows_preserve_exact_bytes_and_active_set(self):
        root=Path(__file__).resolve().parent.parent
        active={p.name for p in (root/".github/workflows").glob("*.yml")}
        self.assertEqual(active,{"android.yml","windows-whole-fresh-prefix.yml","promote-runtime.yml"})
        archive=root/"docs/experiments/workflows"
        rows=dict(line.split("  ",1)[::-1] for line in (archive/"SHA256SUMS").read_text().splitlines())
        self.assertEqual(len(rows),18)
        self.assertEqual(set(rows),{p.name for p in archive.glob("*.yml")}|{"build.sh"})
        self.assertFalse(active & set(rows))
        for name,expected in rows.items():
            self.assertEqual(d.sha((archive/name).read_bytes()),expected)
        self.assertEqual(d.sha((archive/"build.sh").read_bytes()),"b4e20d2fbc7b4fd16657f96310d70439aefcaaaa545c01f66052df5f5e770987")
        package=(root/"windows/consumer_package.py").read_text()
        for name in ("build.sh","windows.yml"):
            self.assertIn("sources/producer/docs/experiments/workflows/"+name,package)
        local=(root/"build.sh").read_text()
        self.assertIn("cp build.sh docs/experiments/workflows/windows.yml",local)

    def test_exact_handoff_is_not_a_build_authorization(self):
        h=d.material_handoff_contract()
        self.assertEqual(h["schema"],"direct-media-retained-handoff-required-v2")
        self.assertEqual(h["same_run_partition_receipt_schema_required"],"direct-media-material-review-v2")
        self.assertEqual(h["retained_handoff_schema_required"],"direct-media-retained-v2")
        self.assertEqual(h["required_vendor_inventory_policy"],"fixed-lock-ordinal-inventory-v2")
        self.assertEqual(h["required_vendor_chunk_ranges"],[[1,128],[129,192],[193,224],[225,255]])
        self.assertEqual(tuple(h["source_partition_names"]),profile.PARTITIONS)
        self.assertEqual(len(h["required_git_worktrees"]),9)
        self.assertIn({"path":"/work/producer/work/mpv/winmd","commit":profile.WINMD.commit,
                       "tree":profile.WINMD.tree,"authentic_index_required":True},h["required_git_worktrees"])
        self.assertEqual(h["required_vendor_registry_count"],255)
        self.assertTrue(h["metadata_only_review_is_insufficient"])
        self.assertFalse(h["actual_retained_material_verified"])
        self.assertFalse(h["source_complete"])
        self.assertFalse(h["release_authorized"])

    def test_derive_gates_before_transformation(self):
        with self.assertRaises(ValueError):d.derive({})
        inputs={p:b"fixture" for p in d.INPUTS}
        with self.assertRaises(ValueError):d.derive(inputs)
        with patch.object(profile,"verify_small"):
            with self.assertRaises(ValueError):d.derive(inputs)  # command_context exact bytes
        with self.assertRaises(ValueError):d.derive(dict(inputs,unexpected=b"x"))

    def test_receipt_and_patch_deterministic_synthetic(self):
        inputs={p:b"fixture\n" for p in d.INPUTS}
        context=b'.arg("metadata")\n            .arg("--locked")\n            .arg("--offline")'+b" "*(5682-65)
        # construct exact-length synthetic metadata source, bind digest only in test
        context=context[:5682].ljust(5682,b" ");inputs[d.COMMAND_CONTEXT]=context
        with patch.object(profile,"verify_small"),patch.object(d,"COMMAND_CONTEXT_SHA",hashlib.sha256(context).hexdigest()), \
             patch.object(d,"transform_mingw",return_value=b"mingw\n"),patch.object(d,"transform_common",return_value=b"common\n"), \
             patch.object(d,"transform_rustc",return_value=b"rustc\n"),patch.object(d,"transform_producer",return_value=b"producer\n"):
            out,receipt=d.derive(inputs)
            self.assertEqual((out,receipt),d.derive(inputs))
        self.assertEqual(receipt["schema"],"direct-media-offline-adapter-v2")
        self.assertEqual(receipt["required_handoff"],d.material_handoff_contract())
        self.assertEqual(json.loads(out["adapter-receipt.json"]),receipt)
        self.assertEqual(hashlib.sha256(out["adapter-receipt.json"]).hexdigest(),"9396ba5620e86f532f7c7d510b69a3b8857f29c640ff7ab82e73f9b9db7069d7")
        self.assertNotIn(b"direct-media-material-review-v1",out["adapter-receipt.json"])
        self.assertEqual(receipt["forward_patch_sha256"],hashlib.sha256(out["forward-offline.patch"]).hexdigest())
        self.assertEqual(receipt["vulkan_patch_sha256"],hashlib.sha256(inputs[d.VULKAN]).hexdigest())
        for field in ("actual_retained_material_verified","network_isolation_verified","build_executed","linked_runtime_verified","source_correspondence_verified","source_complete","notice_policy_approved","relink_verified","release_authorized"):
            self.assertIs(receipt[field],False)


if __name__=="__main__":unittest.main()
