import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import relink_sdk as s
import fresh_whole_prefix as whole

class CleanSdk(unittest.TestCase):
    def test_actual_material_and_normalized_link_input_roles(self):
        roles={"relink-inputs/opaque_ffbuild_prefix/lib/libavutil.a":{"bytes":1,"sha256":"a"*64},
               "relink-inputs/direct_build/libmpv-2.dll.p/a.c.obj":{"bytes":2,"sha256":"b"*64}}
        material={"materials":[{"path":"/opt/ffbuild/lib/libavutil.a","domain":"opaque_ffbuild_prefix",**roles["relink-inputs/opaque_ffbuild_prefix/lib/libavutil.a"]},
            {"path":"/work/producer/work/mpv/build/libmpv-2.dll.p/a.c.obj","domain":"direct_build",**roles["relink-inputs/direct_build/libmpv-2.dll.p/a.c.obj"]},
            {"path":"/opt/ct-ng/lib/libgcc.a","domain":"cross_toolchain","bytes":3,"sha256":"c"*64}],"unresolved_paths":[{"path":"dll stuff"}]}
        inputs,mapped,tools=s.material_plan(material,{"members":roles})
        self.assertEqual(s.sdk_roles({"inputs":inputs}),mapped)
        cmd="x86_64-w64-mingw32-g++ -o libmpv-2.dll @args.rsp"
        raw="libmpv-2.dll.p/a.c.obj -isystem/opt/ffbuild/include -L/opt/ffbuild/lib /opt/ffbuild/lib/libavutil.a -Wl,-Map=/work/private/map -lgcc"
        tokens=s.flatten(cmd,{"args.rsp":raw})
        portable=s.portable_link(tokens,inputs)
        self.assertIn("inputs/build/libmpv-2.dll.p/a.c.obj",portable)
        self.assertIn("inputs/prefix/lib/libavutil.a",portable)
        self.assertIn("-Wl,-Map=clean-relink.map",portable)
        self.assertIn("-isysteminputs/prefix/include",portable)
        self.assertNotIn("/work",str(portable));self.assertNotIn("/opt/ffbuild",str(portable))
        for bad in (tokens+["/work/not-served/private.o"],tokens+["-Wl,--version-script=/private/script"],tokens+["-I/private"],tokens+["-isystem/private/include"],tokens+["-isystem/opt/ffbuild/other"],tokens+["-isystem","/opt/ffbuild/include"]):
            with self.assertRaises(ValueError):s.portable_link(bad,inputs)
        with self.assertRaisesRegex(ValueError,r"driver path-bearing flag \(sha256=[a-f0-9]{64}\)"):
            s.portable_link(tokens+["-isystem/private/include"],inputs)
        with self.assertRaises(ValueError):s.material_plan({**material,"unresolved_paths":[{"path":"unknown.o"}]},{"members":roles})
    def test_exact_served_and_generated_header_reconstruction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();original=root/"original";(original/"libavutil").mkdir(parents=True)
            served=root/"ffmpeg.tar.gz";source=b"source code";config=b"#define CONFIG 1\n"
            (original/"libavutil/version.c").write_bytes(source);(original/"config.h").write_bytes(config)
            with tarfile.open(served,"w:gz") as tar:
                item=tarfile.TarInfo("ffmpeg/libavutil/version.c");item.size=len(source);tar.addfile(item,io.BytesIO(source))
            review=root/"review";review.mkdir();export=root/"export";export.mkdir()
            sources,generated=s.stage_served_sources(original,served,["libavutil/version.c","config.h"],review,export)
            plan={"source_members":sources,"generated_members":generated,"served_ffmpeg_source_sha256":whole.file_identity(served)["sha256"]}
            clean=root/"clean";clean.mkdir()
            # Delete original source after capture: reconstruction can only read served archive/export.
            (original/"libavutil/version.c").unlink();(original/"config.h").unlink()
            ff=s.materialize_served_source(clean,export,served,plan)
            self.assertEqual((ff/"libavutil/version.c").read_bytes(),source)
            self.assertEqual((ff/"config.h").read_bytes(),config)
            (export/"generated/config.h").write_bytes(b"tampered")
            second=root/"second";second.mkdir()
            with self.assertRaises(ValueError):s.materialize_served_source(second,export,served,plan)
    def test_compile_capture_exact_make_dependency_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();ff=root/"ffmpeg";ff.mkdir();(ff/"libavutil").mkdir()
            command=("x86_64-w64-mingw32-gcc -I. -I./compat/stdbit -MMD -MP -MF libavutil/version.d "
                     "-MT libavutil/version.o -c -o libavutil/version.o libavutil/version.c\n").encode()
            deps=ff/"libavutil/version.d"
            deps.write_text("libavutil/version.o: libavutil/version.c config.h "+"\\\n"+
                            " libavutil/version.h libavutil/ffversion.h\nlibavutil/version.h:\n")
            with patch.object(s.subprocess,"check_output",return_value=command) as make:
                argv,required=s.compile_capture(ff,{})
                make.assert_called_once();self.assertIn("libavutil/version.c",argv)
                self.assertEqual(required,["config.h","libavutil/ffversion.h","libavutil/version.c","libavutil/version.h"])
            deps.write_text("libavutil/version.o: libavutil/version.c ../external.h\n")
            with patch.object(s.subprocess,"check_output",return_value=command):
                with self.assertRaisesRegex(ValueError,"dependency outside served"):
                    s.compile_capture(ff,{})
            with patch.object(s.subprocess,"check_output",return_value=command+command):
                with self.assertRaisesRegex(ValueError,"not uniquely observed"):
                    s.compile_capture(ff,{})

    def test_compile_flags_and_clean_map_reject_fallback(self):
        argv=["x86_64-w64-mingw32-gcc","-isystem","/opt/ffbuild/include","-I.","-c","libavutil/version.c","-o","libavutil/version.o"]
        self.assertIn("../inputs/prefix/include",s.portable_compile(argv))
        historic=["-I/opt/ffbuild/lib/pkgconfig/../../include","-I/opt/ffbuild/lib/pkgconfig/../../include/vpl"]
        portable=s.portable_compile(argv+historic)
        self.assertIn("-I../inputs/prefix/include",portable)
        self.assertIn("-I../inputs/prefix/include/vpl",portable)
        for extra in ("-I/opt/ffbuild/lib/pkgconfig/../../private","-I/opt/ffbuild/lib/../include","-I/opt/ffbuild/lib/pkgconfig/../../../outside"):
            with self.assertRaises(ValueError):s.portable_compile(argv+[extra])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();prefix=root/"prefix";(prefix/"lib/pkgconfig").mkdir(parents=True);(prefix/"include/vpl").mkdir(parents=True)
            aliases={"-I"+str(prefix)+"/lib/pkgconfig/../../include":"include","-I"+str(prefix)+"/lib/pkgconfig/../../include/vpl":"include/vpl"}
            with patch.object(s,"PREFIX",str(prefix)),patch.object(s,"COMPILE_ALIAS_FLAGS",aliases):
                s.verify_compile_aliases(list(aliases))
                (prefix/"include/vpl").rmdir()
                with self.assertRaises((ValueError,FileNotFoundError)):s.verify_compile_aliases(list(aliases))
        self.assertIn("libavutil/version.c",s.portable_compile([x.replace("libavutil/","./libavutil/") for x in argv]))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();clean=root/"clean";archive=clean/"inputs/prefix/lib/libavutil.a";archive.parent.mkdir(parents=True);archive.write_bytes(b"modified")
            tool=root/"tool";tool.mkdir();sys=tool/"gcc.a";sys.write_bytes(b"system")
            (clean/"clean-relink.map").write_bytes(b"fixture")
            plan={"inputs":{"inputs/prefix/lib/libavutil.a":{"bytes":8,"sha256":"a"*64}},"toolchain":{"gcc.a":whole.file_identity(sys)}}
            modified=whole.file_identity(archive)
            with patch.object(s,"TOOL",str(tool)),patch("link_evidence.parse_map",return_value=([(str(archive),"version.o")],[str(sys)])):
                self.assertEqual(s.validate_clean_map(clean,plan,modified),2)
            with patch.object(s,"TOOL",str(tool)),patch("link_evidence.parse_map",return_value=([(str(archive),"version.o")],[str(root/"outside.o")])):
                with self.assertRaises(ValueError):s.validate_clean_map(clean,plan,modified)

if __name__=="__main__":unittest.main()
