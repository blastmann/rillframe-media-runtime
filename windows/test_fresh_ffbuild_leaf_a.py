import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import tarfile
import zipfile
import fresh_ffbuild_leaf_a_guest as guest
import fresh_ffbuild_leaf_a_component as component
import fresh_ffbuild_leaf_a_aggregate as aggregate
import fresh_ffbuild_prefix_bundle as prefix
import fresh_ffbuild_zlib_prefix_guest as mask
import fresh_ffbuild_source_stage as stage
import zlib_proof_boundary as boundary

def ident():
    return {"producer_revision":"a"*40,"producer_ref":stage.PRODUCER_REF,"candidate_version":"0.2.6","run_id":42,"run_attempt":1,
            "source_stage_artifact_name":"rillframe-media-windows-source-stage-0.2.6-"+"a"*40}

def pin():
    return {"id":99,"digest":"b"*64,"manifest_sha256":"c"*64,"name":ident()["source_stage_artifact_name"]}

def pc(name):
    fields={
        "libbrotlicommon":{"Name":"libbrotlicommon","URL":"https://github.com/google/brotli","Description":"Brotli common dictionary library","Version":"1.2.0","Libs":"-L${libdir} -lbrotlicommon -lm","Cflags":"-I${includedir}"},
        "libbrotlidec":{"Name":"libbrotlidec","URL":"https://github.com/google/brotli","Description":"Brotli decoder library","Version":"1.2.0","Libs":"-L${libdir} -lbrotlidec","Requires.private":"libbrotlicommon >= 1.2.0","Cflags":"-I${includedir}"},
        "libbrotlienc":{"Name":"libbrotlienc","URL":"https://github.com/google/brotli","Description":"Brotli encoder library","Version":"1.2.0","Libs":"-L${libdir} -lbrotlienc","Requires.private":"libbrotlicommon >= 1.2.0","Cflags":"-I${includedir}"},
        "libzstd":{"Name":"zstd","Description":"fast lossless compression algorithm library","URL":"https://facebook.github.io/zstd/","Version":"1.6.0","License":"BSD-3-Clause OR GPL-2.0-only","Libs":"-L${libdir} -lzstd","Libs.private":"-lpthread","Cflags":"-I${includedir}"},
        "fribidi":{"Name":"GNU FriBidi","Description":"Unicode Bidirectional Algorithm Library","Version":"1.0.18","Libs":"-L${libdir} -lfribidi","Cflags":"-DFRIBIDI_LIB_STATIC -I${includedir}/fribidi -DFRIBIDI_LIB_STATIC"},
        "libunibreak":{"Name":"libunibreak","Description":"Library to implement Unicode algorithms for line and word breaking","Version":"8.0.1","Libs":"-L${libdir} -lunibreak","Cflags":"-I${includedir}"},
    }[name]
    base="prefix=/opt/ffbuild\nexec_prefix=${prefix}\nlibdir=${prefix}/lib\nincludedir=${prefix}/include\n"
    return (base+"".join(k+": "+v+"\n" for k,v in fields.items())).encode()

def zip_bytes(files):
    f=io.BytesIO()
    with zipfile.ZipFile(f,"w") as z:
        for n,b in files.items():z.writestr(n,b)
    return f.getvalue()

def minimal_boundary(name):
    return {"schema":"zlib-container-boundary-v2","container_id":"d"*64,"image_config":component.host.CONFIG,
            "nonroot_user":"1001:1001","network_mode":"none","readonly_root":True,"privileged":False,"cap_drop":["ALL"],
            "no_new_privileges":True,"log_driver":"none","memory_bytes":2*1024**3,"nano_cpus":2_000_000_000,"pids_limit":128,
            "tmpfs":boundary.TMPFS,"bind_targets_readonly_rprivate":["/evidence","/opt/ffbuild","/runner","/stage"],
            "writable_host_bind_count":0,"expected_stage_manifest_sha256":pin()["manifest_sha256"],"component_profile":name}

class LeafFixtures(unittest.TestCase):
    def test_fribidi_recipe_detail_is_fixed_nonreproducing(self):
        import json
        stderr=b"+ mkdir build\n+ cd build\n+ meson /private/secret-token\n+ rf_recipe_status=1\nRF_FRIBIDI_RECIPE_EXIT 1\n+ exit 1\n"
        stdout=b"/private/path: ERROR: Unknown options: secret-token\n"
        detail=guest.fribidi_failure_detail(stdout,stderr)
        self.assertEqual(detail,{"step":"meson_setup","recipe_exit_code":1,"observed_hint":"meson_unknown_option"})
        self.assertNotIn("secret",json.dumps(detail));self.assertNotIn("private",json.dumps(detail))
        for trace,step in ((b"+ ninja -j2\n","ninja_compile"),(b"+ ninja install\n","ninja_install"),(b"+ sed -i /private/token\n","pkgconfig_edit")):
            self.assertEqual(guest.fribidi_failure_detail(b"",stderr+trace)["step"],step)
        self.assertIsNone(guest.fribidi_failure_detail(b"",stderr+b"RF_FRIBIDI_RECIPE_EXIT 1\n")["recipe_exit_code"])
        self.assertIsNone(guest.fribidi_failure_detail(b"",b"RF_FRIBIDI_RECIPE_EXIT 256\n")["recipe_exit_code"])
        self.assertEqual(guest.fribidi_failure_detail(b"Permission denied\nNo space left on device",stderr)["observed_hint"],"multiple")
        for name in ("brotli","zstd","libunibreak"):
            self.assertEqual(guest.recipe_shell(name),'source "$1"; ffbuild_dockerbuild')
        self.assertTrue(guest.recipe_shell("fribidi").endswith('source "$1"; ffbuild_dockerbuild'))

    def test_host_sanitized_detail_rejects_untyped_and_other_component(self):
        import json
        detail={"step":"meson_setup","recipe_exit_code":1,"observed_hint":"meson_unknown_option"}
        prefix=b"RF_FRESH_LEAF_A_PHASE original_recipe\n";suffix=b"RF_FRESH_LEAF_A_REFUSED original_recipe bounded_command_failed\n";marker=guest.FRIBIDI_DETAIL_MARK
        encode=lambda item:guest.canonical(item)
        actual=component.failure_observation(prefix+marker+encode(detail)+suffix,"fribidi",1)
        self.assertEqual(actual["schema"],"fresh-leaf-a-component-failure-v3");self.assertEqual(actual["fribidi_detail"],detail);self.assertFalse(actual["release_authorized"])
        for bad in (dict(detail,step="/private/token"),dict(detail,recipe_exit_code=True),dict(detail,observed_hint="raw secret"),dict(detail,extra="secret")):
            obs=component.failure_observation(prefix+marker+encode(bad)+suffix,"fribidi",1)
            self.assertIsNone(obs["fribidi_detail"]);self.assertNotIn("secret",json.dumps(obs));self.assertNotIn("private",json.dumps(obs))
        for raw,name in ((prefix+marker+encode(detail)+suffix,"zstd"),(prefix+marker+encode(detail)+marker+encode(detail)+suffix,"fribidi"),(prefix+marker+b"malformed\n"+suffix,"fribidi")):
            obs=component.failure_observation(raw,name,1);self.assertIsNone(obs["fribidi_detail"]);self.assertEqual(obs["phase"],"original_recipe")

    def test_fribidi_only_default_off_no_upload_or_aggregate(self):
        base=Path(__file__).parent.parent/"docs/experiments/workflows"
        caller=(base/"fresh-ffbuild-leaf-a-proof.yml").read_text();workflow=(base/"fresh-ffbuild-leaf-a.yml").read_text()
        self.assertIn("fribidi_diagnostic:\n        description:",caller)
        self.assertIn('"$ENABLED" == true && "$FRIBIDI_DIAGNOSTIC" == false',caller)
        self.assertIn('"$ENABLED" == false && "$FRIBIDI_DIAGNOSTIC" == true',caller)
        self.assertIn("fribidi_diagnostic: ${{ inputs.fribidi_diagnostic }}",caller)
        self.assertIn('''fromJSON(inputs.fribidi_diagnostic && '["fribidi"]' || '["brotli","zstd","fribidi","libunibreak"]')''',workflow)
        self.assertIn('if: ${{ !inputs.fribidi_diagnostic }}',workflow)
        self.assertIn('needs: leaf\n    if: inputs.enabled && !inputs.fribidi_diagnostic',workflow)
        self.assertNotIn("contents: write",workflow)

    def test_fixed_profile_and_metadata(self):
        self.assertEqual(guest.COMPONENTS,("brotli","zstd","fribidi","libunibreak"))
        for bad in ("","libpng","ogg","brotli;command","../zstd"):
            with self.assertRaises(ValueError):guest.spec(bad)
        self.assertEqual(component.candidate_name("brotli",ident()),"rillframe-media-windows-leaf-a-brotli-candidate-0.2.6-"+"a"*40)
        for name in guest.COMPONENTS:
            required,optional,archives=prefix.PROFILES[name]
            self.assertEqual(prefix.profile(name,dict.fromkeys(required)),archives);self.assertFalse(optional)
            for p in required:
                if not p.endswith(".pc"):continue
                raw=pc(Path(p).stem)
                self.assertTrue(prefix.pc_metadata(raw,component=name,pc_path=p))
                for bad in (raw+b"Requires: unknown\n",raw.replace(b"Name: ",b"Name: Forged "),raw.replace(b"Version: ",b"Version: 99."),raw.replace(b"Cflags: ",b"Cflags: -lunknown "),raw+b"Libs.private: -lunknown\n"):
                    with self.assertRaises(ValueError):prefix.pc_metadata(bad,component=name,pc_path=p)
            with self.assertRaises(ValueError):prefix.profile(name,dict.fromkeys(required|{"include/unknown.h"}))
        with self.assertRaises(ValueError):prefix.pc_metadata(pc("libbrotlidec"),component="brotli",pc_path="lib/pkgconfig/libbrotlienc.pc")

    def test_empty_mask_and_boundary_fixed(self):
        i=component.zlib.prefix_identity(ident(),pin())
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);mount="31 1 0:1 / /opt/ffbuild ro - tmpfs none rw\n"
            for name in guest.COMPONENTS:
                rec=mask.mount_witness(mount,i,root,component=name)
                self.assertEqual(mask.validate_mask(prefix.canonical(rec),i,component=name),rec)
                b=minimal_boundary(name);component.validate_boundary(name,b,pin()["manifest_sha256"])
                for k,v in (("network_mode","host"),("writable_host_bind_count",1),("component_profile","xz")):
                    with self.assertRaises(ValueError):component.validate_boundary(name,{**b,k:v},pin()["manifest_sha256"])
                with self.assertRaises(ValueError):mask.mount_witness(mount.replace(" ro "," rw "),i,root,component=name)
            (root/"unexpected").write_bytes(b"x")
            with self.assertRaises(ValueError):mask.mount_witness(mount,i,root,component="brotli")

    def test_exact_output_stream(self):
        def stream(names):
            f=io.BytesIO()
            with tarfile.open(fileobj=f,mode="w",format=tarfile.USTAR_FORMAT) as t:
                for n in names:
                    i=tarfile.TarInfo(n);i.size=1;t.addfile(i,io.BytesIO(b"x"))
            return f.getvalue()
        for name in guest.COMPONENTS:
            names=boundary.LEAF_LIMITS[name]
            self.assertEqual(set(boundary.parse_output(stream(names),profile=name)),set(names))
            with self.assertRaises(ValueError):boundary.parse_output(stream([*names,"unexpected"]),profile=name)
            with self.assertRaises(ValueError):boundary.parse_output(stream(list(names)[:-1]),profile=name)

    def test_leaf_coff_prefix_roundtrip_and_boundary_exact_argv(self):
        from test_archive_compare import archive,record,coff
        from test_fresh_ffbuild_zlib_component import Boundaries
        i=component.zlib.prefix_identity(ident(),pin())
        for name in guest.COMPONENTS:
            required,_,archives=prefix.PROFILES[name]
            data={p:(archive([record(b"a.o/",coff())]) if p.endswith(".a") else pc(Path(p).stem) if p.endswith(".pc") else b"header") for p in required}
            digests={p:prefix.sha(data[p]) for p in archives}
            raw=prefix.pack(name,i,data,digests,0)
            m,files=prefix.parse(raw,name,i,digests)
            self.assertEqual(files,data);self.assertFalse(m["release_authorized"])
            with self.assertRaises(ValueError):prefix.parse(raw,name,{**i,"run_id":43},digests)
            with tempfile.TemporaryDirectory() as d:
                root=Path(d);row,args=Boundaries().fixture(root);empty=root/"empty";empty.mkdir()
                row["Mounts"].append(dict(Type="bind",Destination="/opt/ffbuild",Source=str(empty.resolve()),RW=False,Propagation="rprivate"))
                row["Config"].update(Entrypoint=["/usr/bin/python3"],Cmd=["-B","/runner/windows/fresh_ffbuild_leaf_a_guest.py",name,args[-1]])
                self.assertEqual(boundary.exact_boundary([row],*args,profile=name,prefix_root=empty)["component_profile"],name)
                with self.assertRaises(ValueError):boundary.exact_boundary([row],*args,profile="libpng",prefix_root=empty)
                row["Config"]["Cmd"][2]="other"
                with self.assertRaises(ValueError):boundary.exact_boundary([row],*args,profile=name,prefix_root=empty)

    def test_brotli_each_raw_archive_binding_and_all_names_required(self):
        from test_archive_compare import archive,record,coff
        ident1=component.zlib.prefix_identity(ident(),pin())
        required,_,archives=prefix.PROFILES["brotli"]
        self.assertEqual(archives,{"lib/libbrotlicommon.a","lib/libbrotlidec.a","lib/libbrotlienc.a"})
        data={p:(archive([record((str(i)+".o/").encode(),coff())]) if p.endswith(".a") else pc(Path(p).stem) if p.endswith(".pc") else b"header") for i,p in enumerate(sorted(required))}
        digests={p:prefix.sha(data[p]) for p in archives}
        raw=prefix.pack("brotli",ident1,data,digests,0)
        for name in archives:
            with self.assertRaises(ValueError):prefix.parse(raw,"brotli",ident1,{**digests,name:"f"*64})
            with self.assertRaises(ValueError):prefix.pack("brotli",ident1,{n:b for n,b in data.items() if n!=name},digests,0)
        self.assertEqual(prefix.parse(raw,"brotli",ident1,digests)[1],data)
        self.assertEqual(len(set(digests.values())),3)

    @unittest.skipUnless(os.name=="posix","Linux held prefix verifier required")
    def test_unibreak_only_exact_known_legacy_alias_excluded(self):
        from test_archive_compare import archive,record,coff
        required,_,_=prefix.PROFILES["libunibreak"]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for name in required:
                p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(archive([record(b"a.o/",coff())]) if name.endswith(".a") else pc("libunibreak") if name.endswith(".pc") else b"header");p.chmod(0o644)
            alias=root/"lib/liblinebreak.a";alias.symlink_to("libunibreak.a")
            files,excluded=prefix.capture(root,"libunibreak");self.assertEqual(set(files),required);self.assertEqual(excluded,1)
            alias.unlink();alias.symlink_to("../include/linebreak.h")
            with self.assertRaises(ValueError):prefix.capture(root,"libunibreak")

    def test_aggregate_rejects_duplicate_and_missing_ids(self):
        pins={n:{"id":i} for i,n in enumerate(guest.COMPONENTS,100)}
        aggregate.exact_ids(pins,pin())
        for bad in ({n:r for n,r in pins.items() if n!="zstd"},{**pins,"zstd":{"id":99}},{**pins,"zstd":{"id":100}}):
            with self.assertRaises(ValueError):aggregate.exact_ids(bad,pin())

    def test_actual_caller_opt_in_guard_and_matrix_structure(self):
        import shutil,subprocess,textwrap
        root=Path(__file__).resolve().parent.parent
        caller=(root/"docs/experiments/workflows/fresh-ffbuild-leaf-a-proof.yml").read_text()
        grouped=(root/"docs/experiments/workflows/fresh-ffbuild-leaf-a.yml").read_text()
        self.assertIn("      leaf_a:\n",caller)
        self.assertIn("    needs: [stage, consume]\n    uses: ./.github/workflows/fresh-ffbuild-leaf-a.yml",caller)
        self.assertEqual(caller.count("source_group: base-leaf-a"),2)
        self.assertIn("      enabled: true",caller)
        self.assertIn("fromJSON(inputs.fribidi_diagnostic",grouped)
        self.assertIn("      max-parallel: 4",grouped)
        self.assertIn("  aggregate:\n    needs: leaf",grouped)
        self.assertIn("        default: false",grouped)
        self.assertNotIn("  workflow_dispatch:",grouped)
        self.assertIn("          path: fresh-ffbuild-leaf-a-aggregate-out/",grouped)
        request=caller.split("      - name: Validate proof-only request",1)[1].split("\n  stage:",1)[0]
        shell=textwrap.dedent(request.split("        run: |\n",1)[1])
        bash=str(Path("C:/Program Files/Git/bin/bash.exe")) if os.name=="nt" else shutil.which("bash")
        if not bash or not Path(bash).is_file():self.skipTest("native Bash unavailable")
        env={**os.environ,"ENABLED":"true","FRIBIDI_DIAGNOSTIC":"false","VERSION":"0.2.8","GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":stage.PRODUCER_REF,"GITHUB_RUN_ID":"42","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40}
        def run(e):return subprocess.run([bash,"--noprofile","--norc","-c",shell],env=e,capture_output=True,timeout=10).returncode
        self.assertEqual(run(env),0)
        self.assertEqual(run(dict(env,ENABLED="false",FRIBIDI_DIAGNOSTIC="true")),0)
        self.assertNotEqual(run(dict(env,ENABLED="true",FRIBIDI_DIAGNOSTIC="true")),0)
        for k,v in (("ENABLED","false"),("GITHUB_REF","refs/heads/main"),("GITHUB_RUN_ATTEMPT","2"),("VERSION","0.2.8-evil")):
            self.assertNotEqual(run({**env,k:v}),0)

    def test_aggregate_rederives_receipt_and_binds_source(self):
        name="brotli";source={"fixture":"same-run"};witness=b"fixture";rec={"raw_archives":{"fixture":True},"development_prefix_sha256":"d"*64};pm={"fixture":True}
        tools={};files={n:b"x" for n in boundary.LEAF_LIMITS[name]}
        files.update({"source-intake.json":component.canonical(source),"container-boundary.json":component.canonical(minimal_boundary(name)),
                      "oci-manifest.json":b"x","stage-post-verify.json":witness})
        final=component.make_receipt(name,ident(),pin(),files,tools,rec,pm)
        files["receipt.json"]=component.canonical(final)
        def validate(f):
            raw=zip_bytes(f);ap={"name":component.candidate_name(name,ident()),"id":100,"digest":component.sha(raw)}
            return aggregate.validate_candidate(raw,name,ap,ident(),pin(),source,{},witness,Path("."),tools)
        with patch.object(component,"validate_guest",return_value=(rec,pm)),patch.object(component.host,"check_oci"):
            self.assertEqual(validate(files)["artifact_id"],100)
            for k,v in (("source-intake.json",b"other"),("receipt.json",component.canonical({**final,"release_authorized":True})),("unexpected",b"x")):
                with self.assertRaises(ValueError):validate({**files,k:v})

if __name__=="__main__":unittest.main()
