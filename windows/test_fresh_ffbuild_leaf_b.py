import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import tarfile
import zipfile
import fresh_ffbuild_leaf_b_guest as guest
import fresh_ffbuild_leaf_b_component as component
import fresh_ffbuild_leaf_b_aggregate as aggregate
import fresh_ffbuild_prefix_bundle as prefix
import fresh_ffbuild_zlib_prefix_guest as mask
import fresh_ffbuild_source_stage as stage
import zlib_proof_boundary as boundary

def ident():
    return {"producer_revision":"a"*40,"producer_ref":stage.PRODUCER_REF,"candidate_version":"0.2.6","run_id":42,"run_attempt":1,
            "source_stage_artifact_name":"rillframe-media-windows-source-stage-0.2.6-"+"a"*40}

def pin():
    return {"id":99,"digest":"b"*64,"manifest_sha256":"c"*64,"name":ident()["source_stage_artifact_name"]}

def pc(lib,private=""):
    fields={"ogg":"Name: ogg\nDescription: ogg is a library for manipulating ogg bitstreams\nVersion: 1.3.6\nRequires:\nConflicts:\n",
            "gmp":"Name: GNU MP\nDescription: GNU Multiple Precision Arithmetic Library\nURL: https://gmplib.org\nVersion: 6.3.0\n",
            "samplerate":"Name: samplerate\nDescription: An audio Sample Rate Conversion library\nRequires: \nVersion: 0.2.2\n"}[lib]
    private_field="Libs.private: "+private+"\n" if lib=="samplerate" else ""
    return ("prefix=/opt/ffbuild\nexec_prefix="+chr(36)+"{prefix}\nlibdir="+chr(36)+"{exec_prefix}/lib\nincludedir="+chr(36)+"{prefix}/include\n"
            +fields+"Libs: -L"+chr(36)+"{libdir} -l"+lib+"\n"+private_field+"Cflags: -I"+chr(36)+"{includedir}\n").encode()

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
    def test_fixed_profile_and_candidate_names(self):
        self.assertEqual(guest.COMPONENTS,("ogg","gmp","libsamplerate"))
        for bad in ("","libpng","ogg;command","../ogg"):
            with self.assertRaises(ValueError):guest.spec(bad)
        self.assertEqual(component.candidate_name("ogg",ident()),"rillframe-media-windows-leaf-b-ogg-candidate-0.2.6-"+"a"*40)
        for name,lib in (("ogg","ogg"),("gmp","gmp"),("libsamplerate","samplerate")):
            required,optional,archives=prefix.PROFILES[name]
            self.assertEqual(prefix.profile(name,dict.fromkeys(required)),archives)
            self.assertFalse(optional);self.assertTrue(prefix.pc_metadata(pc(lib),component=name))
            for bad in (pc(lib)+b"Requires: unknown\n",pc(lib).replace(("-l"+lib).encode(),b"-lother"),pc(lib)+b"Libs.private: -lunknown\n"):
                with self.assertRaises(ValueError):prefix.pc_metadata(bad,component=name)
            with self.assertRaises(ValueError):prefix.profile(name,dict.fromkeys(required|{"include/unknown.h"}))

    def test_pinned_leaf_pc_field_identity_and_private_flags(self):
        versions={"ogg":"1.3.6","gmp":"6.3.0","samplerate":"0.2.2"}
        names={"ogg":"ogg","gmp":"GNU MP","samplerate":"samplerate"}
        descriptions={"ogg":"ogg is a library for manipulating ogg bitstreams",
                      "gmp":"GNU Multiple Precision Arithmetic Library","samplerate":"An audio Sample Rate Conversion library"}
        for lib in versions:
            component_name="libsamplerate" if lib=="samplerate" else lib
            raw=pc(lib)
            for bad in (raw.replace(versions[lib].encode(),b"99.0.0"),raw.replace(("Name: "+names[lib]).encode(),b"Name: forged"),
                        raw.replace(descriptions[lib].encode(),b"forged description"),raw+b"URL: https://unapproved.invalid\n"):
                with self.assertRaises(ValueError):prefix.pc_metadata(bad,component=component_name)
            for line in (b"Requires:\n",b"Conflicts:\n",b"URL: https://gmplib.org\n",b"Requires: \n",b"Libs.private: \n"):
                if line in raw:
                    with self.assertRaises(ValueError):prefix.pc_metadata(raw.replace(line,b""),component=component_name)
        self.assertTrue(prefix.pc_metadata(pc("samplerate","-lm"),component="libsamplerate"))
        for private in ("-lpthread","-lm -lm","-lm -lunknown","-I/usr/include"):
            with self.assertRaises(ValueError):prefix.pc_metadata(pc("samplerate",private),component="libsamplerate")
        for lib in ("ogg","gmp"):
            with self.assertRaises(ValueError):prefix.pc_metadata(pc(lib)+b"Libs.private: -lm\n",component=lib)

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
            with self.assertRaises(ValueError):mask.mount_witness(mount,i,root,component="ogg")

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
        for name,lib in (("ogg","ogg"),("gmp","gmp"),("libsamplerate","samplerate")):
            required,_,archives=prefix.PROFILES[name]
            data={p:(archive([record(b"a.o/",coff())]) if p.endswith(".a") else pc(lib) if p.endswith(".pc") else b"header") for p in required}
            digests={p:prefix.sha(data[p]) for p in archives}
            raw=prefix.pack(name,i,data,digests,0)
            m,files=prefix.parse(raw,name,i,digests)
            self.assertEqual(files,data);self.assertFalse(m["release_authorized"])
            with self.assertRaises(ValueError):prefix.parse(raw,name,{**i,"run_id":43},digests)
            with tempfile.TemporaryDirectory() as d:
                root=Path(d);row,args=Boundaries().fixture(root);empty=root/"empty";empty.mkdir()
                row["Mounts"].append(dict(Type="bind",Destination="/opt/ffbuild",Source=str(empty.resolve()),RW=False,Propagation="rprivate"))
                row["Config"].update(Entrypoint=["/usr/bin/python3"],Cmd=["-B","/runner/windows/fresh_ffbuild_leaf_b_guest.py",name,args[-1]])
                self.assertEqual(boundary.exact_boundary([row],*args,profile=name,prefix_root=empty)["component_profile"],name)
                with self.assertRaises(ValueError):boundary.exact_boundary([row],*args,profile="libpng",prefix_root=empty)
                row["Config"]["Cmd"][2]="other"
                with self.assertRaises(ValueError):boundary.exact_boundary([row],*args,profile=name,prefix_root=empty)

    def test_aggregate_rejects_duplicate_and_missing_ids(self):
        pins={n:{"id":i} for i,n in enumerate(guest.COMPONENTS,100)}
        aggregate.exact_ids(pins,pin())
        for bad in ({n:r for n,r in pins.items() if n!="gmp"},{**pins,"gmp":{"id":99}},{**pins,"gmp":{"id":100}}):
            with self.assertRaises(ValueError):aggregate.exact_ids(bad,pin())

    def test_actual_caller_opt_in_guard_and_matrix_structure(self):
        import shutil
        import subprocess
        import textwrap
        root=Path(__file__).resolve().parent.parent
        caller=(root/"docs/experiments/workflows/fresh-ffbuild-source-stage-proof.yml").read_text()
        grouped=(root/"docs/experiments/workflows/fresh-ffbuild-leaf-b.yml").read_text()
        self.assertIn("      leaf_b:\n",caller)
        self.assertIn("    needs: [stage, consume]\n    uses: ./.github/workflows/fresh-ffbuild-leaf-b.yml",caller)
        self.assertEqual(caller.count("inputs.leaf_b && 'base-leaf-b'"),4)
        self.assertIn("      enabled: true",caller)
        self.assertIn("      matrix:\n        component: [ogg, gmp, libsamplerate]",grouped)
        self.assertIn("      max-parallel: 3",grouped)
        self.assertIn("  aggregate:\n    needs: leaf",grouped)
        self.assertIn("        default: false",grouped)
        self.assertNotIn("  workflow_dispatch:",grouped)
        self.assertIn("          path: fresh-ffbuild-leaf-b-aggregate-out/",grouped)
        # Execute the real request validation block, no checkout, network or deployment.
        request=caller.split("      - name: Validate proof-only request",1)[1].split("\n  stage:",1)[0]
        shell=textwrap.dedent(request.split("        run: |\n",1)[1])
        if os.name=="nt":
            candidate=Path("C:/Program Files/Git/bin/bash.exe")
            bash=str(candidate) if candidate.is_file() else None
        else:bash=shutil.which("bash")
        if not bash:self.skipTest("native Bash unavailable; never invokes WSL")
        flags=("FOUNDATION","STAGE_LIBPNG","BUILD_LIBPNG","STAGE_XZ","BUILD_XZ","BUILD_ZLIB","BUILD_ICONV","CAPTURE_ICONV_PREFIX")
        env={**os.environ,**dict.fromkeys(flags,"false"),"LEAF_B":"false","VERSION":"0.2.7",
             "GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime","GITHUB_EVENT_NAME":"workflow_dispatch",
             "GITHUB_REF":stage.PRODUCER_REF,"GITHUB_RUN_ATTEMPT":"1","GITHUB_RUN_ID":"42","GITHUB_SHA":"a"*40}
        def result(delta):
            return subprocess.run([bash,"--noprofile","--norc","-c",shell],env={**env,**delta},
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15).returncode
        self.assertEqual(result({}),0)
        self.assertEqual(result({"FOUNDATION":"true"}),0)
        self.assertEqual(result({"LEAF_B":"true"}),0)
        self.assertEqual(result({"STAGE_LIBPNG":"true","BUILD_LIBPNG":"true","BUILD_ZLIB":"true"}),0)
        self.assertEqual(result({"STAGE_XZ":"true","BUILD_XZ":"true","BUILD_ZLIB":"true","BUILD_ICONV":"true","CAPTURE_ICONV_PREFIX":"true"}),0)
        for flag in flags:self.assertNotEqual(result({"LEAF_B":"true",flag:"true"}),0)
        for bad in ({"LEAF_B":"other"},{"LEAF_B":"true","GITHUB_RUN_ATTEMPT":"2"},{"LEAF_B":"true","GITHUB_REF":"refs/heads/main"}):
            self.assertNotEqual(result(bad),0)

    def test_aggregate_rederives_receipt_and_binds_source(self):
        name="ogg";source={"fixture":"same-run"};witness=b"fixture";rec={"raw_archive":{"fixture":True},"development_prefix_sha256":"d"*64};pm={"fixture":True}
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
