"""Fixed leaf-C source-only runner/aggregate fixtures. No target execution."""
import io
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest
import zipfile
import fresh_ffbuild_lcms2_guest as lguest
import fresh_ffbuild_lcms2_component as lcms
import fresh_ffbuild_libxml2_guest as xguest
import fresh_ffbuild_libxml2_dependency as dep
import fresh_ffbuild_libxml2_component as xml
import fresh_ffbuild_leaf_c_aggregate as aggregate
import fresh_ffbuild_source_stage as stage
import fresh_ffbuild_prefix_bundle as prefix
import fresh_ffbuild_iconv_component as iconv
import zlib_proof_boundary as boundary

def feature_header(iconv_on=1,icu_on=0,zlib_on=0):
    body="".join("#if "+str(state)+"\n/**\n * Whether feature is available\n */\n#define LIBXML_"+name+"_ENABLED\n#endif\n\n" for name,state in (("ICONV",iconv_on),("ICU",icu_on),("ZLIB",zlib_on)))
    return ("#ifndef __XML_VERSION_H__\n#define __XML_VERSION_H__\n"+body+"#include <libxml/xmlexports.h>\n#endif\n").encode()

def feature_context():
    tool={"name":xguest.target.PREFIX+"gcc","path":"/opt/ct-ng/bin/"+xguest.target.PREFIX+"gcc","sha256":xguest.target.KNOWN_TOOLS["gcc"],"version":"fixture"}
    return {"target_tool_records":[tool]}

def macro_observation():
    return {"schema":"fresh-libxml2-effective-macros-v1","compiler":feature_context()["target_tool_records"][0],
            "arguments":list(xguest.PROBE_ARGS),"probe_source":xguest.material(xguest.PROBE_SOURCE),
            "stdout":xguest.material(b"#define LIBXML_ICONV_ENABLED\n"),"observed_definitions":{"LIBXML_ICONV_ENABLED":""},
            "stdout_retained":False,"stdout_independently_rehashed":False,"target_execution_performed":False}

def env():
    e={"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","RILLFRAME_CANDIDATE_VERSION":"0.2.9","RILLFRAME_SOURCE_GROUP":"base-leaf-c","GITHUB_REPOSITORY":stage.REPOSITORY,
       "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":stage.PRODUCER_REF,"GITHUB_RUN_ATTEMPT":"1","GITHUB_RUN_ID":"42","GITHUB_SHA":"a"*40,
       "SOURCE_ARTIFACT_ID":"100","SOURCE_ARTIFACT_DIGEST":"b"*64,"SOURCE_ARTIFACT_NAME":"rillframe-media-windows-source-stage-0.2.9-"+"a"*40,"SOURCE_MANIFEST_SHA256":"c"*64}
    for n,aid in (("ZLIB",101),("ICONV",102),("LCMS2",103),("LIBXML2",104)):
        e[n+"_ARTIFACT_ID"]=str(aid);e[n+"_ARTIFACT_DIGEST"]="d"*64
    return e

class LeafCRunner(unittest.TestCase):
    def test_configured_xml_header_exact_feature_truth(self):
        raw=feature_header();pp=macro_observation();ctx=feature_context();r=xguest.configured_features(raw,pp,ctx)
        self.assertTrue(r["iconv_enabled"]);self.assertFalse(r["zlib_enabled"]);self.assertFalse(r["icu_enabled"]);self.assertFalse(r["xz_feature_declared"])
        for bad in (feature_header(iconv_on=0),feature_header(icu_on=1),feature_header(zlib_on=1),raw+raw,
                    raw+b"#undef LIBXML_ICONV_ENABLED\n",b"#if 0\n"+raw+b"#endif\n",raw+b"  #  define LIBXML_XZ_ENABLED\n",
                    raw.replace(b"#if 1",b"#if X")):
            with self.assertRaises(ValueError):xguest.configured_features(bad,pp,ctx)
        for bad in ({**pp,"observed_definitions":{}},{**pp,"observed_definitions":{"LIBXML_ICONV_ENABLED":"","LIBXML_XZ_ENABLED":""}},
                    {**pp,"target_execution_performed":True},{**pp,"stdout_independently_rehashed":True},{**pp,"arguments":["-c"]}):
            with self.assertRaises(ValueError):xguest.configured_features(raw,bad,ctx)
        with self.assertRaises(ValueError):xguest.configured_features(raw,pp,{"target_tool_records":[{**pp["compiler"],"sha256":"f"*64}]})

    def test_actual_preprocessing_command_and_effective_macros_fixture(self):
        from unittest.mock import patch,Mock
        data={"include/libxml2/libxml/xmlversion.h":feature_header(),"include/libxml2/libxml/xmlexports.h":b"header"}
        raw=b"#define __MINGW32__ 1\n#define LIBXML_ICONV_ENABLED \n"
        self.assertEqual(xguest.effective_macros(raw),{"LIBXML_ICONV_ENABLED":""})
        for bad in (b"#define OTHER 1\n",raw+b" #define LIBXML_XZ_ENABLED\n",raw+b"#define LIBXML_ICONV_ENABLED 0\n",raw+b"#define LIBXML_ICU_ENABLED\n"):
            with self.assertRaises(ValueError):xguest.effective_macros(bad)
        with tempfile.TemporaryDirectory() as d:
            runner=Mock();runner.scratch=Path(d)
            def run(args,source,*,stdin,cap):
                self.assertEqual(args,[feature_context()["target_tool_records"][0]["path"],*xguest.PROBE_ARGS])
                self.assertEqual(stdin.read_bytes(),xguest.PROBE_SOURCE);self.assertEqual(cap,xguest.PROBE_CAP);return raw
            runner.run.side_effect=run
            root=Path("/work/install/opt/ffbuild")
            with patch.object(xguest.stage,"sha_file",return_value=xguest.target.KNOWN_TOOLS["gcc"]),patch.object(prefix,"read_regular",side_effect=lambda p:data[p.relative_to(root).as_posix()]),patch.object(xguest,"read",side_effect=lambda p,n:p.read_bytes()):
                observed=xguest.observe_features(runner,Path(d),root,data,feature_context())
            self.assertEqual(observed["observed_definitions"],{"LIBXML_ICONV_ENABLED":""})
            self.assertEqual(observed["stdout"],xguest.material(raw));self.assertFalse(observed["target_execution_performed"]);runner.run.assert_called_once()

    def test_exact_group_and_artifact_ids(self):
        e=env();_,sp,zp,ip,lp,xp=aggregate.ids(e);self.assertEqual([p["id"] for p in (sp,zp,ip,lp,xp)],[100,101,102,103,104])
        for k,v in (("LCMS2_ARTIFACT_ID","100"),("LIBXML2_ARTIFACT_ID","101"),("RILLFRAME_SOURCE_GROUP","foundation-v1"),("LCMS2_ARTIFACT_DIGEST","invalid")):
            with self.assertRaises(ValueError):aggregate.ids({**e,k:v})
        self.assertEqual(iconv.prefix_profile(stage.LEAF_C_GROUP),"libiconv_prefix_leaf_c")
        self.assertEqual(iconv.prefix_profile(stage.XZ_GROUP),"libiconv_prefix_xz")
        self.assertEqual(lguest.spec("lcms2")["planned_output_names"],list(boundary.LCMS_ARCHIVES))
        for bad in ("libxml2","zstd","lcms2; command"):
            with self.assertRaises(ValueError):lguest.spec(bad)
        self.assertIn("plugin_redistribution_rights_verified",lguest.NEGATIVE)
        self.assertIn("libxml2_archive_zlib_dependency_linked_verified",xguest.NEGATIVE)

    def test_both_plugin_notice_candidates_are_source_bound_not_approval(self):
        m={"entries":[{"path":"sources/lcms2/"+n,"kind":"file","bytes":10,"sha256":"a"*64} for n in lguest.NOTICE_CANDIDATES]}
        self.assertEqual(set(lguest.notice_materials(m)),set(lguest.NOTICE_CANDIDATES))
        for n in ("plugins/fast_float/COPYING.GPL3","plugins/threaded/COPYING.GPL3"):
            with self.assertRaises(ValueError):lguest.notice_materials({"entries":[e for e in m["entries"] if e["path"]!="sources/lcms2/"+n]})
            with self.assertRaises(ValueError):lguest.notice_materials({"entries":[{**e,"kind":"symlink"} if e["path"]=="sources/lcms2/"+n else e for e in m["entries"]]})

    def test_fixed_guest_argv_and_empty_vs_dependent_mount(self):
        from test_fresh_ffbuild_zlib_component import Boundaries
        for role in ("lcms2","libxml2","libiconv_prefix_leaf_c"):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d);row,args=Boundaries().fixture(root);base=root/"base";base.mkdir()
                pd="d"*64 if role=="libxml2" else None
                if pd:(base/"raw").write_bytes(b"x")
                row["Mounts"].append(dict(Type="bind",Destination="/opt/ffbuild",Source=str(base.resolve()),RW=False,Propagation="rprivate"))
                command=["-B","/runner/windows/fresh_ffbuild_lcms2_guest.py","lcms2",args[-1]] if role=="lcms2" else ["-B","/runner/windows/fresh_ffbuild_libxml2_guest.py",args[-1],pd] if role=="libxml2" else ["-B","/runner/windows/fresh_ffbuild_iconv_guest.py",args[-1],"capture-prefix-leaf-c"]
                row["Config"].update(Entrypoint=["/usr/bin/python3"],Cmd=command)
                r=boundary.exact_boundary([row],*args,profile=role,prefix_root=base,prefix_digest=pd)
                self.assertEqual(r["component_profile"],role)
                row["Config"]["Cmd"]=[*command[:-1],"wrong"]
                with self.assertRaises(ValueError):boundary.exact_boundary([row],*args,profile=role,prefix_root=base,prefix_digest=pd)

    def test_candidate_zip_required_members_and_no_raw_plugin_upload(self):
        for role in ("lcms2","libxml2"):
            names=aggregate.limits(role)
            def bundle(ns):
                f=io.BytesIO()
                with zipfile.ZipFile(f,"w") as z:
                    for n in ns:z.writestr(n,b"x")
                return f.getvalue()
            raw=bundle(names);self.assertEqual(set(aggregate.unzip(raw,role,{"digest":aggregate.sha(raw)})),set(names))
            for missing in [next(iter(names)),"receipt.json"]:
                raw=bundle([n for n in names if n!=missing])
                with self.assertRaises(ValueError):aggregate.unzip(raw,role,{"digest":aggregate.sha(raw)})
            raw=bundle([*names,"extra"])
            with self.assertRaises(ValueError):aggregate.unzip(raw,role,{"digest":aggregate.sha(raw)})
        self.assertIn("raw-liblcms2_fast_float.a",boundary.LEAF_LIMITS["lcms2"])
        self.assertIn("raw-liblcms2_threaded.a",boundary.LEAF_LIMITS["lcms2"])
        for n in ("raw-liblcms2.a","raw-liblcms2_fast_float.a","raw-liblcms2_threaded.a","development-prefix.tar"):
            self.assertNotIn(n,aggregate.limits("lcms2"))
        self.assertEqual(set(aggregate.limits("lcms2")),set(lcms.PUBLIC_LIMITS))

    def test_lcms_metadata_manifest_all_three_archive_digests_and_pc_binding(self):
        from test_archive_compare import archive,record,coff
        from test_fresh_ffbuild_leaf_c_profile import pc
        import copy
        ident,sp,*_=aggregate.ids(env());i=lcms.zlib.prefix_identity(ident,sp)
        required,_,archives=prefix.PROFILES["lcms2"]
        data={n:(archive([record((str(k)+".o/").encode(),coff())]) if n.endswith(".a") else pc("lcms2") if n.endswith(".pc") else b"header") for k,n in enumerate(sorted(required))}
        digests={n:prefix.sha(data[n]) for n in archives};packed=prefix.pack("lcms2",i,data,digests,0)
        pm,_=prefix.parse(packed,"lcms2",i,digests)
        raw_files={"raw-"+Path(n).name:lcms.material(data[n]) for n in archives};raw_files["development-prefix.tar"]=lcms.material(packed)
        r={"files":raw_files,"development_prefix_sha256":prefix.sha(packed),"raw_archives":{Path(n).name:{**lcms.material(data[n]),"ordered_members":[prefix.archive_compare.parse_archive(data[n],digests[n])["members"][0]["name"]],"coff_amd64_count":1} for n in archives}}
        self.assertEqual(lcms.validate_metadata_manifest(r,pm,i),pm)
        for key in archives:
            bad=copy.deepcopy(pm);bad["files"][key]["sha256"]="f"*64
            with self.assertRaises(ValueError):lcms.validate_metadata_manifest(r,bad,i)
        bad=copy.deepcopy(pm);del bad["files"]["lib/pkgconfig/lcms2.pc"]
        with self.assertRaises(ValueError):lcms.validate_metadata_manifest(r,bad,i)
        bad=copy.deepcopy(pm);bad["release_authorized"]=True
        with self.assertRaises(ValueError):lcms.validate_metadata_manifest(r,bad,i)


    def test_aggregate_rederives_each_receipt_and_binds_dependency(self):
        from unittest.mock import patch
        ident,sp,zp,ip,lp,xp=aggregate.ids(env())
        source={"fixture":"source"};m={};witness=b"same stage";pm={"fixture":"prefix"};dependency={"source_group":dep.GROUP};pw={"fixture":"materialized"}
        def zip_bytes(files):
            f=io.BytesIO()
            with zipfile.ZipFile(f,"w") as z:
                for n,b in files.items():z.writestr(n,b)
            return f.getvalue()
        tools_l={n:aggregate.material(b"x") for n in lcms.RUNNER_FILES}
        tools_x={n:aggregate.material(b"x") for n in xml.RUNNER_FILES}
        def case(role,pin):
            files={n:b"x" for n in aggregate.limits(role) if n!="receipt.json"}
            files.update({"source-intake.json":aggregate.canonical(source),"container-boundary.json":aggregate.canonical({}),"stage-post-verify.json":witness})
            if role=="lcms2":
                r={"raw_archives":{"fixture":True},"plugin_notice_materials":{"fixture":True},"development_prefix_sha256":"f"*64,"files":{"fixture":True}}
                expected=lcms.make_receipt(role,ident,sp,files,tools_l,r,pm)
            else:
                r={"raw_archive":{"fixture":True},"configured_features":{"fixture":True},"development_prefix_sha256":"e"*64}
                files.update({"dependency-intake.json":aggregate.canonical(dependency),"prefix-manifest.json":aggregate.canonical(pm),"prefix-post-verify.json":aggregate.canonical(pw)})
                expected=xml.candidate_receipt(ident,sp,zp,ip,dependency,tools_x,files,pm,r)
            files["receipt.json"]=aggregate.canonical(expected)
            def validate(f):
                raw=zip_bytes(f);candidate={**pin,"digest":aggregate.sha(raw)}
                return aggregate.verify(raw,role,candidate,ident,sp,zp,ip,source,m,witness,pm,dependency,pw,Path("."))
            def compare(a,b,*,group):self.assertEqual(a,b);self.assertEqual(group,dep.GROUP)
            with patch.object(lcms.host,"check_oci"),patch.object(lcms,"validate_boundary"),patch.object(dep.zdep,"check_boundary"),patch.object(dep.zdep,"compare_source_intakes",side_effect=compare),patch.object(boundary,"read_regular",return_value=b"x"),patch.object(lcms,"validate_public_metadata",return_value=(r,pm)),patch.object(xml,"validate_guest",return_value=(r,pm)):
                self.assertEqual(validate(files)["artifact_id"],pin["id"])
                for n,b in (("receipt.json",aggregate.canonical({**expected,"release_authorized":True})),("stage-post-verify.json",b"wrong")):
                    with self.assertRaises(ValueError):validate({**files,n:b})
                if role=="libxml2":
                    with self.assertRaises(ValueError):validate({**files,"dependency-intake.json":b"{}"})
        case("lcms2",lp);case("libxml2",xp)

    def test_explicit_workflow_dag_and_guard(self):
        root=Path(__file__).resolve().parent.parent
        f=(root/"docs/experiments/workflows/fresh-ffbuild-leaf-c-proof.yml").read_text()
        self.assertIn("        default: false",f)
        self.assertIn("    needs: [stage, consume, zlib, iconv]\n    uses: ./.github/workflows/fresh-ffbuild-libxml2-component.yml",f)
        self.assertIn("    needs: [stage, consume, zlib, iconv, lcms2, libxml2]",f)
        self.assertIn("      capture_prefix: true",f)
        self.assertIn("  lcms2:\n    if: inputs.leaf_c || inputs.lcms2_diagnostic",f)
        self.assertIn("      diagnostic_only: "+chr(36)+"{{ inputs.lcms2_diagnostic }}",f)
        for job in ("zlib","iconv","libxml2","aggregate"):self.assertIn("  "+job+":\n    if: inputs.leaf_c\n",f)
        self.assertEqual(f.count("source_group: base-leaf-c"),6)
        for role in ("lcms2","libxml2"):
            wf=(root/("docs/experiments/workflows/fresh-ffbuild-"+role+"-component.yml")).read_text()
            self.assertNotIn("workflow_dispatch:",wf);self.assertIn("candidate_artifact_id:",wf)
            self.assertIn("python3 -B windows/fresh_ffbuild_"+role+"_component.py",wf)
            if role=="lcms2":
                upload=wf.split("path: |",1)[1].split("retention-days:",1)[0]
                self.assertEqual({Path(line.strip()).name for line in upload.splitlines() if line.strip()},set(lcms.PUBLIC_LIMITS))
                self.assertNotIn(".a",upload);self.assertNotIn(".tar",upload)
                self.assertIn("if: "+chr(36)+"{{ !inputs.diagnostic_only }}",wf)
        request=f.split("      - name: Validate proof-only request",1)[1].split("\n  stage:",1)[0]
        shell=textwrap.dedent(request.split("        run: |\n",1)[1])
        import shutil
        bash=str(Path("C:/Program Files/Git/bin/bash.exe")) if os.name=="nt" else shutil.which("bash")
        if not bash or not Path(bash).is_file():self.skipTest("native Bash unavailable")
        e={**os.environ,**env(),"VERSION":"0.2.9","ENABLED":"true","LCMS2_DIAGNOSTIC":"false"}
        def run(v):return subprocess.run([bash,"--noprofile","--norc","-c",shell],env=v,capture_output=True,timeout=10).returncode
        self.assertEqual(run(e),0)
        self.assertEqual(run({**e,"ENABLED":"false","LCMS2_DIAGNOSTIC":"true"}),0)
        self.assertNotEqual(run({**e,"ENABLED":"true","LCMS2_DIAGNOSTIC":"true"}),0)
        for k,v in (("ENABLED","false"),("GITHUB_REF","refs/heads/main"),("GITHUB_RUN_ATTEMPT","2")):
            self.assertNotEqual(run({**e,k:v}),0)
if __name__=="__main__":unittest.main()
