import unittest
import struct
import io
import tarfile
from copy import deepcopy
from unittest.mock import patch
import candidate_source_scope_report as r
import fresh_whole_prefix as whole

class Report(unittest.TestCase):
    def test_actual_roles_only_public_component_names(self):
        plan=[{"ordinal":0,"recipe":"scripts.d/50-libopus.sh","source":{}}]
        material={"materials":[{"path":"/opt/ffbuild/lib/libopus.a","sha256":"a"*64,"bytes":1,"domain":"opaque_ffbuild_prefix","selected_member_records":1,"load_records":1},
                   {"path":"/work/producer/work/mpv/build/libmpv-2.dll.p/private-name.c.obj","sha256":"b"*64,"bytes":2,"domain":"direct_build","selected_member_records":0,"load_records":1}]}
        resolution={"materials":[{**material["materials"][0],"status":"unique_observed_stage_output","candidate_stage_ordinals":[0]},
                  {**material["materials"][1],"status":"unresolved_direct_build","candidate_stage_ordinals":[]}]}
        roles=r.actual_roles(plan,resolution,material)
        self.assertEqual({x["source_role"] for x in roles},{"stage:50-libopus","direct:mpv-objects"})
        self.assertNotIn("private-name",str(roles));self.assertNotIn("/opt",str(roles))
        idx={"source_cache_selection":{"source-cache/50-libopus_"+"a"*64+".tar.xz":{"unknown_payload_member_count":0,"omission_dispositions":[]}},"unresolved_source_policy":[]}
        notice={"stages":{"50-libopus":{"source_roots":{".":{"origin":"https://example.invalid","revision":"a"*40,"kind":"git"}},"notices":[{"source_root":"."}]}}}
        report=r.review_report(idx,notice,roles,{})
        self.assertIn(b"actual_linked_component_roles",report);self.assertNotIn(b"private-name",report)
        resolution["materials"][0]["status"]="unmatched_stage_owner"
        self.assertEqual(next(x for x in r.actual_roles(plan,resolution,material) if x["archive_name"]=="libopus.a")["required_source_status"],"unresolved_required_source")

class Resource(unittest.TestCase):
    template=b'#define VERSION "@VERSION@"\n#define MPVCOPYRIGHT_T(C) "Copyright " C " 2000-2026 mpv/MPlayer/mplayer2 projects"\n#define MPVCOPYRIGHT MPVCOPYRIGHT_T("\\xC2\\xA9")\n#define MPVCOPYRIGHT_W MPVCOPYRIGHT_T(L"\\xA9")\n#ifndef NO_BUILD_TIMESTAMPS\n#define BUILDDATE __DATE__ " " __TIME__\n#else\n#define BUILDDATE "UNKNOWN"\n#endif\n'
    run_context={"recipe_revision":"a"*40,"run_id":42,"run_attempt":1,"candidate_version":"0.6.0","fresh_local_image_id":"sha256:"+"b"*64}
    command=(b"x86_64-w64-mingw32-windres --codepage=65001 -Icommon -I/work/producer/work/mpv -I/work/producer/work/mpv/build "
             b"../osdep/mpv.rc osdep_mpv.rc_mpv.o --preprocessor-arg=-MD --preprocessor-arg=-MQosdep_mpv.rc_mpv.o --preprocessor-arg=-MFosdep_mpv.rc_mpv.o.d\n")
    query=(b"osdep_mpv.rc_mpv.o:\n  input: CUSTOM_COMMAND_DEP\n    ../osdep/mpv.rc\n    | common/version.h\n"
           b"    | ../etc/mpv-icon.ico\n    | ../osdep/mpv.exe.manifest\n  outputs:\n    libmpv-2.dll\n    mpv.exe\n")

    def coff(self,section=b".rsrc",chars=0x40000040):
        return (struct.pack("<HHIIIHH",0x8664,1,0,0,0,0,0)
                +struct.pack("<8sIIIIIIHHI",section,0,0,4,60,0,0,0,0,chars)+b"DATA")

    def proof(self):
        return {"schema":r.RESOURCE_SCHEMA,**self.run_context,"source_revision":r.RESOURCE_MPV_COMMIT,
                "source_members":r.RESOURCE_SOURCES,"source_archive":{"bytes":1234,"sha256":"c"*64},
                "object_name":r.RESOURCE_NAME,"object":r.resource_identity(self.coff()),"sections":[".rsrc"],
                "version_header":r.version_header(self.template.replace(b"@VERSION@",b"v0.41.0-dev-g97f1d507-dirty")),
                "command_sha256":"d"*64,"query_sha256":"e"*64,"windres":{"bytes":123,"sha256":"f"*64},
                "ninja_sha256":"0"*64,"actual_command_executed_once":True,"ninja_link_target":"libmpv-2.dll"}

    def test_exact_resource_role_conditional_and_no_old_gap_whitelist(self):
        proof=self.proof()
        row={"path":r.RESOURCE_PATH,"domain":"direct_build","load_records":1,"selected_member_records":0,**proof["object"]}
        material={"materials":[row]}
        resolution={"materials":[{**row,"status":"unresolved_direct_build","candidate_stage_ordinals":[]}]}
        before=r.actual_roles([],resolution,material)[0]
        self.assertEqual(before["required_source_status"],"unresolved_required_source")
        self.assertEqual(before["role_id"],"f173a9c375d8458ed68fea9ddf5e39ff781300c8aada61a188844ff1229ae59b")
        after=r.actual_roles([],resolution,material,resource_proof=proof,run=self.run_context)[0]
        self.assertEqual(after["source_role"],r.RESOURCE_ROLE)
        self.assertEqual(after["role_id"],"da9710b3485bb38340a07da6c969e9f246f9c318a8dae82332a0933e2c29dea4")
        tampered=deepcopy(proof);tampered["object"]["sha256"]="1"*64
        with self.assertRaises(ValueError):r.actual_roles([],resolution,material,resource_proof=tampered,run=self.run_context)
        for row_variant in ({**row,"path":r.RESOURCE_PATH+".other"},{**row,"load_records":2},{**row,"selected_member_records":1}):
            x={"materials":[row_variant]};y={"materials":[{**row_variant,"status":"unresolved_direct_build","candidate_stage_ordinals":[]}]}
            with self.assertRaises(ValueError):r.actual_roles([],y,x,resource_proof=proof,run=self.run_context)

    def test_unknown_direct_path_stays_unverified_and_never_leaks(self):
        row={"path":r.MPV_ROOT+"/build/private-name.obj","domain":"direct_build",**r.resource_identity(self.coff())}
        proof,diagnostic=r.capture_resource(None,None,{"materials":[row]},None,None)
        self.assertIsNone(proof)
        self.assertEqual(diagnostic["unknown_direct_count"],1)
        self.assertEqual(diagnostic["unknown_direct_inputs"][0]["path_sha256"],whole.sha(row["path"].encode()))
        self.assertNotIn(b"private-name",whole.canonical(diagnostic))

    def test_command_and_query_require_exact_source_target(self):
        self.assertEqual(r.resource_command(self.command)[1],"x86_64-w64-mingw32-windres")
        self.assertEqual(r.query_resource(self.query,("x86_64-w64-mingw32-windres",)),whole.sha(self.query))
        for change in (self.command.replace(b"../osdep/mpv.rc",b"other.rc"),self.command.replace(b"osdep_mpv.rc_mpv.o ",b"elsewhere.o ",1),self.command.replace(b"--codepage=65001",b"-unknown"),self.command+b"echo injected\n"):
            with self.assertRaises(ValueError):r.resource_command(change)
        for change in (self.query.replace(b"libmpv-2.dll",b"unrelated.dll"),self.query.replace(b"common/version.h",b"common/other.h"),self.query.replace(b"../etc/mpv-icon.ico",b"private.ico"),self.query.replace(b"CUSTOM_COMMAND_DEP",b"c_COMPILER")):
            with self.assertRaises(ValueError):r.query_resource(change,("x86_64-w64-mingw32-windres",))

    def test_resource_coff_must_be_resource_data(self):
        self.assertEqual(r.resource_object(self.coff()),[".rsrc"])
        for bad in (self.coff(b".text",0x60000020),self.coff(chars=0x60000040),self.coff()[:-1],self.coff(b".debug"),bytes(64)):
            with self.assertRaises(ValueError):r.resource_object(bad)

    def test_resource_coff_unreferenced_bytes_are_zero_padding_only(self):
        raw=self.coff()
        self.assertEqual(r.resource_object(raw+b"\0"*4),[".rsrc"])
        gap=bytearray(raw[:60]+b"\0"*4+raw[60:]);struct.pack_into("<I",gap,40,64)
        self.assertEqual(r.resource_object(bytes(gap)),[".rsrc"])
        bad_gap=bytearray(gap);bad_gap[60]=1
        for bad in (raw+b"NON_RESOURCE_TRAILING_DATA",raw+b"\0\0X\0",bytes(bad_gap)):
            with self.assertRaisesRegex(ValueError,"unreferenced resource COFF bytes"):r.resource_object(bad)
        # Ordinary nonzero relocation/symbol/string ranges remain allowed.
        header=struct.pack("<HHIIIHH",0x8664,1,0,76,1,0,0)
        section=struct.pack("<8sIIIIIIHHI",b".rsrc",0,0,4,60,64,0,1,0,0x40000040)
        linked=header+section+b"DATA"+struct.pack("<IIH",0,0,3)+b"\0\0"+b".rsrc\0\0\0"+b"\0"*10+struct.pack("<I",4)
        self.assertEqual(r.resource_object(linked),[".rsrc"])
        changed=bytearray(linked);changed[74]=1
        with self.assertRaisesRegex(ValueError,"unreferenced resource COFF bytes"):r.resource_object(bytes(changed))

    def test_same_run_sdk_archive_and_version_header_binding(self):
        self.assertEqual(r.resource_identity(self.template),r.RESOURCE_SOURCES["common/version.h.in"])
        proof=self.proof()
        self.assertEqual(r.validate_resource_proof(proof,self.run_context,object_identity=proof["object"],archive_identity=proof["source_archive"]),proof)
        for changed in ({"ninja_link_target":"different.dll"},{"actual_command_executed_once":False},{"source_revision":"c"*40},{"version_header":{"text":"secret/path","identity":proof["version_header"]["identity"]}}):
            with self.assertRaises(ValueError):r.validate_resource_proof({**proof,**changed},self.run_context)
        with self.assertRaises(ValueError):r.validate_resource_proof(proof,{**self.run_context,"run_id":43})
        with self.assertRaises(ValueError):r.validate_resource_proof(proof,self.run_context,object_identity={"bytes":64,"sha256":"c"*64})
        with self.assertRaises(ValueError):r.validate_resource_proof(proof,self.run_context,archive_identity={"bytes":1234,"sha256":"a"*64})

    def test_source_archive_checks_exact_required_members_without_extracting(self):
        def archive(rows):
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode="w:gz") as z:
                for path,raw in rows:
                    info=tarfile.TarInfo("mpv/"+path);info.size=len(raw);z.addfile(info,io.BytesIO(raw))
            out.seek(0);return out
        fixture={"osdep/mpv.rc":r.resource_identity(b"source"),"etc/mpv-icon.ico":r.resource_identity(b"icon")}
        with patch.object(r,"RESOURCE_SOURCES",fixture):
            r.verify_resource_archive(archive([("osdep/mpv.rc",b"source"),("etc/mpv-icon.ico",b"icon")]))
            for rows in ([("osdep/mpv.rc",b"source")],[("osdep/mpv.rc",b"change"),("etc/mpv-icon.ico",b"icon")],
                         [("osdep/mpv.rc",b"source"),("osdep/mpv.rc",b"source"),("etc/mpv-icon.ico",b"icon")]):
                with self.assertRaises(ValueError):r.verify_resource_archive(archive(rows))

if __name__=="__main__":unittest.main()
