import copy
import io
import json
import tarfile
import tempfile
from pathlib import Path
from unittest import TestCase, main
import android_link_evidence as E

def meta(data):
    return {"bytes":len(data),"sha256":E.digest(data)}

def tar(rows):
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w",format=tarfile.GNU_FORMAT) as z:
        for name,data in rows:
            t=tarfile.TarInfo(name);t.size=len(data);z.addfile(t,io.BytesIO(data))
    return f.getvalue()

def ar_member(name,data):
    h=(name.ljust(16)+"0".ljust(12)+"0".ljust(6)+"0".ljust(6)+"644".ljust(8)+str(len(data)).ljust(10)+"`\n").encode()
    assert len(h)==60
    return h+data+(b"\n" if len(data)%2 else b"")

def origin(kind,id,s):
    members=s["sourceGroups" if kind=="source" else "sdkComponents"]
    return {"kind":kind,"id":id,"evidenceSha256":E.digest(E.canonical(members[id]))}

def binary(name):
    machine={"arm64-v8a":183,"armeabi-v7a":40,"x86_64":62}[name.split("/")[1]]
    cls=1 if machine==40 else 2
    return b"\x7fELF"+bytes([cls,1,1])+bytes(9)+bytes([3,0,machine,0])+name.encode()

class Contract(TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name).resolve()
        s={"profile":"gpl","recipeHead":"a"*40,"recipeTree":"b"*40,"candidateArtifactSha256":"c"*64,
           "sourceReceiptSha256":"d"*64,"noticeReceiptSha256":"e"*64,"toolchainReceiptSha256":"f"*64,
           "ndkVersion":"30.0.16248370","mesonVersion":"1.12.1","androidApi":23,
           "sourceGroups":{n:{k:E.digest((n+k).encode()) for k in ("archiveSha256","inventorySha256","noticeEvidenceSha256")} for n in E.GROUPS},
           "tools":{n:meta(n.encode()) for n in E.TOOLS},"sdkComponents":{"libcxx":{"provenanceSha256":"1"*64,"noticeSha256":"2"*64}},
           "runtimeLibraries":{n:meta(binary(n)) for n in E.LINKS|E.SDK},"sdkPrebuilt":{n:meta(binary(n)) for n in E.SDK}}
        self.expected=s
        self.r={"schema":"android-link-evidence-observation-v1","subject":copy.deepcopy(s),"claims":dict(E.NEGATIVE),"links":{},"sdkPrebuilt":{}}
        self.name=sorted(E.LINKS)[0];self.leaf="reproduce/inputs/lib.a";self.object_name="reproduce/inputs/one.o"
        obj=b"\x7fELFsynthetic object";ar=b"!<arch>\n"+ar_member("a.o/",obj)+ar_member("a.o/",obj+b"2")
        self.tar_rows=[("reproduce/response.txt",b"fixture response"),("reproduce/version.txt",b"fixture version"),(self.leaf,ar),(self.object_name,obj)]
        membermap={"reproduce/response.txt":{"meta":meta(b"fixture response"),"kind":"linker-metadata","origin":None,"archiveMembers":[]},
                   "reproduce/version.txt":{"meta":meta(b"fixture version"),"kind":"linker-metadata","origin":None,"archiveMembers":[]},
                   self.leaf:{"meta":meta(ar),"kind":"archive","origin":origin("source","ffmpeg",s),"archiveMembers":[
                       {"name":"a.o","offset":8,**meta(obj),"disposition":"selected"},
                       {"name":"a.o","offset":8+len(ar_member("a.o/",obj)),**meta(obj+b"2"),"disposition":"discarded"}]},
                   self.object_name:{"meta":meta(obj),"kind":"object","origin":origin("sdk","libcxx",s),"archiveMembers":[]}}
        self.repro=tar(self.tar_rows)
        for n in sorted(E.LINKS):
            # Synthetic fixture only; no actual link/process/rights assertion.
            files={k:b"synthetic "+k.encode() for k in E.CAPS}
            files.update({"reproduce.tar":self.repro,"before-strip.so":binary(n)+b"unstripped","relink.so":binary(n)+b"unstripped","after-strip.so":binary(n)})
            rows={k:meta(v) for k,v in files.items()}
            for leaf,data in files.items():self.put("links/"+n+"/"+leaf,data)
            self.r["links"][n]={"files":rows,"reproduceMembers":copy.deepcopy(membermap),
             "relink":{"linkerSha256":s["tools"]["ld.lld"]["sha256"],"originalResponseSha256":membermap["reproduce/response.txt"]["meta"]["sha256"],"inputInventorySha256":E.digest(E.canonical(membermap)),"relinkResponseSha256":rows["relink-response.txt"]["sha256"],"relocationSha256":rows["relocation.json"]["sha256"]},
             "strip":{"toolSha256":s["tools"]["llvm-strip"]["sha256"],"inputSha256":rows["before-strip.so"]["sha256"],"outputSha256":rows["after-strip.so"]["sha256"],"argvSha256":rows["strip-argv.json"]["sha256"]}}
        for n in E.SDK:
            self.put("sdk/"+n,binary(n));self.r["sdkPrebuilt"][n]={"component":"libcxx","binary":meta(binary(n))}
    def put(self,name,data):
        p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
    def run_check(self,raw=None):
        return E.validate(E.canonical(self.r) if raw is None else raw,self.root,expected_subject=self.expected)
    def row(self):
        return self.r["links"][self.name]
    def replace(self,leaf,raw):
        self.put("links/"+self.name+"/"+leaf,raw);self.row()["files"][leaf]=meta(raw)
    def reset_inventory(self):
        self.row()["relink"]["inputInventorySha256"]=E.digest(E.canonical(self.row()["reproduceMembers"]))
    def test_positive_27_plus_3_never_actual_pass(self):
        v=self.run_check();self.assertEqual((v["linkedRoles"],v["sdkPrebuiltRoles"]),(27,3))
        self.assertTrue(v["storedBytesAndStructureVerified"])
        self.assertTrue(all(v[k] is False for k in E.NEGATIVE))
        self.assertFalse(v["selectionLabelsIndependentlyVerified"])
    def test_missing_or_extra_role_and_duplicate_json(self):
        row=self.r["links"].pop(self.name)
        with self.assertRaises(ValueError):self.run_check()
        self.r["links"][self.name]=row;self.r["links"]["lib/x86_64/unknown.so"]=row
        with self.assertRaises(ValueError):self.run_check()
        del self.r["links"]["lib/x86_64/unknown.so"]
        raw=E.canonical(self.r).replace(b'"schema":',b'"schema":"duplicate","schema":',1)
        with self.assertRaisesRegex(ValueError,"duplicate receipt key"):self.run_check(raw)
    def test_wrong_source_profile_or_tool_subject(self):
        for k,val in (("sourceReceiptSha256","0"*64),("candidateArtifactSha256","9"*64),("profile","lgpl-experimental")):
            with self.subTest(k=k):
                orig=self.r["subject"][k];self.r["subject"][k]=val
                with self.assertRaisesRegex(ValueError,"wrong candidate"):self.run_check()
                self.r["subject"][k]=orig
        self.r["subject"]["tools"]["ld.lld"]["sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"wrong candidate"):self.run_check()
    def test_no_dynamic_needed_only_or_missing_trace(self):
        row=self.row();row["files"].pop("why-extract.txt");row["files"]["needed.json"]=meta(b"[]")
        with self.assertRaisesRegex(ValueError,"exact evidence fields"):self.run_check()
    def test_tampered_raw_map(self):
        leaf="link.map";path="links/"+self.name+"/"+leaf
        old=(self.root/path).read_bytes();self.put(path,b"!"*len(old))
        with self.assertRaisesRegex(ValueError,"evidence hash changed"):self.run_check()
    def test_reproduce_tar_duplicate_or_path_escape(self):
        for bad in ("reproduce/../escape","/root","reproduce/inputs/one.o","reproduce/C:/escape","reproduce\\escape"):
            with self.subTest(bad=bad):
                self.replace("reproduce.tar",tar(self.tar_rows+[(bad,b"bad")]))
                with self.assertRaises(ValueError):self.run_check()
    def test_archive_member_hash_offset_and_wrong_origin(self):
        record=self.row()["reproduceMembers"][self.leaf]
        for field,value in (("sha256","0"*64),("offset",9),("disposition","unknown")):
            r=record["archiveMembers"][0];old=r[field];r[field]=value;self.reset_inventory()
            with self.assertRaises(ValueError):self.run_check()
            r[field]=old
        record["origin"]["evidenceSha256"]="1"*64;self.reset_inventory()
        with self.assertRaisesRegex(ValueError,"unbound link input"):self.run_check()
    def test_thin_archive_denied_even_with_matching_receipt(self):
        thin=b"!<thin>\n"+b"fake";record=self.row()["reproduceMembers"][self.leaf];record["meta"]=meta(thin);self.reset_inventory()
        self.replace("reproduce.tar",tar([(n,thin if n==self.leaf else b) for n,b in self.tar_rows]))
        with self.assertRaisesRegex(ValueError,"thin denied"):self.run_check()
    def test_relink_mismatch_and_alternate_shipped_output(self):
        self.replace("relink.so",binary(self.name)+b"changed")
        with self.assertRaisesRegex(ValueError,"raw clean relink"):self.run_check()
        self.replace("relink.so",binary(self.name)+b"unstripped")
        self.replace("after-strip.so",binary(self.name)+b"changed")
        with self.assertRaisesRegex(ValueError,"shipped binary"):self.run_check()
    def test_sdk_prebuilt_not_fake_linked_or_wrong_bytes(self):
        n=sorted(E.SDK)[0];row=self.r["sdkPrebuilt"][n];row["component"]="ffmpeg"
        with self.assertRaisesRegex(ValueError,"SDK prebuilt attribution"):self.run_check()
        row["component"]="libcxx";row["binary"]=meta(b"bad")
        with self.assertRaisesRegex(ValueError,"SDK prebuilt attribution"):self.run_check()
    def test_claims_and_replay_identity_are_not_self_authorized(self):
        self.r["claims"]["releaseAuthorized"]=True
        with self.assertRaisesRegex(ValueError,"unsupported actual/release"):self.run_check()
        self.r["claims"]["releaseAuthorized"]=False
        self.row()["relink"]["linkerSha256"]="9"*64
        with self.assertRaisesRegex(ValueError,"relink identity"):self.run_check()
    def test_bounded_gnu_longname_and_pax_raw_metadata_denied(self):
        name="reproduce/inputs/"+"a"*110+".o";obj=b"\x7fELFsynthetic"
        member=self.row()["reproduceMembers"].pop(self.object_name);member["meta"]=meta(obj)
        self.row()["reproduceMembers"][name]=member;self.reset_inventory()
        rows=[(n,b) for n,b in self.tar_rows if n!=self.object_name]+[(name,obj)]
        self.replace("reproduce.tar",tar(rows));self.assertTrue(self.run_check()["storedBytesAndStructureVerified"])
        f=io.BytesIO()
        with tarfile.open(fileobj=f,mode="w",format=tarfile.PAX_FORMAT) as z:
            for n,b in rows:
                t=tarfile.TarInfo(n);t.size=len(b);z.addfile(t,io.BytesIO(b))
        self.replace("reproduce.tar",f.getvalue())
        with self.assertRaisesRegex(ValueError,"unsupported raw TAR metadata"):self.run_check()
        good=tar(rows)
        for malformed in (good+b"x"*512,good+good,good+b"NONZERO-HIDDEN-TAIL"):
            self.replace("reproduce.tar",malformed)
            with self.assertRaises(ValueError):self.run_check()
        # Remove full EOA, tamper a regular member padding byte, and repin.
        last_nonzero=max(i for i,b in enumerate(good) if b)
        no_eoa=good[:((last_nonzero+512)//512)*512]
        self.replace("reproduce.tar",no_eoa)
        with self.assertRaisesRegex(ValueError,"missing TAR end marker"):self.run_check()
        bad=bytearray(good);bad[512+len(rows[0][1])]=1
        self.replace("reproduce.tar",bytes(bad))
        with self.assertRaisesRegex(ValueError,"nonzero TAR member padding"):self.run_check()
        # USTAR ordinary names also validate on their own, no metadata.
        f=io.BytesIO()
        with tarfile.open(fileobj=f,mode="w",format=tarfile.USTAR_FORMAT) as z:
            t=tarfile.TarInfo("reproduce/short");t.size=1;z.addfile(t,io.BytesIO(b"x"))
        self.assertEqual(E.tar_preflight(io.BytesIO(f.getvalue())),[("reproduce/short",tarfile.REGTYPE,1)])
    def test_unexpected_tree_file_and_wrong_binary_abi(self):
        extra=self.root/"extra.txt";extra.write_bytes(b"not admitted")
        with self.assertRaisesRegex(ValueError,"unexpected evidence file"):self.run_check()
        extra.unlink()
        raw=binary(self.name);wrong=raw[:18]+bytes([0,0])+raw[20:]
        self.replace("before-strip.so",wrong);self.replace("relink.so",wrong)
        with self.assertRaisesRegex(ValueError,"wrong raw binary role/ABI"):self.run_check()
    def test_unbounded_or_ambiguous_archive_shape(self):
        for name in ("../x","/x","C:/x","reproduce/x/..","reproduce/x\\y","reproduce/x/"):
            with self.assertRaises(ValueError):E.safe_name(name)
        raw=b"!<arch>\n"+ar_member("a.o/",b"abc")
        actual=E.ar_inventory(io.BytesIO(raw),len(raw))
        self.assertEqual(actual,{8:{"name":"a.o",**meta(b"abc")}})
        with self.assertRaises(ValueError):E.ar_inventory(io.BytesIO(raw[:-1]),len(raw)-1)
if __name__=="__main__":
    main()