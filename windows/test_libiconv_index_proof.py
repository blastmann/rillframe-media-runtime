import hashlib
import gzip
import tarfile
from unittest import mock
import libiconv_index_boundary as boundary
import io
from pathlib import Path
import tempfile
import unittest
import zipfile
import libiconv_index_intake as intake
import libiconv_index_guest as guest
import libiconv_index_result as result

class IndexProofTests(unittest.TestCase):
    def test_signed_redirect_exact_and_unknown_rejected(self):
        good="https://productionresultssa1.blob.core.windows.net/actions-results/x?sig=abc"
        self.assertEqual(intake.signed_url(good),good)
        for v in ("http://productionresultssa1.blob.core.windows.net/actions-results/x?sig=abc","https://attacker.invalid/actions-results/x?sig=abc","https://productionresultssa1.blob.core.windows.net.evil.invalid/actions-results/x?sig=abc","https://username@productionresultssa1.blob.core.windows.net/actions-results/x?sig=x","https://productionresultssa1.blob.core.windows.net/other/x?sig=x","https://productionresultssa1.blob.core.windows.net/actions-results/x"):
            with self.assertRaises(ValueError):intake.signed_url(v)
    def test_zip_fixed_names_no_unsafe_materialization(self):
        def z(names):
            b=io.BytesIO()
            with zipfile.ZipFile(b,"w") as f:
                for name in names:f.writestr(name,b"x")
            return b.getvalue()
        self.assertEqual(intake.zipped(z(["a"]),{"a"}),{"a":b"x"})
        for names in (["../a"],["a","b"],["a/"]):
            with self.assertRaises(ValueError):intake.zipped(z(names),{"a"})
    def test_object_and_tree_identity_no_forgery(self):
        with tempfile.TemporaryDirectory() as d:
            objects=Path(d)
            body=b"hello";oid=hashlib.sha1(b"blob 5\0hello").hexdigest()
            self.assertEqual(guest.object_writer(objects,"blob",body,oid),oid)
            with self.assertRaises(ValueError):guest.object_writer(objects,"blob",b"other",oid)
            rows=[("a","100644",oid)]
            expected=guest.stage.tree_hash(rows)
            self.assertEqual(guest.write_trees(objects,rows),expected)
    def test_actual_index_shape_no_nested_unmerged_duplicate(self):
        oid=b"a"*40;good=b"100644 "+oid+b" 0\ta\0"
        self.assertEqual(guest.parse_index(good),{"a":("100644",oid.decode())})
        for bad in (good+good,b"100644 "+oid+b" 1\ta\0",b"100644 "+oid+b" 0\tgnulib/a\0",
                    b"120000 "+oid+b" 0\ta\0",good[:-1]):
            with self.assertRaises(ValueError):guest.parse_index(bad)
    def test_manifest_tar_rejects_extra_before_materialization(self):
        data=b"payload"
        manifest={"entries":[{"path":"sources","mode":0o755,"kind":"directory"},
                             {"path":"sources/a","mode":0o644,"kind":"file","bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}]}
        def make(extra=False):
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode="w",format=tarfile.PAX_FORMAT) as t:
                for n in ("stage","stage/sources"):
                    item=tarfile.TarInfo(n);item.type=tarfile.DIRTYPE;item.mode=0o755;t.addfile(item)
                item=tarfile.TarInfo("stage/sources/a");item.size=len(data);item.mode=0o644;t.addfile(item,io.BytesIO(data))
                if extra:
                    item=tarfile.TarInfo("stage/../escape");item.size=1;t.addfile(item,io.BytesIO(b"x"))
            return out.getvalue()
        raw=make()
        with mock.patch.object(intake,"RAW_TAR_BYTES",len(raw)),mock.patch.object(intake,"RAW_TAR_SHA",hashlib.sha256(raw).hexdigest()):
            intake.pass_tar(gzip.compress(raw),manifest)
            with tempfile.TemporaryDirectory() as d:
                root=Path(d);intake.pass_tar(gzip.compress(raw),manifest,root)
                self.assertEqual((root/"sources/a").read_bytes(),data)
        raw=make(True)
        with mock.patch.object(intake,"RAW_TAR_BYTES",len(raw)),mock.patch.object(intake,"RAW_TAR_SHA",hashlib.sha256(raw).hexdigest()):
            with self.assertRaises(ValueError):intake.pass_tar(gzip.compress(raw),manifest)
    def test_boundary_requires_exact_guest_no_token_writable_mount_or_network(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);st=p/"stage";ev=p/"evidence";st.mkdir();ev.mkdir()
            row={"Id":"c","Image":"i","Config":{"User":"1001:1001","Entrypoint":["/bin/bash"],"Cmd":["-c","exec python3 -B /evidence/tools/libiconv_index_guest.py"],"Env":[]},
                 "State":{"Running":False,"Status":"created"},
                 "HostConfig":{"NetworkMode":"none","ReadonlyRootfs":True,"Privileged":False,"CapDrop":["ALL"],"CapAdd":[],"SecurityOpt":["no-new-privileges"],"LogConfig":{"Type":"none"},"Memory":2*1024**3,"NanoCpus":2000000000,"PidsLimit":128,"Tmpfs":boundary.TMPFS,"Devices":[],"DeviceRequests":[],"PortBindings":{},"PublishAllPorts":False,"PidMode":"","IpcMode":"private"},
                 "Mounts":[{"Type":"bind","Destination":"/stage","Source":str(st.resolve()),"RW":False,"Propagation":"rprivate"},{"Type":"bind","Destination":"/evidence","Source":str(ev.resolve()),"RW":False,"Propagation":"rprivate"}]}
            self.assertEqual(boundary.exact_boundary([row],"c","i","1001:1001",str(st),str(ev))["writable_host_bind_count"],0)
            import copy
            for change in ("network","token","mount","cmd"):
                bad=copy.deepcopy(row)
                if change=="network":bad["HostConfig"]["NetworkMode"]="bridge"
                if change=="token":bad["Config"]["Env"]=["GH_TOKEN=synthetic"]
                if change=="mount":bad["Mounts"][0]["RW"]=True
                if change=="cmd":bad["Config"]["Cmd"]=["-c","autogen.sh"]
                with self.assertRaises(ValueError):boundary.exact_boundary([bad],"c","i","1001:1001",str(st),str(ev))
    def test_unpinned_stage_artifact_refused(self):
        with self.assertRaises(ValueError):intake.validate_materials({"receipt.json":b"{}"},{"receipt.json":b"{}"})
    def test_guest_result_malformed_not_promoted(self):
        with self.assertRaises(ValueError):result.validate({},[],b"")
if __name__=="__main__":unittest.main()
