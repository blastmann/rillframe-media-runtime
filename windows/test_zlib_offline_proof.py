"""Synthetic-only tests for the fixed zlib proof input and boundary contracts."""
import copy
import io
import tarfile
import subprocess
import sys
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zlib_full_git_tree as z
import zlib_proof_boundary as boundary


def oid(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()


def record(name, raw=b"x", mode=b"100644", kind=b"blob"):
    return mode+b" "+kind+b" "+oid(raw).encode()+b"\t"+name.encode()+b"\0"


class ZlibProof(unittest.TestCase):
    def test_full_blob_tree_not_export_projection(self):
        raw=b"source bytes"
        rows=record(".gitattributes",raw)+record("src/configure",raw,b"100755")
        self.assertEqual(z.parse_tree(rows),[(".gitattributes","100644",oid(raw)),("src/configure","100755",oid(raw))])

    def test_refuses_unsafe_git_modes_paths_duplicate_and_nested_file(self):
        for raw in (record("x",mode=b"120000"),record("x",mode=b"160000",kind=b"commit"),
                    record("../escape"),record(".git/x"),record("C:drive"),record("x")+record("x"),
                    record("x")+record("x/y"),record("x")[:-1]):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                z.parse_tree(raw)

    def test_bound_before_materialization(self):
        with patch.object(z,"MAX_BLOBS",1),self.assertRaises(ValueError):
            z.parse_tree(record("x")+record("y"))

    def test_materialization_content_and_modes(self):
        raw=b"fixture bytes"
        def fake(repo,*args,limit=z.MAX_TREE):
            if args[0]=="rev-parse":
                return (z.TREE if args[1].endswith("^{tree}") else z.COMMIT).encode()+b"\n"
            if args[0]=="ls-tree":
                return record("a",raw)+record("sub/b",raw,b"100755")
            if args[1]=="-s":
                return str(len(raw)).encode()+b"\n"
            return raw
        with tempfile.TemporaryDirectory() as d,patch.object(z,"git",side_effect=fake):
            result=z.materialize(Path(d),Path(d)/"out")
            self.assertEqual(result["tracked_blob_count"],2)
            self.assertEqual((Path(d)/"out/sub/b").read_bytes(),raw)
            self.assertEqual(result["files"][1]["git_mode"],"100755")
            self.assertFalse(result["historical_binary_correspondence_verified"])

    def test_blob_replacement_refuses(self):
        raw=b"fixture bytes"
        def fake(repo,*args,limit=z.MAX_TREE):
            if args[0]=="rev-parse":
                return (z.TREE if args[1].endswith("^{tree}") else z.COMMIT).encode()+b"\n"
            if args[0]=="ls-tree":
                return record("a",raw)
            if args[1]=="-s":
                return str(len(raw)).encode()+b"\n"
            return b"X"*len(raw)
        with tempfile.TemporaryDirectory() as d,patch.object(z,"git",side_effect=fake),self.assertRaisesRegex(ValueError,"identity mismatch"):
            z.materialize(Path(d),Path(d)/"out")

    def test_pinned_recipe_and_static_boundary_contract(self):
        root=Path(__file__).parent
        self.assertEqual(hashlib.sha256((root/"zlib_ffbuild_recipe.sh").read_bytes()).hexdigest(),
                         "6c5b86437a89edb3ee7399a441cc7c036d0a2108b9c94ed8cdf571a3d4ef3556")
        host=(root/"zlib_offline_proof.sh").read_text()
        guest=(root/"zlib_offline_container.sh").read_text()
        self.assertIn("--network none --read-only --cap-drop ALL",host)
        self.assertIn("dst=/stage,readonly",host)
        self.assertIn("dst=/evidence,readonly",host)
        self.assertIn("proof/windows-media-zlib-offline-stage-20261226",host)
        self.assertIn("ffbuild_dockerbuild",guest)
        self.assertIn('"historical_binary_correspondence_verified":False',host)
        self.assertIn('"release_authorized":False',host)


def tar_stream(names=None):
    names=list(boundary.LIMITS) if names is None else names
    buffer=io.BytesIO()
    with tarfile.open(fileobj=buffer,mode="w",format=tarfile.USTAR_FORMAT) as archive:
        for name in names:
            row=tarfile.TarInfo(name)
            raw=b"x"
            row.size=len(raw)
            archive.addfile(row,io.BytesIO(raw))
    return buffer.getvalue()


class BoundaryFixtures(unittest.TestCase):
    def fixture(self,stage,evidence):
        return [{"Id":"exact","Image":"image","Config":{"User":"1001:1001","Entrypoint":["/bin/bash"],"Cmd":["/stage/tools/zlib_offline_container.sh","build","1"*64]},
                 "State":{"Running":False,"Status":"created"},
                 "HostConfig":{"NetworkMode":"none","ReadonlyRootfs":True,"Privileged":False,
                               "CapDrop":["ALL"],"CapAdd":None,"SecurityOpt":["no-new-privileges"],
                               "LogConfig":{"Type":"none"},"Memory":2*1024**3,"NanoCpus":2_000_000_000,
                               "PidsLimit":128,"Tmpfs":copy.deepcopy(boundary.TMPFS),
                               "Devices":[],"DeviceRequests":None,"PortBindings":{},"PublishAllPorts":False,
                               "PidMode":"","IpcMode":"private"},
                 "Mounts":[{"Type":"bind","Source":str(stage.resolve()),"Destination":"/stage",
                            "RW":False,"Propagation":"rprivate"},
                           {"Type":"bind","Source":str(evidence.resolve()),"Destination":"/evidence",
                            "RW":False,"Propagation":"rprivate"}]}]

    def test_exact_boundary_and_unsafe_mutations(self):
        with tempfile.TemporaryDirectory() as d:
            stage=Path(d)/"stage"; stage.mkdir()
            evidence=Path(d)/"evidence"; evidence.mkdir()
            good=self.fixture(stage,evidence)
            verify=lambda rows: boundary.exact_boundary(rows,"exact","image","1001:1001",stage,evidence,"1"*64)
            self.assertEqual(verify(good)["writable_host_bind_count"],0)
            for key,value in (("NetworkMode","bridge"),("ReadonlyRootfs",False),("Privileged",True),
                              ("CapDrop",[]),("SecurityOpt",[]),("Memory",3),("NanoCpus",4),("PidsLimit",True),
                              ("Tmpfs",{"/work":"rw"}),("LogConfig",{"Type":"json-file"}),("PidMode","host"),
                              ("IpcMode","host"),("DeviceRequests",[{}])):
                bad=copy.deepcopy(good); bad[0]["HostConfig"][key]=value
                with self.subTest(key=key),self.assertRaises(ValueError):
                    verify(bad)
            for key,value in (("Source",str(evidence.resolve())),("RW",True),("Propagation","shared"),("Destination","/other")):
                bad=copy.deepcopy(good);bad[0]["Mounts"][0][key]=value
                with self.subTest(key=key),self.assertRaises(ValueError):
                    verify(bad)
            bad=copy.deepcopy(good);bad[0]["Mounts"].append({"Type":"bind","Destination":"/out","Source":str(evidence),"RW":True,"Propagation":"rprivate"})
            with self.assertRaises(ValueError):
                verify(bad)
            bad=copy.deepcopy(good);bad[0]["Config"]["User"]="0:0"
            with self.assertRaises(ValueError):
                verify(bad)

    def test_exact_regular_ustar_and_refusals(self):
        self.assertEqual(set(boundary.parse_output(tar_stream())),set(boundary.LIMITS))
        for raw in (tar_stream(list(boundary.LIMITS)+["extra"]),
                    tar_stream(list(boundary.LIMITS)+["libz.a"]),
                    tar_stream(list(boundary.LIMITS)[:-1]),
                    tar_stream(["../libz.a"]),tar_stream()[:-1],
                    tar_stream()[:-512]+b"x"*512):
            with self.assertRaises((ValueError,tarfile.TarError)):
                boundary.parse_output(raw)
        for kind in (tarfile.SYMTYPE,tarfile.LNKTYPE,tarfile.XHDTYPE,tarfile.GNUTYPE_LONGNAME):
            buffer=io.BytesIO()
            with tarfile.open(fileobj=buffer,mode="w",format=tarfile.USTAR_FORMAT) as archive:
                row=tarfile.TarInfo("libz.a");row.type=kind;row.linkname="/etc/passwd"
                archive.addfile(row)
            with self.assertRaises((ValueError,tarfile.TarError)):
                boundary.parse_output(buffer.getvalue())
        with patch.object(boundary,"MAX_OUTPUT",4),self.assertRaises(ValueError):
            boundary.parse_output(tar_stream())

    @unittest.skipUnless(sys.platform=="linux","GNU tar/descriptor synthetic")
    def test_actual_gnu_ustar_and_fixed_extraction(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); guest=base/"guest"; guest.mkdir()
            for name in boundary.LIMITS:
                (guest/name).write_bytes(name.encode())
            raw=subprocess.check_output(["tar","--format=ustar","-C",str(guest),"-cf","-",*boundary.LIMITS],timeout=10)
            stream=base/"output.tar";stream.write_bytes(raw)
            dest=base/"host"
            boundary.extract_output(stream,dest)
            self.assertEqual({x.name:x.read_bytes() for x in dest.iterdir()},{n:n.encode() for n in boundary.LIMITS})
            alias=base/"alias";alias.symlink_to(stream)
            with self.assertRaises(ValueError):
                boundary.extract_output(alias,base/"rejected")
            self.assertFalse((base/"rejected").exists())

    @unittest.skipUnless(hasattr(__import__("os"),"O_NOFOLLOW"),"Linux no-follow receipt read")
    def test_compare_independent_verification(self):
        with tempfile.TemporaryDirectory() as d:
            guest=Path(d)/"guest"; host=Path(d)/"host"
            guest.write_bytes(b'identical canonical fixture\n');host.write_bytes(guest.read_bytes())
            self.assertTrue(boundary.exact_stage_verification(guest,host))
            host.write_bytes(b'different')
            with self.assertRaises(ValueError):
                boundary.exact_stage_verification(guest,host)


if __name__=="__main__":
    unittest.main()
