"""Offline tests, never Docker, download, build or release."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

import fresh_ffbuild_zlib_component as C
import zlib_proof_boundary as B
from test_archive_compare import archive,record,coff


class Boundaries(unittest.TestCase):
    def fixture(self,root):
        user="1001:1001";digest="a"*64;cid="b"*64
        for name in ("stage","evidence","runner"):(root/name).mkdir()
        mounts=[dict(Type="bind",Destination="/"+name,Source=str((root/name).resolve()),
                     RW=False,Propagation="rprivate") for name in ("stage","evidence","runner")]
        row=dict(Id=cid,Image=C.CONFIG,Config=dict(User=user,Entrypoint=["/bin/bash"],
            Cmd=["/runner/fresh_ffbuild_zlib_container.sh",digest]),
            State=dict(Running=False,Status="created"),Mounts=mounts,HostConfig=dict(
                NetworkMode="none",ReadonlyRootfs=True,Privileged=False,CapDrop=["ALL"],
                SecurityOpt=["no-new-privileges"],LogConfig=dict(Type="none"),Memory=2*1024**3,
                NanoCpus=2_000_000_000,PidsLimit=128,Tmpfs=dict(B.TMPFS),PublishAllPorts=False,IpcMode="private",PidMode=""))
        return row,(cid,C.CONFIG,user,root/"stage",root/"evidence",root/"runner",digest)

    def test_exact_inspect_and_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            row,args=self.fixture(Path(tmp))
            value=B.exact_boundary([row],*args)
            self.assertEqual(value["writable_host_bind_count"],0)
            for key,wrong in (("NetworkMode","bridge"),("ReadonlyRootfs",False),("Privileged",True),
                              ("Memory",0),("PidsLimit",129),("CapDrop",[]),("Tmpfs",{})):
                old=row["HostConfig"][key];row["HostConfig"][key]=wrong
                with self.assertRaises(ValueError):B.exact_boundary([row],*args)
                row["HostConfig"][key]=old
            row["Mounts"][2]["RW"]=True
            with self.assertRaises(ValueError):B.exact_boundary([row],*args)

    def test_wrong_mount_source_or_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            row,args=self.fixture(Path(tmp))
            row["Mounts"][2]["Source"]=str(Path(tmp)/"stage")
            with self.assertRaises(ValueError):B.exact_boundary([row],*args)
            row["Mounts"][2]["Source"]=str((Path(tmp)/"runner").resolve())
            row["Config"]["Cmd"][0]="/stage/unreviewed"
            with self.assertRaises(ValueError):B.exact_boundary([row],*args)

    def test_oci_exact_config_and_bounds(self):
        obj={"schemaVersion":2,"config":{"digest":C.CONFIG},"layers":[{"size":1024,"digest":"sha256:"+"a"*64}]}
        self.assertEqual(C.check_oci(json.dumps(obj).encode()),1024)
        obj["layers"][0]["size"]=C.PULL_CAP+1
        with self.assertRaises(ValueError):C.check_oci(json.dumps(obj).encode())
        obj["layers"][0]["size"]=1024;obj["config"]["digest"]="sha256:"+"b"*64
        with self.assertRaises(ValueError):C.check_oci(json.dumps(obj).encode())

    def test_fixed_iconv_prefix_profile_mask_and_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);row,args=self.fixture(root)
            mask=root/"empty-prefix";mask.mkdir()
            row["Config"].update(Entrypoint=["/usr/bin/python3"],Cmd=["-B","/runner/windows/fresh_ffbuild_iconv_guest.py",args[-1],"capture-prefix"])
            row["Mounts"].append(dict(Type="bind",Destination="/opt/ffbuild",Source=str(mask.resolve()),RW=False,Propagation="rprivate"))
            self.assertEqual(B.exact_boundary([row],*args,profile="libiconv_prefix",prefix_root=mask)["component_profile"],"libiconv_prefix")
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="libiconv_prefix_xz",prefix_root=mask)
            row["Config"]["Cmd"][-1]="capture-prefix-base-xz"
            self.assertEqual(B.exact_boundary([row],*args,profile="libiconv_prefix_xz",prefix_root=mask)["component_profile"],"libiconv_prefix_xz")
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="libiconv_prefix",prefix_root=mask)
            row["Config"]["Cmd"][-1]="capture-prefix"
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="libiconv")
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="libiconv_prefix")
            row["Mounts"][-1]["RW"]=True
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="libiconv_prefix",prefix_root=mask)
            row["Mounts"][-1]["RW"]=False
            (mask/"opaque").write_bytes(b"bad")
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="libiconv_prefix",prefix_root=mask)
        raw=self.stream(limits=B.ICONV_PREFIX_LIMITS)
        self.assertEqual(set(B.parse_output(raw,profile="libiconv_prefix")),set(B.ICONV_PREFIX_LIMITS))
        with self.assertRaises(ValueError):B.parse_output(raw,profile="libiconv")
        with self.assertRaises(ValueError):B.parse_output(self.stream(limits=B.ICONV_LIMITS),profile="libiconv_prefix")

    def test_fixed_libiconv_profile_no_cross_role_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            row,args=self.fixture(Path(tmp))
            row["Config"]["Entrypoint"]=["/usr/bin/python3"]
            row["Config"]["Cmd"]=["-B","/runner/windows/fresh_ffbuild_iconv_guest.py",args[-1]]
            self.assertEqual(B.exact_boundary([row],*args,profile="libiconv")["component_profile"],"libiconv")
            with self.assertRaises(ValueError):B.exact_boundary([row],*args)
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="arbitrary")
            row["Config"]["Cmd"][1]="/runner/windows/other.py"
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="libiconv")
        raw=self.stream(limits=B.ICONV_LIMITS)
        self.assertEqual(set(B.parse_output(raw,profile="libiconv")),set(B.ICONV_LIMITS))
        with self.assertRaises(ValueError):B.parse_output(raw)
        with self.assertRaises(ValueError):B.parse_output(raw,profile="arbitrary")
        with self.assertRaises(ValueError):B.parse_output(self.stream("libz.a",B.ICONV_LIMITS),profile="libiconv")

    @staticmethod
    def stream(extra=None,limits=B.LIMITS):
        out=io.BytesIO()
        with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as t:
            for name in limits:
                info=tarfile.TarInfo(name);raw=b"synthetic";info.size=len(raw);t.addfile(info,io.BytesIO(raw))
            if extra:
                info=tarfile.TarInfo(extra);info.size=1;t.addfile(info,io.BytesIO(b"x"))
        return out.getvalue()

    def test_bounded_fixed_ustar_stream(self):
        raw=self.stream()
        self.assertEqual(set(B.parse_output(raw)),set(B.LIMITS))
        for bad in (self.stream("../escape"),self.stream("libz.a"),raw+b"x"*512,raw[:512]):
            with self.assertRaises(ValueError):B.parse_output(bad)

    def test_receipt_positive_exact_archive_and_guest_list(self):
        ident={"producer_revision":"1"*40,"candidate_version":"1.2.3"}
        pin={"id":1,"digest":"a"*64,"manifest_sha256":"b"*64}
        source={**ident,"source_artifact_id":1,"source_artifact_sha256":"a"*64,"stage_manifest_sha256":"b"*64,
                "schema":"rillframe-windows-fresh-source-consumer-v1","status":"SOURCE_STAGE_AND_LOCAL_INDEX_VERIFIED_NOT_BUILT","libiconv_authentic_index_reconstruction_verified":True,"libiconv_original_commit_body_and_shallow_available":True,"source_stage_unchanged_after_index":True,"source_zip_bytes_verified":True,
                "source_group_materialized_verified":True}
        files={name:b"synthetic" for name in B.LIMITS}
        raw=archive([record(b"a.o/",coff())])
        files.update({"libz.a":raw,"archive-members.txt":b"a.o\n",
                      "archive-architecture.txt":b"a.o: file format pe-x86-64\n"})
        receipt=C.build_receipt(ident,pin,source,files,b"oci","a"*64,{})
        self.assertEqual(receipt["raw_install_archive_sha256"],hashlib.sha256(raw).hexdigest())
        self.assertEqual(receipt["regular_amd64_coff_member_count"],1)
        self.assertIs(receipt["release_authorized"],False)
        self.assertIs(receipt["full_runtime_built"],False)
        self.assertIs(receipt["actual_link_closure_verified"],False)
        source["status"]="SOURCE_STAGE_INTAKE_VERIFIED_NOT_BUILT"
        with self.assertRaisesRegex(ValueError,"Unverified source intake"):C.build_receipt(ident,pin,source,files,b"oci","a"*64,{})
        source["status"]="SOURCE_STAGE_AND_LOCAL_INDEX_VERIFIED_NOT_BUILT"
        files["archive-members.txt"]=b"other.o\n"
        with self.assertRaisesRegex(ValueError,"member list"):C.build_receipt(ident,pin,source,files,b"oci","a"*64,{})
        files["archive-members.txt"]=b"a.o\n";files["archive-architecture.txt"]=b"a.o: file format pe-i386\n"
        with self.assertRaisesRegex(ValueError,"architecture"):C.build_receipt(ident,pin,source,files,b"oci","a"*64,{})

    def test_refuses_malformed_archive_even_with_new_hash(self):
        ident={"producer_revision":"1"*40,"candidate_version":"1.2.3"}
        pin={"id":1,"digest":"a"*64,"manifest_sha256":"b"*64}
        source={**ident,"source_artifact_id":1,"source_artifact_sha256":"a"*64,"stage_manifest_sha256":"b"*64,"schema":"rillframe-windows-fresh-source-consumer-v1","status":"SOURCE_STAGE_AND_LOCAL_INDEX_VERIFIED_NOT_BUILT","libiconv_authentic_index_reconstruction_verified":True,"libiconv_original_commit_body_and_shallow_available":True,"source_stage_unchanged_after_index":True,"source_zip_bytes_verified":True,
                "source_group_materialized_verified":True}
        files={name:b"synthetic" for name in B.LIMITS}
        with self.assertRaises(ValueError):C.build_receipt(ident,pin,source,files,b"oci","a"*64,{})


if __name__=="__main__":unittest.main()
