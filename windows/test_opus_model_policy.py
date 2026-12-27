import hashlib
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import consumer_package as package
import opus_model_policy as opus
import public_source_policy as policy
import special_source_policy as special
import whole_candidate_handoff as handoff


def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args]).decode().strip()


def create(root):
    git(root,"init","-q")
    git(root,"config","core.autocrlf","false")
    git(root,"config","user.email","fixture@example.invalid")
    git(root,"config","user.name","fixture")
    for name,raw in {"autogen.sh":b"fixture\n","COPYING":b"fixture license\n",
                     "dnn/download_model.sh":b"fixture\n","configure.ac":b"fixture\n"}.items():
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    git(root,"add",".");git(root,"commit","-q","-m","fixture")
    return git(root,"rev-parse","HEAD"),git(root,"rev-parse","HEAD^{tree}")


def model_fixture(root):
    data={**{f"dnn/data_{n}.c":f"const int model_{n}=1;\n".encode() for n in range(21)},
          **{f"dnn/models/checkpoint_{n}.pth":b"PK\x03\x04opaque-fixture-"+str(n).encode() for n in range(9)}}
    raw=io.BytesIO()
    with tarfile.open(fileobj=raw,mode="w:gz") as t:
        for name,blob in data.items():
            item=tarfile.TarInfo(name);item.size=len(blob);t.addfile(item,io.BytesIO(blob))
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(blob)
    archive=raw.getvalue();sha=hashlib.sha256(archive).hexdigest()
    (root/("opus_data-"+sha+".tar.gz")).write_bytes(archive)
    members={name:(len(blob),hashlib.sha256(blob).hexdigest()) for name,blob in data.items()}
    return sha,len(archive),members


def archive_selected(root,out):
    with tarfile.open(out,"w:xz") as t:
        for path in sorted(root.rglob("*")):
            relative=path.relative_to(root)
            if path.is_file() and ".git" not in relative.parts:t.add(path,arcname=relative.as_posix(),recursive=False)


class ModelSourceChecks(unittest.TestCase):
    def test_real_model_manifest_exact_count_bytes_and_types(self):
        self.assertEqual(len(opus.MODEL_MEMBERS),30)
        self.assertEqual(sum(n for n,_ in opus.MODEL_MEMBERS.values()),197024883)
        self.assertEqual(sum(x.endswith(".pth") for x in opus.MODEL_MEMBERS),9)
        self.assertEqual(sum(x.endswith((".c",".h")) for x in opus.MODEL_MEMBERS),21)
        self.assertTrue(all(policy.SHA.fullmatch(sha) for _,sha in opus.MODEL_MEMBERS.values()))
        pin=policy.public_pins(Path(__file__).with_name("public-source-origin-pins.json"))["explicit_origin_candidates"][opus.STAGE]
        self.assertEqual(pin["download_command_sha256"],opus.DOWNLOAD_SHA)
        self.assertEqual(pin["model_source_sha256"],opus.MODEL_ARCHIVE_SHA)

    def test_exact_model_selected_checkpoint_and_consumer_tar_binding(self):
        with tempfile.TemporaryDirectory() as d:
            top=Path(d);root=top/"acquisition";root.mkdir();create(root)
            attrs=b"*.txt eol=crlf\n";(root/".gitattributes").write_bytes(attrs)
            batch=b"@echo off\necho fixture\n";(root/"fixture-win.txt").write_bytes(batch)
            git(root,"add",".gitattributes","fixture-win.txt");git(root,"commit","-q","-m","explicit checkout fixture")
            commit,tree=git(root,"rev-parse","HEAD"),git(root,"rev-parse","HEAD^{tree}")
            (root/"fixture-win.txt").write_bytes(batch.replace(b"\n",b"\r\n"))
            checkout=("https://example.invalid/opus",commit,
                {".gitattributes":(git(root,"rev-parse","HEAD:.gitattributes"),hashlib.sha256(attrs).hexdigest())},
                {"fixture-win.txt":(git(root,"rev-parse","HEAD:fixture-win.txt"),hashlib.sha256((root/"fixture-win.txt").read_bytes()).hexdigest())})
            sha,size,members=model_fixture(root)
            (root/"package_version").write_bytes(opus.version_bytes("unknown"))
            (root/"configure").write_bytes(b"known generated output")
            (root/"autom4te.cache").mkdir();(root/"autom4te.cache"/"output.0").write_bytes(b"generated cache")
            (root/"autom4te.cache"/"unknown").write_bytes(b"not approved")
            (root/"arbitrary-generated.txt").write_bytes(b"not approved")
            repo,_=special.identity(root,commit,tree=tree)
            pin={"download_command_sha256":opus.DOWNLOAD_SHA,"model_source_sha256":sha,
                 "autogen_git_blob":git(root,"rev-parse","HEAD:autogen.sh"),"origin":"https://example.invalid/opus",
                 "model_source_url":"https://media.xiph.org/opus/models/opus_data-"+sha+".tar.gz"}
            pins={"explicit_origin_candidates":{opus.STAGE:pin}}
            with patch.multiple(opus,COMMIT=commit,TREE=tree,MODEL_ARCHIVE_SHA=sha,
                                MODEL_ARCHIVE_BYTES=size,MODEL_MEMBERS=members), \
                 patch.dict(policy.PINNED_CRLF_CHECKOUTS,{(opus.STAGE,"."):checkout}):
                proof=opus.witness(root,opus.STAGE,opus.DOWNLOAD_SHA,[repo],pins)
                self.assertFalse(proof["tracked_selection_complete"])
                self.assertFalse(proof["public_model_checkpoint_terms_reviewed"])
                self.assertTrue(proof["opaque_model_checkpoints_verified"])
                selected={x["path"] for x in proof["selected"]}
                self.assertTrue(set(members)<=selected)
                excluded={x["path"] for x in proof["excluded"]}
                self.assertIn("configure",excluded)
                self.assertIn("autom4te.cache/output.0",excluded)
                self.assertNotIn("autom4te.cache/unknown",excluded)
                self.assertNotIn("arbitrary-generated.txt",excluded)
                self.assertIn("package_version",selected)
                self.assertIn("COPYING",selected)
                self.assertIn("fixture-win.txt",selected)
                batch_record=next(x for x in proof["selected"] if x["path"]=="fixture-win.txt")
                self.assertEqual(batch_record["content_sha256"],checkout[3]["fixture-win.txt"][1])
                self.assertNotIn("fixture-win.txt",excluded)
                source=top/"source.tar.xz";archive_selected(root,source)
                dest=top/"filtered.tar.xz"
                result=package.source_without_git(source,handoff.file_identity(source),dest,proof)
                self.assertEqual(result["unknown_payload_member_count"],2)
                with tarfile.open(dest,"r:xz") as t:
                    self.assertEqual(set(t.getnames()),selected)
                    self.assertEqual(t.extractfile("fixture-win.txt").read(),batch.replace(b"\n",b"\r\n"))
                    self.assertNotIn("opus_data-"+sha+".tar.gz",t.getnames())
                    checkpoint=next(x for x in members if x.endswith(".pth"))
                    self.assertEqual(hashlib.sha256(t.extractfile(checkpoint).read()).hexdigest(),members[checkpoint][1])
                (root/checkpoint).write_bytes(b"PK\x03\x04tampered")
                second=top/"tampered.tar.xz";archive_selected(root,second)
                with self.assertRaises(ValueError):
                    package.source_without_git(second,handoff.file_identity(second),top/"bad.tar.xz",proof)
                with self.assertRaises(ValueError):
                    opus.witness(root,opus.STAGE,opus.DOWNLOAD_SHA,[repo],pins)

    def test_unlisted_nested_archive_and_wrong_stage_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            blob=b"PK\x03\x04opaque"
            name="dnn/models/other.pth";digest=hashlib.sha256(blob).hexdigest()
            source=root/"nested.tar.xz"
            with tarfile.open(source,"w:xz") as t:
                item=tarfile.TarInfo(name);item.size=len(blob);item.mode=0o644;t.addfile(item,io.BytesIO(blob))
            record={"path":name,"type":"file","mode":0o644,"bytes":len(blob),"content_sha256":digest,"link_target":None}
            witness={"schema":policy.SCHEMA,"status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION",
                     "stage":opus.STAGE,"download_command_sha256":opus.DOWNLOAD_SHA,
                     "model_source_sha256":opus.MODEL_ARCHIVE_SHA,"model_source_bytes":opus.MODEL_ARCHIVE_BYTES,
                     "source_rights_reviewed":False,"complete_corresponding_source_verified":False,
                     "opaque_model_checkpoints_verified":True,"public_model_checkpoint_terms_reviewed":False,
                     "selected":[record],"excluded":[]}
            with self.assertRaisesRegex(ValueError,"unreviewed nested archive payload"):
                package.source_without_git(source,handoff.file_identity(source),root/"filtered.tar.xz",witness)
            with patch.dict(opus.MODEL_MEMBERS,{name:(len(blob),digest)}):
                with self.assertRaisesRegex(ValueError,"unreviewed nested archive payload"):
                    package.source_without_git(source,handoff.file_identity(source),root/"wrongstage.tar.xz",{**witness,"stage":"not-opus"})
                with self.assertRaisesRegex(ValueError,"unreviewed nested archive payload"):
                    package.source_without_git(source,handoff.file_identity(source),root/"wrongsha.tar.xz",{**witness,"model_source_sha256":"0"*64})

    def test_version_bound_to_real_git_describe(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);create(root)
            path=root/"package_version"
            path.write_bytes(opus.version_bytes("unknown"))
            self.assertEqual(opus.version_file(root)["bytes"],len(path.read_bytes()))
            git(root,"tag","v1.2.3")
            with self.assertRaises(ValueError):opus.version_file(root)
            path.write_bytes(opus.version_bytes("1.2.3"))
            self.assertEqual(opus.version_file(root)["content_sha256"],hashlib.sha256(path.read_bytes()).hexdigest())
            path.write_bytes(b'AUTO_UPDATE=yes\nPACKAGE_VERSION="$(unsafe)"\n')
            with self.assertRaises(ValueError):opus.version_file(root)
            with self.assertRaises(ValueError):opus.version_bytes("x;foo")

    def test_model_archive_checksum_and_unknown_model_members_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);sha,size,members=model_fixture(root)
            with patch.multiple(opus,MODEL_ARCHIVE_SHA=sha,MODEL_ARCHIVE_BYTES=size,MODEL_MEMBERS=members):
                selected,_=opus.archive_and_models(root,{"model_source_sha256":sha,"model_source_url":"https://media.xiph.org/opus/models/opus_data-"+sha+".tar.gz"})
                self.assertEqual(len(selected),30)
                (root/("opus_data-"+sha+".tar.gz")).write_bytes(b"tampered")
                with self.assertRaises(ValueError):opus.archive_and_models(root,{"model_source_sha256":sha,"model_source_url":"https://media.xiph.org/opus/models/opus_data-"+sha+".tar.gz"})


if __name__=="__main__":
    unittest.main()
