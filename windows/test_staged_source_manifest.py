"""Synthetic fixtures only; no network, actual producer sources/tools or build."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import staged_source_manifest as s

REV = "a"*40


def directory(path, mode=0o755):
    return {"role": path.split("/")[0], "path": path, "kind": "directory", "mode": mode}


def file(path, raw=b"x", mode=0o644):
    return {"role": path.split("/")[0], "path": path, "kind": "file", "mode": mode,
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def link(path, target):
    raw = target.encode("utf8")
    return {"role": path.split("/")[0], "path": path, "kind": "symlink", "mode": 0o777,
            "target": target, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def fixture_entries():
    return [directory(role) for role in s.ROLES] + [file(role+"/content") for role in s.ROLES]


def fixture_manifest(extra=()):
    return s.manifest_from_entries(REV, fixture_entries()+list(extra))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class ManifestSchema(unittest.TestCase):
    def test_canonical_exact_identity_and_flags(self):
        obj = fixture_manifest([directory("sources/empty"), link("sources/alias", "content")])
        raw = s.canonical_json(obj)
        self.assertEqual(s.parse_manifest(raw, digest(raw)), obj)
        self.assertTrue(s.compare_manifest(obj, copy.deepcopy(obj)))
        self.assertEqual(obj["counts"], {"files":3,"directories":4,"symlinks":1,"file_bytes":3})
        for key in s.NEGATIVE:
            self.assertIs(obj[key], False)
        for wrong in ("b"*64, digest(raw).upper(), None):
            with self.assertRaises(ValueError):
                s.parse_manifest(raw, wrong)

    def test_missing_extra_mode_digest_and_role(self):
        expected = fixture_manifest()
        for changes in (lambda rows: rows.pop(), lambda rows: rows.append(file("sources/new")),
                        lambda rows: rows.append(directory("sources/new-dir")),
                        lambda rows: next(r for r in rows if r["path"]=="tools/content").update(mode=0o755),
                        lambda rows: next(r for r in rows if r["path"]=="sources/content").update(sha256="b"*64),
                        lambda rows: next(r for r in rows if r["path"]=="sources/content").update(role="tools")):
            rows = copy.deepcopy(expected["entries"])
            changes(rows)
            observed = s.manifest_from_entries(REV, rows)
            with self.assertRaises(ValueError):
                s.compare_manifest(expected, observed)

    def test_wrong_schema_duplicate_keys_noncanonical_and_boolean(self):
        base = fixture_manifest()
        for changes in ({"release_authorized":True}, {"scope":"full_distribution"},
                        {"unexpected":True}, {"recipe_revision":"main"}, {"roles":["sources","recipes"]},
                        {"counts":dict(base["counts"],file_bytes=True)}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                s.validate_manifest(dict(base,**changes))
        malformed = (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}')
        for raw in malformed:
            with self.assertRaises(ValueError):
                s.parse_manifest(raw,digest(raw))
        raw=json.dumps(base,indent=2).encode()
        with self.assertRaises(ValueError):
            s.parse_manifest(raw,digest(raw))
        bad=copy.deepcopy(base)
        bad["entries"][0]["mode"]=False
        with self.assertRaises(ValueError):
            s.validate_manifest(bad)
        with self.assertRaises(ValueError):
            s.validate_manifest(s.manifest_from_entries(REV,fixture_entries()+[file("sources/content")]))

    def test_relative_path_and_special_role_refusal(self):
        for path in ("/sources/absolute","sources/../escape","sources//double","sources/./dot",
                     "sources/adb\\foo", "sources/C:drive", "sources/control\x01",
                     "sources/foo.", "sources/foo ", "sources/.git/config", "unknown/file"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                s.validate_manifest(s.manifest_from_entries(REV,fixture_entries()+[file(path)]))
        with self.assertRaises(ValueError):
            s.validate_manifest(s.manifest_from_entries(REV,fixture_entries()+[file("sources/missing/x")]))
        with self.assertRaises(ValueError):
            s.validate_manifest(s.manifest_from_entries(REV,fixture_entries()+[file("sources/content/x")]))

    def test_internal_relative_symlinks_and_escape_refusal(self):
        objs=fixture_manifest([directory("sources/sub"),file("sources/sub/item"),
                               link("sources/sub/up","../content"),link("sources/subdir","sub"),
                               link("sources/via_dir","subdir/item"),link("sources/via_link","sub/up")])
        self.assertEqual(s.validate_manifest(objs),objs)
        for more in ([link("sources/link","../tools/content")],
                     [link("sources/link","/etc/passwd")],
                     [link("sources/link","missing")],
                     [link("sources/a","b"),link("sources/b","a")],
                     [link("sources/link","content/../content")],
                     [directory("sources/sub"),link("sources/subdir","sub"),
                      link("sources/escape","subdir/../../tools/content")],
                     [link("sources/a","content"),file("sources/a/child")]):
            with self.subTest(more=more), self.assertRaises(ValueError):
                s.validate_manifest(fixture_manifest(more))
        bad=fixture_manifest([link("sources/a","content")])
        row=next(e for e in bad["entries"] if e["kind"]=="symlink")
        row["sha256"]="0"*64
        with self.assertRaises(ValueError):
            s.validate_manifest(bad)

    def test_bounds_and_unsupported_before_tree_open(self):
        with patch.object(s,"MAX_NODES",2), self.assertRaises(ValueError):
            s.validate_manifest(fixture_manifest())
        with patch.object(s,"MAX_TOTAL_BYTES",2), self.assertRaises(ValueError):
            s.validate_manifest(fixture_manifest())
        with patch.object(s,"MAX_MANIFEST",2), self.assertRaises(ValueError):
            s.parse_manifest(b"abc",digest(b"abc"))
        with patch.object(s.sys,"platform","win32"), patch.object(s,"absolute_directory") as start:
            with self.assertRaises(ValueError):
                s.capture("/synthetic/stage",REV)
            start.assert_not_called()


@unittest.skipUnless(sys.platform=="linux","Linux no-follow descriptor tests")
class LinuxStagedTree(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name).absolute()
        self.root=self.base/"stage"
        self.root.mkdir()
        for role in s.ROLES:
            (self.root/role).mkdir()
            (self.root/role/"content").write_bytes(role.encode())
        os.chmod(self.root/"tools/content",0o755)
        self.manifest=self.base/"manifest.json"

    def capture(self):
        raw=s.capture(str(self.root),REV)
        self.manifest.write_bytes(raw)
        return raw

    def test_actual_descriptor_scan_verify_and_late_identity(self):
        (self.root/"sources/empty").mkdir()
        (self.root/"sources/alias").symlink_to("content")
        raw=self.capture()
        obj=s.parse_manifest(raw,digest(raw))
        self.assertEqual(obj["counts"]["symlinks"],1)
        out=s.verify(str(self.root),str(self.manifest),digest(raw))
        self.assertTrue(out["staged_tree_content_verified"])
        self.assertFalse(out["immutable_through_build_verified"])
        self.assertFalse(out["release_authorized"])
        (self.root/"sources/content").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            s.verify(str(self.root),str(self.manifest),digest(raw))

    def test_actual_extra_missing_mode_changes(self):
        raw=self.capture()
        for modify,restore in (
            (lambda:(self.root/"sources/new").write_bytes(b"1"), lambda:(self.root/"sources/new").unlink()),
            (lambda:(self.root/"sources/content").unlink(),lambda:(self.root/"sources/content").write_bytes(b"sources")),
            (lambda:os.chmod(self.root/"tools/content",0o644),lambda:os.chmod(self.root/"tools/content",0o755))):
            modify()
            with self.assertRaises(ValueError):
                s.verify(str(self.root),str(self.manifest),digest(raw))
            restore()

    def test_actual_links_special_files_root_and_external_manifest(self):
        for name,create in (("escape",lambda q:q.symlink_to("../../outside")),
                            ("dangling",lambda q:q.symlink_to("absent")),
                            ("hard",lambda q:os.link(self.root/"sources/content",q)),
                            ("fifo",lambda q:os.mkfifo(q)),
                            (".git",lambda q:q.mkdir())):
            p=self.root/"sources"/name
            create(p)
            with self.subTest(name=name),self.assertRaises((ValueError,OSError)):
                s.capture(str(self.root),REV)
            if p.is_dir() and not p.is_symlink():
                p.rmdir()
            else:
                p.unlink()
        raw=self.capture()
        alias=self.base/"alias"
        alias.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises((ValueError,OSError)):
            s.capture(str(alias),REV)
        linked=self.base/"linked-manifest"
        linked.symlink_to(self.manifest)
        with self.assertRaises((ValueError,OSError)):
            s.verify(str(self.root),str(linked),digest(raw))
        with self.assertRaises(ValueError):
            s.verify(str(self.root),str(self.root/"sources/manifest.json"),digest(raw))

    def test_actual_file_and_group_bounds_before_hash(self):
        with patch.object(s,"MAX_FILE",3), self.assertRaises(ValueError):
            s.capture(str(self.root),REV)
        with patch.object(s,"MAX_NODES",2), self.assertRaises(ValueError):
            s.capture(str(self.root),REV)
        with patch.object(s,"MAX_TOTAL_BYTES",3), self.assertRaises(ValueError):
            s.capture(str(self.root),REV)

    def test_nested_wide_global_discovery_budget_before_payload(self):
        # Old per-directory names+states bound permits both retained sibling
        # lists before even one file has been hashed.
        for directory in (self.root/"sources",self.root/"sources/00"):
            if not directory.exists():
                directory.mkdir()
            for i in range(8):
                (directory/f"z{i}").write_bytes(b"x")
        with patch.object(s,"MAX_NODES",16), patch.object(s,"file_bytes",wraps=s.file_bytes) as payload:
            with self.assertRaisesRegex(ValueError,"entry count exceeds"):
                s.capture(str(self.root),REV)
            # recipes sorts first, then sources/00 before its own files.
            self.assertEqual(payload.call_count,1)

    def test_swapped_fifo_is_never_opened_for_payload(self):
        target=self.root/"sources/content"
        parent=os.open(target.parent,os.O_RDONLY|os.O_DIRECTORY)
        self.addCleanup(os.close,parent)
        named=os.stat(target,follow_symlinks=False)
        target.unlink()
        os.mkfifo(target)
        real_open=os.open
        with patch.object(s.os,"open",wraps=real_open) as calls:
            with self.assertRaisesRegex(ValueError,"Untrusted staged path handle"):
                s.named_open_file(parent,target.name,named,s.mount_id(parent))
            self.assertEqual(calls.call_count,1)
            self.assertTrue(calls.call_args.args[1]&os.O_PATH)

    def test_ancestor_mount_refusal_stops_before_next_component(self):
        real_handle=s.path_handle
        real_local=s.require_local_mount
        seen=[]
        mounts=[]
        def handle(parent,name):
            seen.append(name)
            return real_handle(parent,name)
        def local(mount):
            mounts.append(mount)
            if len(mounts)==2:
                raise ValueError("synthetic nonlocal ancestor")
            return real_local(mount)
        with patch.object(s,"path_handle",side_effect=handle), patch.object(s,"require_local_mount",side_effect=local):
            with self.assertRaisesRegex(ValueError,"nonlocal ancestor"):
                s.capture(str(self.root),REV)
        self.assertEqual(seen,[s.absolute_parts(str(self.root))[0]])

    def test_known_nonlocal_ancestor_refusal_precedes_any_path_handle(self):
        prefix=s.absolute_parts(str(self.root))[0]
        with patch.object(s,"mount_records",return_value=iter([(1,b"/","ext4"),(2,b"/"+prefix.encode(),"fuse.fake")])), patch.object(s,"path_handle") as path:
            with self.assertRaisesRegex(ValueError,"Nonlocal absolute ancestor"):
                s.capture(str(self.root),REV)
            path.assert_not_called()

    def test_ancestor_deadline_before_traversal(self):
        with patch.object(s,"path_handle") as path:
            with self.assertRaisesRegex(ValueError,"time limit"):
                s.capture(str(self.root),REV,deadline=0)
            path.assert_not_called()

    def test_actual_mutation_between_content_metadata_passes(self):
        original=s.scan_pass
        def scan(*args,**kwargs):
            result=original(*args,**kwargs)
            if kwargs["hash_content"]:
                (self.root/"sources/content").write_bytes(b"mutated")
            return result
        with patch.object(s,"scan_pass",side_effect=scan),self.assertRaisesRegex(ValueError,"changed between"):
            s.capture(str(self.root),REV)


if __name__=="__main__":
    unittest.main()
