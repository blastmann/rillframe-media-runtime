"""Synthetic archive layout tests only; no native build or extraction."""
import copy
import hashlib
import pathlib
import tempfile
import unittest
from unittest import mock
import archive_evidence as a


def record(name, data):
    header = (name.encode().ljust(16) + b"0".ljust(12) + b"0".ljust(6)
              + b"0".ljust(6) + b"100644".ljust(8) + str(len(data)).encode().ljust(10) + b"`\n")
    return header + data + (b"\n" if len(data) % 2 else b"")


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path = pathlib.Path(self.tmp.name) / "libavcodec.a"

    def archive(self, raw):
        data = b"!<arch>\n" + raw
        self.path.write_bytes(data)
        return hashlib.sha256(data).hexdigest(), len(data)

    def test_identical_name_candidates_sha_and_offsets(self):
        # Actual successful proof listed two aacencdsp.o occurrences in
        # libavcodec.a; these are synthetic payloads, not that archive's bytes.
        digest,size = self.archive(record("/",b"symbols") + record("aacencdsp.o/",b"first")
                                    + record("aacencdsp.o/",b"second") + record("//",b"long_member_filename.o/\n")
                                    + record("/0",b"third"))
        got=a.archive_candidates(self.path,{"aacencdsp.o","long_member_filename.o"},digest,size)
        self.assertEqual([x["ordinal"] for x in got["aacencdsp.o"]],[0,1])
        self.assertEqual([x["sha256"] for x in got["aacencdsp.o"]], [hashlib.sha256(x).hexdigest() for x in (b"first",b"second")])
        self.assertEqual(got["long_member_filename.o"][0]["ordinal"],2)
        for row in got["aacencdsp.o"] + got["long_member_filename.o"]:
            data=self.path.read_bytes()[row["payload_offset"]:row["payload_offset"]+row["bytes"]]
            self.assertEqual(hashlib.sha256(data).hexdigest(),row["sha256"])

    def test_bsd_extended_payload_excludes_name_bytes(self):
        name=b"long-bsd.o\x00";payload=b"test payload"
        digest,size=self.archive(record(f"#1/{len(name)}",name+payload))
        row=a.archive_candidates(self.path,{"long-bsd.o"},digest,size)["long-bsd.o"][0]
        self.assertEqual(row["payload_offset"],8+60+len(name));self.assertEqual(row["sha256"],hashlib.sha256(payload).hexdigest())

    def test_bad_thin_truncated_and_wrong_name_offset_rejected(self):
        for raw in (b"!<thin>\n",b"!<arch>\n"+record("a.o/",b"abc")[:-1],
                    b"!<arch>\n"+record("//",b"long.o/\n")+record("/1",b"abc")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.path.write_bytes(raw);a.archive_candidates(self.path,{"a.o"},hashlib.sha256(raw).hexdigest(),len(raw))

    def mapped(self):
        digest,size=self.archive(record("aacencdsp.o/",b"first")+record("aacencdsp.o/",b"second"))
        return {"gnu_map_selected_archive_members":[{"path":"libavcodec.a","member":"aacencdsp.o","resolved_path":str(self.path),"sha256":digest,"bytes":size,"member_name_occurrences":2}],"gnu_map_load_records":[{"path":"dll stuff","status":"unresolved_outside_or_missing"},{"path":"other","status":"unresolved_outside_or_missing"}]}

    def test_all_ambiguous_retained_and_fake_resolution_rejected(self):
        mapped=self.mapped();s=a.make_supplement(mapped,{"verified_pinned_ld":False});a.verify_supplement(s,mapped)
        self.assertEqual(s["archive_member_candidates"][0]["status"],"ambiguous_all_candidates_retained")
        self.assertEqual(len(s["archive_member_candidates"][0]["candidates"]),2)
        self.assertEqual([x["status"] for x in s["unresolved_or_synthetic_loads"]],["unresolved","unresolved"])
        for mutate in (lambda x:x["archive_member_candidates"][0]["candidates"].pop(),lambda x:x["archive_member_candidates"][0].update(chosen_occurrence_proven=True),lambda x:x["archive_member_candidates"][0]["candidates"][1].update(ordinal=0)):
            forged=copy.deepcopy(s);mutate(forged)
            with self.assertRaises(ValueError):a.verify_supplement(forged,mapped)
        mapped["gnu_map_selected_archive_members"][0]["member_name_occurrences"]=1
        with self.assertRaisesRegex(ValueError,"independent ar listing"):a.make_supplement(mapped,{"verified_pinned_ld":False})

    def test_alias_emitted_candidate_bound_before_archive_reads(self):
        mapped=self.mapped()
        alias=copy.deepcopy(mapped["gnu_map_selected_archive_members"][0]);alias["path"]="alias/libavcodec.a"
        mapped["gnu_map_selected_archive_members"].append(alias)
        # One physical archive, two occurrences; two logical rows emit four.
        full=a.make_supplement(mapped,{"verified_pinned_ld":False})
        self.assertEqual(len(full["archive_member_candidates"]),2)
        with mock.patch.object(a,"MAX_CANDIDATES",3):
            with self.assertRaisesRegex(ValueError,"Emitted archive candidate count"):
                a.make_supplement(mapped,{"verified_pinned_ld":False},reader=lambda *args: self.fail("archive read despite limit"))
            with self.assertRaisesRegex(ValueError,"Emitted archive candidate count"):
                a.verify_supplement(full,mapped)

    def test_long_name_table_entry_count_is_bounded(self):
        digest,size=self.archive(record("//",b"long_member_first.o/\nlong_member_second.o/\n"))
        with mock.patch.object(a,"MAX_LONG_ENTRIES",1):
            with self.assertRaisesRegex(ValueError,"name table entry count"):
                a.archive_candidates(self.path,set(),digest,size)

    def test_synthetic_only_exact_linker_and_exact_literal(self):
        mapped=self.mapped();tool={"path":"/opt/bin/ld","sha256":"a"*64,"version":a.LD_VERSION+"\n"}
        binding={"verified_pinned_ld":True,"container_image":a.IMAGE,"gcc_selected_ld":tool["path"],"configured_ld":tool["path"],"tool":tool,"no_linker_override":True,"proof_actions_identity":True}
        s=a.make_supplement(mapped,binding);a.verify_supplement(s,mapped)
        self.assertEqual(s["unresolved_or_synthetic_loads"],[{"path":"dll stuff","status":"synthetic_linker_generated","source":a.SYNTHETIC_SOURCE},{"path":"other","status":"unresolved"}])
        self.assertFalse(s["actual_link_closure_verified"]);self.assertFalse(s["release_authorized"])
        for key,value in (("container_image","other"),("no_linker_override",False),("gcc_selected_ld","other")):
            forged=copy.deepcopy(s);forged["linker_identity"][key]=value
            with self.assertRaises(ValueError):a.verify_supplement(forged,mapped)
