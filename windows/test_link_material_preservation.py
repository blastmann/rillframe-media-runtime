import hashlib
from pathlib import Path
import tempfile
import unittest

import archive_evidence
import link_material_preservation as p


class PreservationTests(unittest.TestCase):
    def test_actual_post_build_bytes_and_ambiguity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            a=root/"libfoo.a";a.write_bytes(b"x"*256)
            h=hashlib.sha256(a.read_bytes()).hexdigest()
            def member(name,count):
                return {"path":"libfoo.a","member":name,"resolved_path":str(a),
                        "sha256":h,"bytes":256,"member_name_occurrences":count,
                        "status":"archive_bytes_and_unique_member_name_observed" if count==1 else "unresolved_absent_or_ambiguous_member"}
            mapped={"gnu_map_selected_archive_members":[member("a.o",2),member("b.o",2),member("c.o",1),member("d.o",0)],
                    "gnu_map_load_records":[{"path":"libfoo.a","resolved_path":str(a),"sha256":h,"bytes":256}]}
            hs=lambda x:hashlib.sha256(x).hexdigest()
            cap=lambda ordinal,header,h:{"ordinal":ordinal,"header_offset":header,"payload_offset":header+60,"bytes":1,"sha256":h}
            table={"a.o":[cap(0,8,hs(b"x")),cap(1,70,hs(b"x"))],
                   "b.o":[cap(0,8,hs(b"x")),cap(1,70,hs(b"y"))],
                   "c.o":[cap(0,8,hs(b"x"))],"d.o":[]}
            def reader(path,wanted,sha,bytes):return {k:table[k] for k in wanted}
            s=archive_evidence.make_supplement(mapped,{"verified_pinned_ld":False},reader=reader)
            result=p.inventory(mapped,s,{"direct_build":root})
            self.assertEqual(result["material_count"],1)
            self.assertEqual(result["selected_member_class_counts"],{
                "ambiguous_occurrence_identical_payload_digest":1,"ambiguous_occurrence_distinct_payload_digest":1,
                "single_name_candidate_unproven":1,"unresolved_no_candidate":1})
            self.assertFalse(result["exact_selected_occurrences_verified"])
            self.assertFalse(result["raw_materials_retained"])
            self.assertFalse(result["release_authorized"])
            a.write_bytes(b"y"*256)
            with self.assertRaises(ValueError):p.inventory(mapped,s,{"direct_build":root})
            with self.assertRaises(ValueError):p.inventory(mapped,s,{"other":root/"not-root"})
    def test_workflow_actual_existing_candidate_path(self):
        s=(Path(__file__).parent.parent/"build.sh").read_text()
        self.assertLess(s.index('verify-pointer'),s.index('link_material_preservation.py'))
        self.assertLess(s.index('link_material_preservation.py'),s.index('candidate_manifest.py" "$root/out"'))


if __name__=="__main__": unittest.main()
