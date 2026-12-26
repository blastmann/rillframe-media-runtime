"""Synthetic exact regular GNU ar/AMD64 COFF comparisons; no compiler needed."""
import os
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest.mock import patch
import archive_compare as a


def coff(data=b"abcd", timestamp=0,machine=0x8664,flags=0,opt=0,
         raw_ptr=60,raw_size=None,rel_ptr=0,relocs=0,symbols=1,aux=0,sec_flags=0x20,section_name=b".text"):
    n=len(data) if raw_size is None else raw_size
    header=struct.pack("<HHIIIHH",machine,1,timestamp,60+len(data),symbols,opt,flags)
    section=struct.pack("<8sIIIIIIHHI",section_name,0,0,n,raw_ptr,rel_ptr,0,relocs,0,sec_flags)
    symbol=struct.pack("<8sIhHBB",b"func",0,1,0,2,aux)
    return header+section+data+symbol+struct.pack("<I",4)


def record(token,raw,stamp=0,uid=0,gid=0,mode=0o644):
    def field(v,n,octal=False):
        if v is None:return b" "*n
        return (format(v,"o") if octal else str(v)).encode().ljust(n,b" ")
    return token.ljust(16,b" ")+field(stamp,12)+field(uid,6)+field(gid,6)+field(mode,8,True)+field(len(raw),10)+b"`\n"+raw+(b"\n" if len(raw)%2 else b"")


def archive(rows,index=True,long_table=None,width=4):
    # rows are exact regular member records; independently derive offsets.
    table=record(b"//",long_table,None,None,None,None) if long_table is not None else b""
    index_record=b""
    if index:
        symbols=b"".join(("func"+str(i)).encode()+b"\0" for i in range(len(rows)))
        count=len(rows); length=width*(count+1)+len(symbols)
        first=8+60+length+(length&1)+len(table)
        offsets=[]
        for row in rows:
            offsets.append(first);first+=len(row)
        payload=count.to_bytes(width,"big")+b"".join(x.to_bytes(width,"big") for x in offsets)+symbols
        index_record=record(b"/SYM64/" if width==8 else b"/",payload)
    return b"!<arch>\n"+index_record+table+b"".join(rows)


def parse(raw):
    return a.parse_archive(raw,a.sha(raw))


class ArchiveCompare(unittest.TestCase):
    def test_exact_and_typed_false_claims(self):
        raw=archive([record(b"a.o/",coff())])
        out=a.compare(raw,a.sha(raw),raw,a.sha(raw),"raw_install","postprocess_install",a.sha(raw))
        self.assertTrue(out["comparison"]["archive_exact_bytes_equal"])
        self.assertTrue(out["comparison"]["member_order_equal"])
        self.assertTrue(out["historical_reference"]["right_hash_equals_reference"])
        self.assertFalse(out["historical_reference"]["reference_provenance_verified"])
        self.assertTrue(all(out[k] is False for k in a.NEGATIVE))
        self.assertEqual(out["left"]["members"][0]["coff"]["machine_code"],0x8664)
        self.assertEqual(out["left"]["metadata"][0]["symbol_count"],1)

    def test_archive_and_coff_timestamp_payload_and_occurrence_diff(self):
        left=archive([record(b"a.o/",coff(),stamp=1),record(b"a.o/",coff(b"efgh")),
                      record(b"b.o/",coff())])
        right=archive([record(b"b.o/",coff()),record(b"a.o/",coff(timestamp=42),stamp=2),
                       record(b"c.o/",coff())])
        result=a.compare(left,a.sha(left),right,a.sha(right),"raw_install","new_candidate")
        c=result["comparison"];self.assertFalse(c["member_order_equal"]);self.assertFalse(c["archive_exact_bytes_equal"])
        diff={(x["name"],x["occurrence"]):x for x in c["member_diffs"]}
        self.assertEqual(diff[("a.o",0)]["status"],"paired")
        self.assertFalse(diff[("a.o",0)]["archive_timestamp_equal"])
        self.assertFalse(diff[("a.o",0)]["coff_timestamp_equal"])
        self.assertFalse(diff[("a.o",0)]["payload_sha256_equal"])
        self.assertEqual(diff[("a.o",1)]["status"],"left_only")
        self.assertEqual(diff[("c.o",0)]["status"],"right_only")
        self.assertTrue(diff[("b.o",0)]["payload_sha256_equal"])
        self.assertIsNone(result["historical_reference"]["left_hash_equals_reference"])

    def test_metadata_only_change_is_not_exact_archive_equality(self):
        left=archive([record(b"a.o/",coff(),stamp=1)])
        right=archive([record(b"a.o/",coff(),stamp=2)])
        receipt=a.compare(left,a.sha(left),right,a.sha(right),"new_candidate","historical_input",a.sha(right))
        c=receipt["comparison"]
        self.assertTrue(c["all_occurrence_payloads_equal"])
        self.assertFalse(c["all_occurrence_headers_equal"])
        self.assertFalse(c["archive_exact_bytes_equal"])
        self.assertFalse(receipt["historical_binary_correspondence_verified"])
        self.assertFalse(receipt["roles_provenance_verified"])

    def test_gnu_long_names_and_symbol_index_64(self):
        long=b"very_long_object_member_name.o/\n"
        for width in (4,8):
            raw=archive([record(b"/0",coff())],long_table=long,width=width)
            obj=parse(raw)
            self.assertEqual(obj["members"][0]["name"],"very_long_object_member_name.o")
            self.assertEqual(obj["metadata"][0]["offset_width"],width)

    def test_combined_special_metadata_bound(self):
        long=b"very_long_object_member_name.o/\n"
        raw=archive([record(b"/0",coff())],long_table=long)
        parsed=parse(raw)
        self.assertTrue(all(x["bytes"]<=32 for x in parsed["metadata"]))
        self.assertGreater(sum(x["bytes"] for x in parsed["metadata"]),32)
        with patch.object(a,"MAX_METADATA",32),self.assertRaisesRegex(ValueError,"aggregate special metadata"):
            parse(raw)

    def test_ordinary_coff_import_thunk_semantics_not_classified(self):
        # An ordinary COFF object can contain .idata$ sections; header
        # shape alone does not classify import thunk semantics.
        raw=archive([record(b"thunk.o/",coff(section_name=b".idata$4"))])
        out=a.compare(raw,a.sha(raw),raw,a.sha(raw),"new_candidate","historical_input")
        self.assertTrue(out["comparison"]["archive_exact_bytes_equal"])
        self.assertFalse(out["ordinary_coff_import_thunk_classification_verified"])
        self.assertFalse(out["coff_link_semantics_verified"])

    def test_reject_malformed_archive_structures(self):
        row=record(b"a.o/",coff())
        good=archive([row])
        # Header magic/truncation, unsafe names, thin/BSD/links, trailing,
        # GNU index offset that points to an object payload rather than header.
        bad_index=bytearray(good);bad_index[72:76]=(123).to_bytes(4,"big")
        for bad in (good+b"x",good[:-1],b"!<thin>\n"+good[8:],b"!<arch>\n",
                    archive([record(b"../x/",coff())],False),
                    archive([record(b"a\\b/",coff())],False),
                    archive([record(b"#1/4",coff())],False),
                    archive([record(b"a.o/",coff(),mode=0o120777)],False),
                    archive([record(b"/1",coff())],False,long_table=b"long_file.o/\n"),
                    archive([record(b"/0",coff())],False,long_table=b"unterminated"),
                    bytes(bad_index),b"!<arch>\n"+row[:58]+b"XX"+row[60:]):
            with self.subTest(bad=bad[:40]),self.assertRaises((ValueError,UnicodeError)):
                parse(bad)
        odd=record(b"a.o/",coff(b"abc"))
        with self.assertRaises(ValueError):
            parse(b"!<arch>\n"+odd[:-1]+b"X")

    def test_reject_unsupported_or_malformed_coff(self):
        for body in (coff(machine=0x14c),coff(opt=1),coff(flags=0x2002),
                     coff(raw_ptr=1),coff(raw_size=100000),coff(rel_ptr=60,relocs=1),
                     coff(sec_flags=0x01000020),coff(aux=1),coff()+b"x",
                     b"MZ"+b"\0"*40,b"\0\0\xff\xff"+b"\0"*30):
            with self.subTest(body=body[:20]),self.assertRaises(ValueError):
                parse(archive([record(b"a.o/",body)],False))

    def test_digest_and_output_bounds(self):
        raw=archive([record(b"a.o/",coff())])
        with self.assertRaises(ValueError):
            a.parse_archive(raw,"0"*64)
        with self.assertRaises(ValueError):
            a.compare(raw,a.sha(raw),raw,a.sha(raw),"other","new_candidate")
        with patch.object(a,"MAX_ARCHIVE",16),self.assertRaises(ValueError):
            parse(raw)
        with patch.object(a,"MAX_MEMBERS",1),self.assertRaises(ValueError):
            parse(archive([record(b"a.o/",coff()),record(b"b.o/",coff())]))
        with patch.object(a,"MAX_TOTAL_SECTIONS",1),self.assertRaises(ValueError):
            parse(archive([record(b"a.o/",coff()),record(b"b.o/",coff())]))
        with patch.object(a,"MAX_OUTPUT",10),self.assertRaises(ValueError):
            a.compare(raw,a.sha(raw),raw,a.sha(raw),"raw_install","new_candidate")
        with self.assertRaises(ValueError):
            a.parse_archive(raw,a.sha(raw),deadline=0)

    @unittest.skipUnless(os.name=="posix" and hasattr(os,"O_PATH"),"Linux held input")
    def test_actual_held_read_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"archive.a";raw=archive([record(b"a.o/",coff())]);p.write_bytes(raw)
            self.assertEqual(a.read_archive(str(p),time.monotonic()+10),raw)
            link=Path(d)/"alias.a";link.symlink_to(p)
            with self.assertRaises((ValueError,OSError)):
                a.read_archive(str(link),time.monotonic()+10)


if __name__=="__main__":
    unittest.main()
