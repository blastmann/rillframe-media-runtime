"""Default-off Opus profile guard regressions (not a native runtime build)."""
import copy
import hashlib
import unittest
from unittest.mock import patch

import opus_default_off as p
import opus_model_policy as model


def fixtures(members=b"libopus_la-opus_decoder.o\nlibopus_la-celt_decoder.o\nlibopus_la-dec_API.o\n"):
    marker=("\n".join(["rillframe-opus-default-off-v1",*["/* #undef "+x+" */" for x in p.MACROS],
                       "a"*64,p.sha(members)])+"\n").encode()
    inventory={"files":{p.MARKER:{"kind":"file","sha256":p.sha(marker)},
                        p.ARCHIVE:{"kind":"file","sha256":"b"*64}}}
    return marker,members,inventory


class Profile(unittest.TestCase):
    def test_exact_negative_positive_archive_guards(self):
        mark,members,inventory=fixtures()
        proof=p.verify(mark,members,"b"*64,inventory,copy.deepcopy(inventory))
        self.assertEqual(proof["core_decoder_members"],sorted(p.CORE))
        for name in p.OPTIONAL:
            m,files,i=fixtures(members+("libopus_la-"+name+".o\n").encode())
            with self.subTest(name=name), self.assertRaises(ValueError):
                p.verify(m,files,"b"*64,i,i)
        for core in p.CORE:
            m,files,i=fixtures(b"\n".join(x for x in members.splitlines() if core.encode() not in x)+b"\n")
            with self.assertRaises(ValueError):p.verify(m,files,"b"*64,i,i)
        with self.assertRaises(ValueError):p.verify(mark.replace(b"/* #undef ENABLE_DRED */",b"#define ENABLE_DRED 1"),members,"b"*64,inventory,inventory)
        with self.assertRaises(ValueError):p.verify(mark,members+b"other.o\n","b"*64,inventory,inventory)
        with self.assertRaises(ValueError):p.verify(mark,members,"c"*64,inventory,inventory)

    def test_recipe_only_build_changes_and_exact_input(self):
        raw=b'        --disable-extra-programs\n    make install DESTDIR="$FFBUILD_DESTDIR"\n'
        with self.assertRaises(ValueError):p.effective_recipe(raw)
        with patch.object(model,"RECIPE_BLOB",hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()):
            new=p.effective_recipe(raw)
            for flag in p.FLAGS:self.assertEqual(new.count(flag.encode()+b"\n"),1)
            self.assertIn(b'grep -Fx',new)
            self.assertIn(p.MARKER.encode(),new)

    def test_omit_only_exact_model_records(self):
        m,files,i=fixtures();proof=p.verify(m,files,"b"*64,i,i)
        selected=[{"path":name,"type":"file","bytes":n,"content_sha256":digest} for name,(n,digest) in model.MODEL_MEMBERS.items()]
        retained={"path":"src/opus_decoder.c"}
        w={"stage":model.STAGE,"download_command_sha256":model.DOWNLOAD_SHA,
           "model_source_sha256":model.MODEL_ARCHIVE_SHA,"model_source_bytes":model.MODEL_ARCHIVE_BYTES,
           "model_source_url":"https://media.xiph.org/opus/models/opus_data-"+model.MODEL_ARCHIVE_SHA+".tar.gz",
           "opaque_model_checkpoints_verified":True,"public_model_checkpoint_terms_reviewed":False,
           "selected":selected+[retained],"excluded":[]}
        out=p.omit_unused_models(w,proof)
        self.assertEqual(out["selected"],[retained])
        self.assertEqual(out["verified_unused_models"],selected)
        self.assertEqual(len(out["excluded"]),30)
        self.assertFalse(out["public_model_checkpoint_terms_reviewed"])
        with self.assertRaises(ValueError): p.omit_unused_models({**w,"selected":selected[:-1]},proof)
        with self.assertRaises(ValueError): p.omit_unused_models({**w,"model_source_url":"https://example.invalid"},proof)
        with self.assertRaises(ValueError): p.omit_unused_models(w,{**proof,"source_rights_reviewed":True})

if __name__=="__main__":
    unittest.main()
