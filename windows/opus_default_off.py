"""Pinned default-off Opus optional-model profile. No model data is executed."""
from __future__ import annotations

import hashlib
import re

import opus_model_policy as model

MACROS = ("ENABLE_DRED", "ENABLE_DEEP_PLC", "ENABLE_OSCE", "ENABLE_OSCE_BWE",
          "ENABLE_OSCE_TRAINING_DATA", "ENABLE_LOSSGEN")
FLAGS = ("--disable-dred", "--disable-deep-plc", "--disable-osce",
         "--disable-osce-training-data", "--disable-lossgen")
MARKER = "share/rillframe/opus-default-off.txt"
ARCHIVE = "lib/libopus.a"
EFFECTIVE_RECIPE_SHA = "67117e5fd587788057c27b7342fecbfecdde683d29010ea2ca6f40f1914dd6d3"
PROOF = "source-policy/opus-default-off.json"
# Exact optional source basenames in the pinned public lpcnet_sources.mk.
OPTIONAL = frozenset("""nnet nnet_default parse_lpcnet_weights burg freq lpcnet_tables
fargan fargan_data lpcnet_enc lpcnet_plc plc_data pitchdnn pitchdnn_data
dred_rdovae_enc dred_rdovae_enc_data dred_rdovae_dec dred_rdovae_dec_data
dred_rdovae_stats_data dred_encoder dred_coding dred_decoder osce osce_features
nndsp lace_data nolace_data bbwenet_data lossgen lossgen_data
x86_dnn_map nnet_avx2 nnet_sse4_1 nnet_sse2 arm_dnn_map nnet_dotprod nnet_neon""".split())
CORE = frozenset(("opus_decoder", "celt_decoder", "dec_API"))

def need(ok, why):
    if not ok:
        raise ValueError(why)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def effective_recipe(raw):
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==model.RECIPE_BLOB,
         "Opus exact original recipe identity")
    text=raw.decode("utf-8")
    anchor="        --disable-extra-programs\n"
    install='    make install DESTDIR="$FFBUILD_DESTDIR"\n'
    need(text.count(anchor)==text.count(install)==1,"Opus exact recipe seams")
    text=text.replace(anchor,anchor+"".join("        "+flag+"\n" for flag in FLAGS))
    guard='    mkdir -p "$FFBUILD_DESTPREFIX/share/rillframe"\n'
    guard+='    {\n        printf "%s\\n" rillframe-opus-default-off-v1\n'
    for macro in MACROS:
        guard+=f"        grep -Fx '/* #undef {macro} */' config.h || return 1\n"
    guard+='        sha256sum config.h | cut -d " " -f 1\n'
    guard+='        "${AR:-${FFBUILD_CROSS_PREFIX}ar}" t "$FFBUILD_DESTPREFIX/lib/libopus.a" | sha256sum | cut -d " " -f 1\n'
    guard+='    } > "$FFBUILD_DESTPREFIX/'+MARKER+'" || return 1\n'
    return text.replace(install,install+guard).encode("utf-8")

def verify(marker, archive_members, archive_sha, before, after):
    need(len(marker)<=4096 and len(archive_members)<=256*1024,"Opus proof size")
    lines=marker.decode("ascii").splitlines()
    need(lines[:7]==["rillframe-opus-default-off-v1",*["/* #undef "+x+" */" for x in MACROS]]
         and len(lines)==9 and all(re.fullmatch("[0-9a-f]{64}", x) for x in lines[7:]),
         "Opus effective config does not prove default-off")
    need(sha(archive_members)==lines[8],"Opus archive member list changed after install")
    members=archive_members.decode("ascii").splitlines()
    need(0<len(members)<=4096 and all(re.fullmatch(r"[A-Za-z0-9_.+-]+\.o",x) for x in members),
         "Opus static archive has unrecognized members")
    stems={re.sub(r"^libopus_la-","",x[:-2]) for x in members}
    need(CORE<=stems and not OPTIONAL&stems,"Opus core decoder missing or optional model object linked")
    for inventory in (before,after):
        files=inventory["files"]
        for name, digest in ((MARKER,sha(marker)),(ARCHIVE,archive_sha)):
            row=files.get(name,{})
            need(row.get("kind")=="file" and row.get("sha256")==digest,"Opus prefix identity")
    return {"schema":"rillframe-opus-default-off-v1","config_sha256":lines[7],
            "archive_members_sha256":lines[8],"archive_sha256":archive_sha,
            "marker_sha256":sha(marker),"archive_member_count":len(members),
            "disabled_macros":list(MACROS),"core_decoder_members":sorted(CORE),
            "source_rights_reviewed":False,"complete_corresponding_source_verified":False}
def omit_unused_models(witness, proof):
    """Only call after same-run actual archive/config and prefix verification."""
    need(witness.get("stage")==model.STAGE and witness.get("download_command_sha256")==model.DOWNLOAD_SHA
         and witness.get("model_source_sha256")==model.MODEL_ARCHIVE_SHA
         and witness.get("model_source_url")=="https://media.xiph.org/opus/models/opus_data-"+model.MODEL_ARCHIVE_SHA+".tar.gz"
         and witness.get("model_source_bytes")==model.MODEL_ARCHIVE_BYTES
         and witness.get("opaque_model_checkpoints_verified") is True
         and witness.get("public_model_checkpoint_terms_reviewed") is False
         and proof.get("schema")=="rillframe-opus-default-off-v1"
         and proof.get("disabled_macros")==list(MACROS)
         and proof.get("core_decoder_members")==sorted(CORE)
         and proof.get("source_rights_reviewed") is False
         and proof.get("complete_corresponding_source_verified") is False,
         "Opus model omission requires exact verified default-off profile")
    removed=[row for row in witness["selected"] if row["path"] in model.MODEL_MEMBERS]
    need(len(removed)==len(model.MODEL_MEMBERS) and {row["path"] for row in removed}==set(model.MODEL_MEMBERS)
         and all(row["type"]=="file" and (row["bytes"],row["content_sha256"])==model.MODEL_MEMBERS[row["path"]] for row in removed),
         "Opus model omission source identity")
    excluded=[{**row,"reason":"verified_unused_default_off_model_archive"} if row["path"]=="opus_data-"+model.MODEL_ARCHIVE_SHA+".tar.gz" else row for row in witness["excluded"]]
    return {**witness,"selected":[row for row in witness["selected"] if row["path"] not in model.MODEL_MEMBERS],
            "excluded":sorted(excluded+[{"path":row["path"],"reason":"verified_unused_default_off_model"} for row in removed],key=lambda r:r["path"]),
            "verified_unused_models":removed}
