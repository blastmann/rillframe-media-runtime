"""Exact Opus source/model input policy for pinned FFBuild acquisition.

The model data TAR is public. Verified C/H compile inputs enter the candidate
source companion. Exact public checkpoint inputs to the tracked
weight-export scripts may also be retained as opaque bytes, never deserialized
or recursively unpacked. Checkpoint-specific terms remain unresolved. Exact original source
TAR and generated-member bytes are independently bound by the existing
consumer source filter.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess

import public_source_policy as policy
import special_source_policy as special

STAGE="50-libopus"
COMMIT="02ba31e11009478dfde4a0604f2e56a8cefd7548"
TREE="4a594a36d31d7bccd14f0d34b474af5edd223b64"
MODEL_ARCHIVE_SHA="a5177ec6fb7d15058e99e57029746100121f68e4890b1467d4094aa336b6013e"
DOWNLOAD_SHA="5770953017fb5eec4340cf7320e60fc67883131b702b5601578c443160cbfe75"
RECIPE="scripts.d/50-libopus.sh"
RECIPE_BLOB="0a19a47e778c59c4d69eb4c458a65db221df7d13"
MODEL_ARCHIVE_BYTES=134_674_421
# Observed independently from the exact public tar SHA a5177ec6…; 30 ordinary
# files, 197,024,883 bytes. Checkpoints are retained only as exact opaque bytes.
MODEL_MEMBERS={
    "dnn/models/lace_v2.pth":(1232913,"a2cfe701a6bdd964cd765466cfa0a4ef300e525d5b334638e7a5f9d8fb18ab9a"),
    "dnn/models/nolace_v2.pth":(41667053,"d910ad4e19dbab039bd4ee254062e08a536b30433a20a99b03893b01ee1b14f5"),
    "dnn/models/nolace_160_v2.pth":(30375149,"0c6f0d8be097ba36542f413d27aa785e4a1f47655243fc032ab44a76c9c28dfb"),
    "dnn/models/bbwenet_v2.pth":(17396581,"a6c35c3efc53fc1b125dee1724298e2aa88c72da75bd44bdde77ebac0ce64fd0"),
    "dnn/models/fargan_sq1Ab_adv_50.pth":(13775086,"2eb56f36f71f246174d769658b5712fa81214650bd425cf050c740c8d6b4464c"),
    "dnn/models/rdovae_aug3b26d_d4096.pth":(3825386,"4ddc14213fd5d99d06e499fa6fb160406a49ea725427555a847f1224c8325153"),
    "dnn/models/plc4ar_16.pth":(1679900,"a6de2aded9575a3c043b3129bf2951f8696ee6555266a59f1589e58335cf041f"),
    "dnn/models/pitch_vsmallconv1.pth":(268715,"cbe2e9973d7aff8fff4349acfba8355499f47e64cafd4ff7cb4e11cecf8eb23a"),
    "dnn/models/lossgen3_2000.pth":(27770,"baeb73129dce7b4e7f9c0f2d9449dc286277696ffd77699e38daaf59d1bcca87"),
    "dnn/lace_data.c":(8122540,"ec16b05efe06199daa511ea4ccbafe922d2869142403753115f5c2e2764322b5"),
    "dnn/lace_data.h":(3558,"d1c5a3785d621d8f64a6474b4a2ccefa5c815edf94b0295460585cbb242a6b18"),
    "dnn/nolace_data.c":(22230714,"2cc33d95fd83401b22d2001c4b056751d96007309363cb0361e4d77ec75c13e2"),
    "dnn/nolace_data.h":(8930,"6f09e1e96ec08da3cc279acba26e965532f473f97a3207f4e0ff3578eb1917a6"),
    "dnn/fargan_data.c":(21978624,"68ba6e8731007f7184be862d7d1afe4cef096a7c9bcbfa115962340f725e004c"),
    "dnn/fargan_data.h":(1844,"402e691f4975d6d156903f0fe12da3385e20ec6dd6155c3387e9dad536f654cd"),
    "dnn/pitchdnn_data.c":(1788613,"b086f190fbba4179bc4995169910a0178b0be608a608800d2090ddbf64b42b3e"),
    "dnn/pitchdnn_data.h":(795,"55b4f52dafae0f5599c4bfa4afa9f71411da42bb16536e602f857e55de0e4164"),
    "dnn/plc_data.c":(11253223,"c4749556aff81d3cae6ca180e568832cfdcb21b352964dac915f09e24ede2a34"),
    "dnn/plc_data.h":(683,"b0db9231882cc347e9e65246188a633ff5484d5450f7cd5e66b37ac56306c71d"),
    "dnn/dred_rdovae_constants.h":(560,"5df7e762f6a55299879f7626535451cfc7c9396c30ce754fa3dd364ca26ac543"),
    "dnn/dred_rdovae_stats_data.h":(665,"d6ac08f6a5d8c52c7c76325416e918ca51be5b52919e25b4354d2dd799f3ee1e"),
    "dnn/dred_rdovae_enc_data.h":(2232,"aa2d4eaf40ae8997f08387a8abd7eddc57bf95c59593dcdfbf5a6551377ea195"),
    "dnn/dred_rdovae_stats_data.c":(24285,"d6de1a982d3f7664049c132e90fed6a652900d201a70916fd990cd58371b991d"),
    "dnn/dred_rdovae_dec_data.h":(2539,"17cd70293c8340bc6be82cc751b48dddaea89fe519a4260c5b68b8a65eb9ea63"),
    "dnn/dred_rdovae_enc_data.c":(5173559,"a258e32d48ab51a4b0106b69ffdf533072b5efd23e5c3ee38f32c72e0c59083b"),
    "dnn/dred_rdovae_dec_data.c":(6500386,"11dce082ad761d0cb1b5065383c5b97a586728a6d2297e370db1c10f81fb9089"),
    "dnn/lossgen_data.c":(50682,"d9eb4654b9886ab0bd38f4dbc1e6c0725de409cb183597d3f1084efaecc80c45"),
    "dnn/lossgen_data.h":(740,"3b2ca6f5435c5b0ccf7b3c2faced3f9ae7bd6d9d77a49fc4cb4750aee06d35c8"),
    "dnn/bbwenet_data.h":(4387,"fb34d4dfa4f54ecbc03d76e2c685d53c4e1b2509e0bac071c5e1b8c6e948a30a"),
    "dnn/bbwenet_data.c":(9626771,"64d95f4ac400a6e2a2ec182cad6eea211c91ebac983a741741beb5957db6e0c3"),
}
# Known auxiliary output names selected by actual checked-in configure.ac,
# Makefile.am/doc/Makefile.am and .gitignore. The pinned FFBuild build recipe
# reruns autoreconf -isf before configure. Generated symlinks may refer to
# host toolchain files: account for their names without following them.
REGENERATED={
    "aclocal.m4","configure","Makefile.in","doc/Makefile.in","config.h.in",
    "compile","config.guess","config.sub","depcomp","INSTALL","install-sh",
    "ltmain.sh","missing","test-driver","m4/libtool.m4","m4/ltoptions.m4",
    "m4/ltsugar.m4","m4/ltversion.m4","m4/lt~obsolete.m4",
}


def need(ok,msg):
    if not ok:raise ValueError(msg)


def archive_and_models(root,pin):
    # The archive SHA fixes the exact observed manifest above; use its
    # independent per-member SHA values directly without extracting archives.
    digest=pin["model_source_sha256"]
    need(policy.SHA.fullmatch(digest) and digest==MODEL_ARCHIVE_SHA
         and pin["model_source_url"]=="https://media.xiph.org/opus/models/opus_data-"+digest+".tar.gz",
         "Opus model archive pin drift")
    name="opus_data-"+digest+".tar.gz"
    row,reason=policy.generated_record(root,name,digest)
    need(reason=="nested_archive_unreviewed" and row["bytes"]==MODEL_ARCHIVE_BYTES,
         "Opus model archive kind or size drift")
    selected=[];excluded=[{"path":name,"reason":"verified_model_archive_members_selected"}]
    for name,(size,checksum) in sorted(MODEL_MEMBERS.items()):
        need(policy.SHA.fullmatch(checksum),"invalid pinned Opus model member digest")
        row,reason=policy.generated_record(root,name,checksum)
        need(row["bytes"]==size and not(row["mode"]&0o111),"Opus extracted model size or mode drift")
        if name.startswith("dnn/models/") and name.endswith(".pth"):
            need(reason=="nested_archive_unreviewed","unexpected checkpoint file kind")
            selected.append(row)
        else:
            need(name.startswith("dnn/") and name.endswith((".c",".h")) and reason is None,
                 "unexpected Opus compile model disposition")
            selected.append(row)
    need(len(selected)==30 and len(excluded)==1,"Opus exact model inventory drift")
    return selected,excluded


def checkpoint_allowed(witness,path,row):
    # Opaque nested source-review exception: *only* exact public Opus model
    # checkpoint members of the immutable fixed upstream download. The
    # original consumer TAR scanner still rechecks every byte and mode.
    pin=MODEL_MEMBERS.get(path)
    return bool(witness.get("stage")==STAGE and witness.get("download_command_sha256")==DOWNLOAD_SHA
                and witness.get("model_source_sha256")==MODEL_ARCHIVE_SHA
                and witness.get("model_source_bytes")==MODEL_ARCHIVE_BYTES
                and witness.get("source_rights_reviewed") is False
                and witness.get("complete_corresponding_source_verified") is False
                and witness.get("opaque_model_checkpoints_verified") is True
                and witness.get("public_model_checkpoint_terms_reviewed") is False
                and path.startswith("dnn/models/") and path.endswith(".pth") and pin
                and row.get("path")==path and row.get("type")=="file"
                and row.get("bytes")==pin[0] and row.get("content_sha256")==pin[1]
                and row.get("link_target") is None and type(row.get("mode")) is int
                and 0<=row["mode"]<=0o777 and not(row["mode"]&0o111))


def version_bytes(version):
    need(re.fullmatch(r"[A-Za-z0-9_.+\-]{1,128}",version),"unsafe generated Opus version")
    return ("# Automatically generated by update_version.\n"
              "# This file may be sourced into a shell script or makefile.\n\n"
              "# Set this to 'no' if you do not wish the version information\n"
              "# to be checked and updated for every build.  Most people will\n"
              "# never want to change this, it is an option for developers\n"
              "# making frequent changes that they know will not be released.\n"
              "AUTO_UPDATE=yes\n\n"
              'PACKAGE_VERSION="'+version+'"\n').encode("ascii")


def version_file(root):
    # update_version uses this exact Git command after a status refresh.
    git=["git","-c","core.hooksPath="+os.devnull,"-C",str(root)]
    subprocess.run([*git,"status","--porcelain"],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,
                   timeout=60,check=True)
    observed=subprocess.run([*git,"describe","--tags","--match","v*","--dirty"],capture_output=True,timeout=60)
    if observed.returncode==0:
        text=observed.stdout.decode("ascii").strip()
        version=text[1:] if text.startswith("v") else text
        need(re.fullmatch(r"[A-Za-z0-9_.+\-]{1,128}",version),"unsafe generated Opus version")
    else:
        need(observed.returncode==128 and not observed.stdout,"unexpected Opus Git version failure")
        version="unknown"
    expected=version_bytes(version)
    row,reason=policy.generated_record(root,"package_version",hashlib.sha256(expected).hexdigest())
    need(reason is None and row["bytes"]==len(expected),"Opus package_version differs from pinned source Git version")
    return row


def regenerated(root,selected_paths):
    excluded=[]
    def add(name):
        if name in selected_paths:return
        path=root.joinpath(*policy.path_parts(name))
        if not os.path.lexists(path):return
        for parent in [path.parent,*path.parent.parents]:
            if parent==root:break
            need(stat.S_ISDIR(parent.lstat().st_mode) and not parent.is_symlink(),"Opus generated path aliases source")
        st=path.lstat()
        need((stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)) and stat.S_IMODE(st.st_mode)<=0o777,
             "Opus generated output is not a regular file or symlink")
        excluded.append({"path":name,"reason":"pinned_build_recipe_regenerates_autotools"})
    for name in sorted(REGENERATED):add(name)
    cache=root/"autom4te.cache"
    if os.path.lexists(cache):
        need(cache.is_dir() and not cache.is_symlink(),"Opus autom4te cache aliases source")
        children=list(cache.iterdir())
        need(len(children)<=64,"Opus autom4te cache member cap")
        for path in children:
            if re.fullmatch(r"requests|(?:output|traces)\.[0-9]{1,2}",path.name):add("autom4te.cache/"+path.name)
    return excluded


def witness(root,name,dh,repos,pins,rust=None):
    root=root.resolve(strict=True)
    pin=pins["explicit_origin_candidates"][STAGE]
    need(name==STAGE and dh==pin["download_command_sha256"]==DOWNLOAD_SHA and rust is None,"Opus source stage identity drift")
    repo,selected,excluded=special.selection(root,COMMIT,tree=TREE,checkout_stage=STAGE,checkout_origin=pin["origin"])
    need(repos==[repo] and repo["gitlink_count"]==0,"Opus retained Git identity drift")
    need(special.git_bytes(root,"rev-parse","HEAD:autogen.sh").decode().strip()==pin["autogen_git_blob"],
         "Opus autogen Git identity drift")
    model_selected,model_excluded=archive_and_models(root,pin)
    selected+=model_selected+[version_file(root)]
    excluded+=model_excluded+regenerated(root,{row["path"] for row in selected+excluded+model_excluded})
    paths=[row["path"] for row in selected+excluded]
    need(len(paths)==len(set(paths)) and len(paths)<=policy.MAX_FILES and sum(x["bytes"] for x in selected)<=policy.MAX_BYTES,
         "Opus source selection overlap or size cap")
    return {"schema":policy.SCHEMA,"stage":name,"download_command_sha256":dh,
            "status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION","source_rights_reviewed":False,
            "complete_corresponding_source_verified":False,"public_origin_scope_reviewed":False,
            "public_origin":pin["origin"],"git_repository":repo,"locked_vendor_members_verified":False,
            "model_source_url":pin["model_source_url"],"model_source_sha256":pin["model_source_sha256"],
            "model_source_bytes":MODEL_ARCHIVE_BYTES,"opaque_model_checkpoints_verified":True,
            "public_model_checkpoint_terms_reviewed":False,
            "selected":sorted(selected,key=lambda x:x["path"]),"excluded":sorted(excluded,key=lambda x:x["path"]),
            "tracked_selection_complete":False}
