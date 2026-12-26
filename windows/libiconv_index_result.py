"""Validate exact bounded guest JSON, retain receipts only."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import full_git_stage as stage
import libiconv_commit_metadata as meta
import libiconv_index_intake as intake
import zlib_proof_boundary as boundary

def need(ok,msg):stage.need(ok,msg)

def validate(result, rows, verify):
    expected={x["path"]:(x["git_mode"],x["git_blob"]) for x in rows}
    need(len(expected)==len(rows)==727 and not any(p.startswith("gnulib/") or p=="gnulib" for p in expected),"exact parent tracked inventory")
    index=b"".join(m.encode()+b" "+h.encode()+b" 0\t"+n.encode()+b"\0" for n,(m,h) in sorted(expected.items(),key=lambda x:x[0].encode()))
    need(result["head"]==meta.COMMIT and result["tree"]==meta.TREE and result["parents"]==["baaba39736e3b498e1597bf0e5e899b1f753fb01"]
         and result["actual_index_entries"]==727 and result["actual_git_index_sha256"]==hashlib.sha256(index).hexdigest()
         and result["po_m4_index_blob"]==expected["srcm4/po.m4"][1] and result["shallow_marker_sha256"]==intake.SHALLOW_SHA,
         "guest exact index/metadata mismatch")
    need(result["guest_stage_verification_sha256"]==hashlib.sha256(verify).hexdigest() and result["stage_manifest_sha256"]==meta.STAGE_MANIFEST_SHA
         and re.fullmatch("[0-9a-f]{64}",result["git_tool_sha256"]) and re.fullmatch(r"git version [0-9A-Za-z.+-]{1,64}",result["git_version"]),"guest stage/tool identity mismatch")
    for key in ("actual_index_paths_modes_oids_match","git_fsck_pass","tracked_worktree_diff_quiet","cached_diff_quiet","gnulib_git_metadata_absent"):
        need(result[key] is True,"guest gate failed")
    for key in ("bootstrap_performed","compiler_or_linker_executed","source_assembly_verified","historical_binary_correspondence_verified","relink_verified","release_authorized"):
        need(result[key] is False,"unexpected scope flag")
    want={"head","tree","parents","actual_git_index_sha256","actual_index_entries","actual_index_paths_modes_oids_match","git_fsck_pass","tracked_worktree_diff_quiet","cached_diff_quiet","po_m4_index_blob","gnulib_git_metadata_absent","shallow_marker_sha256","bootstrap_performed","compiler_or_linker_executed","source_assembly_verified","historical_binary_correspondence_verified","relink_verified","release_authorized","git_tool_sha256","git_version","guest_stage_verification_sha256","stage_manifest_sha256"}
    need(set(result)==want,"unexpected guest receipt fields")

def main():
    need(len(sys.argv)==3 and re.fullmatch("[0-9a-f]{40}",sys.argv[2]),"proof result arguments")
    root=Path(sys.argv[1]);stage.no_symlink_chain(root);ev=root/"evidence"
    body=boundary.read_regular(root/"index-proof.json",64*1024)
    r=json.loads(body,object_pairs_hook=meta.distinct)
    m=boundary.read_regular(ev/"staged.json",32*1024**2);tr=boundary.read_regular(ev/"full-git-trees.json",32*1024**2)
    meta.stage_metadata_preflight(m,tr)
    verify=stage.manifest.canonical_json(stage.manifest.verify(str(root/"stage"),str(ev/"staged.json"),meta.STAGE_MANIFEST_SHA))
    need(verify==boundary.read_regular(ev/"host-stage-verification.json",64*1024),"host stage changed")
    validate(r,json.loads(tr,object_pairs_hook=meta.distinct)["repositories"][0]["files"],verify)
    output=root/"result";output.mkdir()
    (output/"index-proof.json").write_bytes(body)
    (output/"stage-post-verify.json").write_bytes(verify)
    shutil.copyfile(root/"container-boundary.json",output/"container-boundary.json")
    shutil.copyfile(ev/"intake.json",output/"intake.json")
    files={p.name:{"bytes":p.stat().st_size,"sha256":stage.sha_file(p)} for p in sorted(output.iterdir())}
    receipt={"schema":"libiconv-offline-index-proof-v1","producer_revision":sys.argv[2],"manifest_sha256":meta.STAGE_MANIFEST_SHA,
             "stage_artifact_id":intake.STAGE[0],"stage_zip_sha256":intake.STAGE[4],"commit_artifact_id":intake.COMMIT[0],"commit_zip_sha256":intake.COMMIT[4],
             "actual_index_verified":True,"stage_unchanged":True,"files":files,
             "bootstrap_performed":False,"compiler_or_linker_executed":False,"source_assembly_verified":False,
             "historical_binary_correspondence_verified":False,"relink_verified":False,"release_authorized":False}
    (output/"receipt.json").write_bytes(stage.manifest.canonical_json(receipt))
    need(stage.size(output)<=256*1024,"index artifact cap")
if __name__=="__main__":
    try: main()
    except (OSError,ValueError,RuntimeError,KeyError):raise SystemExit("index_result_refused")
