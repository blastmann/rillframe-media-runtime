"""Bounded host validation of generator-only metadata; no generated source extraction."""
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import full_git_stage as stage
import libiconv_commit_metadata as meta
import libiconv_index_intake as intake
import libiconv_bootstrap_guest as guest
import libiconv_bootstrap_boundary as boundary
from zlib_proof_boundary import read_regular

def need(ok,msg):stage.need(ok,msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def load(b):return json.loads(b,object_pairs_hook=meta.distinct)

def validate_diff(obj):
    need(set(obj)=={"schema","before_count","after_count","changes"} and obj["schema"]=="libiconv-generated-path-diff-v1","unexpected diff fields")
    counts=[obj["before_count"],obj["after_count"]];rows=obj["changes"]
    need(all(type(v) is int and 0<v<=guest.MAX_NODES for v in counts) and 0<len(rows)<=guest.MAX_NODES,"diff count bounds")
    previous=None;added=deleted=0
    for row in rows:
        need(set(row)=={"path","status","before","after"},"unexpected change shape")
        p=row["path"];stage.manifest.path_parts("sources/iconv/"+p)
        need(previous is None or previous<p,"duplicate/unordered generated path");previous=p
        a,b=row["before"],row["after"]
        need(a!=b and row["status"]==("added" if a is None else "deleted" if b is None else "modified"),"invalid generated change status")
        added+=a is None;deleted+=b is None
        for item in (a,b):
            if item is None:continue
            kind=item["kind"];need(type(item["mode"]) is int and 0<=item["mode"]<=0o777,"invalid generated mode")
            if kind=="directory":
                need(set(item)=={"kind","mode"},"invalid generated directory")
            else:
                need(kind in ("file","symlink") and set(item)==({"kind","mode","bytes","sha256"}|({"target"} if kind=="symlink" else set())),"invalid generated file/link")
                need(type(item["bytes"]) is int and 0<=item["bytes"]<=stage.FILE_CAP and re.fullmatch("[0-9a-f]{64}",item["sha256"]),"generated file hash/size")
                if kind=="symlink":
                    stage.relative_link(p,item["target"]);raw=item["target"].encode("utf-8")
                    need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"generated link identity mismatch")
    need(counts[0]+added-deleted==counts[1],"diff total count mismatch")
    return len(rows)

def validate_log(log):
    need(set(log)=={"stdout","stderr","argv","environment_removed"} and log["argv"]==["/bin/sh","-c","unset CC CFLAGS GMAKE; ./autogen.sh"]
         and log["environment_removed"]==["CC","CFLAGS","GMAKE"],"different autogen command")
    total=0
    for n in ("stdout","stderr"):
        v=log[n];need(set(v)=={"bytes","sha256","base64"} and len(v["base64"])<=24*1024**2,"log metadata")
        raw=base64.b64decode(v["base64"],validate=True)
        need(len(raw)==v["bytes"] and sha(raw)==v["sha256"],"log byte binding");total+=len(raw)
    need(total<=guest.MAX_LOG,"log aggregate bound")

def main():
    need(len(sys.argv)==3 and re.fullmatch("[0-9a-f]{40}",sys.argv[2]),"proof arguments")
    root=Path(sys.argv[1]);stage.no_symlink_chain(root);ev=root/"evidence"
    files=boundary.parse_output(read_regular(root/"bootstrap-output.tar",boundary.MAX_STREAM))
    receipt=load(files["bootstrap-receipt.json"])
    need(set(receipt["files"])==set(files)-{"bootstrap-receipt.json"},"guest receipt material set")
    for name,d in receipt["files"].items():need(d=={"bytes":len(files[name]),"sha256":sha(files[name])},"guest receipt material mismatch")
    need(receipt["schema"]=="libiconv-original-offline-autogen-proof-v1" and receipt["stage_manifest_sha256"]==meta.STAGE_MANIFEST_SHA
         and receipt["original_index_sha256"]==guest.EXPECTED_INDEX and receipt["bootstrap_exit_code"]==0,"guest identity mismatch")
    for key in ("stage_unchanged","original_recipe_autogen_segment_executed","original_index_verified","po_m4_baseline_verified","nested_gnulib_git_absent","generator_native_c_may_have_executed"):
        need(receipt[key] is True,"required bootstrap receipt gate")
    for key in ("target_configure_performed","target_compile_or_link_performed","source_assembly_verified","historical_binary_correspondence_verified","relink_verified","release_authorized"):
        need(receipt[key] is False,"unexpected bootstrap scope")
    need(validate_diff(load(files["generated-diff.json"]))==receipt["generated_path_changes"],"generated diff count mismatch")
    validate_log(load(files["bootstrap-log.json"]))
    tool=load(files["tools.json"])
    need([x["name"] for x in tool["tool_records"]]==list(guest.TOOLS) and "linux" in tool["native_generator_compiler_target"],"generator tool list/target mismatch")
    for x in tool["tool_records"]:
        need(set(x)=={"name","path","sha256","version"} and x["path"].startswith("/") and re.fullmatch("[0-9a-f]{64}",x["sha256"]), "invalid observed tool identity")
    host=stage.manifest.canonical_json(stage.manifest.verify(str(root/"stage"),str(ev/"staged.json"),meta.STAGE_MANIFEST_SHA))
    need(host==files["stage-verification.json"]==read_regular(ev/"host-stage-verification.json",64*1024),"stage input equality failed")
    out=root/"result";out.mkdir()
    for n,b in files.items():(out/n).write_bytes(b)
    for p in (root/"container-boundary.json",ev/"intake.json"):shutil.copyfile(p,out/p.name)
    (out/"host-stage-post-verify.json").write_bytes(host)
    mats={p.name:{"bytes":p.stat().st_size,"sha256":stage.sha_file(p)} for p in sorted(out.iterdir())}
    final={"schema":"libiconv-offline-original-autogen-receipt-v1","producer_revision":sys.argv[2],"original_index_proof_run":51911810810,
           "original_index_proof_head":"064006e8f9905c0fcd1c8a94992ef3b9bd90da2f","original_index_proof_receipt_sha256":"3a68950d6c3bf58eeb3e1ff18c1b55061830b8fe6c5c50a668abe81e38a77984",
           "stage_artifact_id":intake.STAGE[0],"stage_zip_sha256":intake.STAGE[4],"commit_artifact_id":intake.COMMIT[0],"commit_zip_sha256":intake.COMMIT[4],
           "stage_manifest_sha256":meta.STAGE_MANIFEST_SHA,"original_index_sha256":guest.EXPECTED_INDEX,
           "bootstrap_verified":True,"generated_path_changes":receipt["generated_path_changes"],"stage_unchanged":True,
           "generator_native_c_may_have_executed":True,"files":mats,"target_configure_performed":False,"target_compile_or_link_performed":False,
           "source_assembly_verified":False,"historical_binary_correspondence_verified":False,"relink_verified":False,"release_authorized":False}
    (out/"receipt.json").write_bytes(stage.manifest.canonical_json(final))
    need(stage.size(out)<=33*1024**2,"output metadata/log bound")
if __name__=="__main__":
    try:main()
    except (OSError,ValueError,RuntimeError,KeyError):raise SystemExit("bootstrap_result_refused")
