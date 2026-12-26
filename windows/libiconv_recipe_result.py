"""Validate bounded new recipe proof result; no release or input adoption."""
import base64
import hashlib
import json
from pathlib import Path
import re
import archive_compare
import shutil
import sys
import full_git_stage as stage
import libiconv_commit_metadata as meta
import libiconv_index_intake as intake
import libiconv_bootstrap_result as bootresult
import libiconv_recipe_segments as recipe
import libiconv_recipe_guest as guest
import libiconv_recipe_boundary as boundary
from zlib_proof_boundary import read_regular

def need(ok,msg):stage.need(ok,msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def load(b):return json.loads(b,object_pairs_hook=meta.distinct)

def members(data):
    need(type(data) is bytes and 8<len(data)<=8*1024**2,"raw ar bound")
    parsed=archive_compare.parse_archive(data,sha(data))
    rows=parsed["members"]
    need(0<len(rows)<=1024,"ar member count")
    return [m["name"] for m in rows]


def check_archives(files,ars):
    need(set(ars)==set(recipe.ARCHIVES),"unexpected archive names")
    for n in recipe.ARCHIVES:
        for k,prefix in (("raw","raw-"),("postprocess","post-")):
            b=files[prefix+n];a=ars[n][k];names=members(b)
            need(a["sha256"]==sha(b) and a["bytes"]==len(b) and a["ordered_members"]==names and a["coff_amd64_count"]==len(names),"archive receipt mismatch")
        raw,post=ars[n]["raw"],ars[n]["postprocess"]
        need(raw["ordered_members"]==post["ordered_members"] and post["bytes"]<=raw["bytes"],"archive postprocess changed members or grew")
        need(post["bytes"]<raw["bytes"] or post["sha256"]==raw["sha256"],"equal size archive changed")
    return ars["libiconv.a"]["postprocess"]["sha256"]==recipe.HISTORICAL_ICONV

def main():
    need(len(sys.argv)==3 and re.fullmatch("[0-9a-f]{40}",sys.argv[2]),"proof arguments")
    root=Path(sys.argv[1]);stage.no_symlink_chain(root);ev=root/"evidence"
    files=boundary.parse_output(read_regular(root/"recipe-output.tar",boundary.MAX_STREAM))
    receipt=load(files["recipe-receipt.json"])
    need(set(receipt["files"])==set(files)-{"recipe-receipt.json"},"exact material set")
    for name,d in receipt["files"].items():need(d=={"bytes":len(files[name]),"sha256":sha(files[name])},"guest material mismatch")
    need(receipt["schema"]=="libiconv-full-recipe-guest-v1" and receipt["stage_manifest_sha256"]==meta.STAGE_MANIFEST_SHA
         and receipt["original_index_sha256"]==guest.boot.EXPECTED_INDEX and receipt["prior_bootstrap_receipt_sha256"]==guest.PRIOR_RECEIPT
         and receipt["prior_generated_diff_sha256"]==guest.EXPECTED_DIFF and receipt["native_generator_tools_exact_match"] is True
         and sha(files["generator-tools.json"])==guest.EXPECTED_TOOLS,"guest proof identity mismatch")
    recipe.validate_groff(load(files["extra-generator-tool.json"]))
    actual=sha(files["generated-diff.json"]);need(actual==receipt["actual_generated_diff_sha256"],"actual generated diff digest mismatch")
    changes=bootresult.validate_diff(load(files["generated-diff.json"]))
    match=actual==guest.EXPECTED_DIFF;need(receipt["generated_diff_exact_match"] is match,"generated diff match flag")
    for k in ("historical_binary_correspondence_verified","source_assembly_verified","notice_completeness_verified","relink_verified","release_authorized"):
        need(receipt[k] is False,"unexpected final approval claim")
    if match:
        need(receipt["status"]=="TARGET_RECIPE_AND_POSTPROCESS_OBSERVED" and set(files)==boundary.COMPLETE_NAMES,"complete proof scope")
        need(all(receipt[k] is True for k in ("target_configure_performed","target_compile_or_link_performed","postprocess_projection_executed")),"target recipe not observed")
        need(changes==351,"exact generated change count")
        bootresult.validate_log(load(files["bootstrap-log.json"]))
        seg=load(files["target-segment-metadata.json"])
        suffix,wrapper=recipe.recipe_suffix((Path(__file__).parent/"libiconv_ffbuild_recipe.sh").read_bytes())
        need(seg=={"recipe_sha256":recipe.RECIPE_SHA,"original_suffix_sha256":sha(suffix),"wrapper_sha256":sha(wrapper)},"target segment recipe mismatch")
        recipe.validate_target_context(load(files["target-tools.json"]),(Path(__file__).parent/"zlib_ffbuild_run_stage.sh.txt").read_bytes())
        for n in ("target-log.json","postprocess-log.json"):
            log=load(files[n])
            for k in ("stdout","stderr"):need(sha(base64.b64decode(log[k+"_base64"],validate=True))==log[k+"_sha256"],"actual recipe trace hash mismatch")
            if n=="postprocess-log.json":need(log["projection_sha256"]==recipe.BLOCK_SHA and log["full_upstream_script_executed"] is False,"outer projection identity mismatch")
        equality=check_archives(files,load(files["archives.json"]))
        need(receipt["historical_selected_libiconv_sha256"]==recipe.HISTORICAL_ICONV and receipt["postprocess_libiconv_hash_equals_prior_observation"] is equality,"historical hash observation mismatch")
    else:
        need(receipt["status"]=="GENERATED_DIFF_MISMATCH_TARGET_NOT_RUN" and set(files)==boundary.MISMATCH_NAMES,"mismatch metadata only scope")
        need(all(receipt[k] is False for k in ("target_configure_performed","target_compile_or_link_performed","postprocess_projection_executed")),"target ran despite regeneration mismatch")
        equality=None
    host=stage.manifest.canonical_json(stage.manifest.verify(str(root/"stage"),str(ev/"staged.json"),meta.STAGE_MANIFEST_SHA))
    need(host==files["stage-verification.json"]==read_regular(ev/"host-stage-verification.json",64*1024),"immutable input stage mismatch")
    out=root/"result";out.mkdir()
    for n,b in files.items():(out/n).write_bytes(b)
    for p in (root/"container-boundary.json",ev/"intake.json"):shutil.copyfile(p,out/p.name)
    (out/"host-stage-post-verify.json").write_bytes(host)
    mats={p.name:{"bytes":p.stat().st_size,"sha256":stage.sha_file(p)} for p in sorted(out.iterdir())}
    final={"schema":"libiconv-original-recipe-proof-receipt-v1","producer_revision":sys.argv[2],"status":receipt["status"],
        "stage_manifest_sha256":meta.STAGE_MANIFEST_SHA,"stage_zip_sha256":intake.STAGE[4],"commit_zip_sha256":intake.COMMIT[4],
        "prior_bootstrap_receipt_sha256":guest.PRIOR_RECEIPT,"generated_diff_exact_match":match,"actual_generated_diff_sha256":actual,
        "generated_path_changes":changes,"postprocess_libiconv_hash_equals_prior_observation":equality,"stage_unchanged":True,
        "target_recipe_observed":match,"files":mats,
        "historical_binary_correspondence_verified":False,"source_assembly_verified":False,"relink_verified":False,"release_authorized":False}
    (out/"receipt.json").write_bytes(stage.manifest.canonical_json(final))
    need(stage.size(out)<=33*1024**2,"host result cap")
if __name__=="__main__":
    try:main()
    except (OSError,ValueError,RuntimeError,KeyError,StopIteration):raise SystemExit("recipe_result_refused")
