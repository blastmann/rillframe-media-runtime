"""Safe failure-only diagnostics; never publish raw guest output or infer proof."""
import hashlib
import io
import json
from pathlib import Path
import stat
import sys

GUEST_PHASES=("guest_preflight","stage_verify","copy_source","reconstruct_index",
              "native_tools","groff","snapshot_before","autogen","snapshot_after","regeneration_gate",
              "target_segment","target_context","target_recipe","validate_install",
              "raw_archives","postprocess","post_archives","stage_reverify","finalize")
HOST_PHASES=("artifact_intake","prepare_tools","image_manifest","image_pull","image_verify",
             "container_create","container_inspect","guest_execute","guest_exit",
             "output_verify","result_validate","result_move")
REASONS={"stage flag projection mismatch":"stage_flag_projection_mismatch",
         "stage flag receipt mismatch":"stage_flag_receipt_mismatch",
         "unexpected inherited absent flag":"inherited_absent_flag",
         "unexpected install root":"install_root_refused",
         "target compiler mismatch":"target_compiler_mismatch",
         "exact tool record fields":"tool_record_fields_refused",
         "prior generator tool receipt mismatch":"generator_digest_mismatch",
         "missing observed native generator groff":"groff_missing",
         "exact extra generator record":"groff_record_refused",
         "tool identity/path mismatch":"tool_path_refused",
         "tool digest/version mismatch":"tool_digest_version_refused",
         "expected GNU groff version":"groff_version_refused",
         "original index/baseline mismatch":"original_index_mismatch",
         "host/guest stage mismatch":"stage_mismatch",
         "bounded command failed":"bounded_command_failed",
         "command deadline":"command_deadline",
         "command output cap":"command_output_cap",
         "recipe evidence deadline":"recipe_evidence_deadline",
         "unexpected eligible install archives":"unexpected_archive_set",
         "unexpected target tool location":"target_tool_path_refused",
         "target environment mismatch":"target_environment_refused",
         "exact target context fields":"target_context_refused",
         "exact target environment fields":"target_context_refused",
         "target tool hash mismatch":"target_tool_hash_mismatch",
         "exact target tool count":"target_tool_count_mismatch"}
for field in ("CFLAGS","CPPFLAGS","CXXFLAGS","LDFLAGS","STAGE_CFLAGS","STAGE_CXXFLAGS","STAGE_LDFLAGS"):
    REASONS["pinned image flag mismatch: "+field]="image_flag_"+field.lower()+"_mismatch"
for field in ("FFBUILD_PREFIX","FFBUILD_TOOLCHAIN","FFBUILD_CROSS_PREFIX","VARIANT","TARGET","ADDINS_STR"):
    REASONS["pinned image field mismatch: "+field]="image_field_"+field.lower()+"_mismatch"
for tool,code in (("gcc","gcc"),("g++","gxx"),("ar","ar"),("ranlib","ranlib"),("strip","strip"),("objdump","objdump"),("ld","ld"),("nm","nm")):
    REASONS["missing target tool "+tool]="target_tool_"+code+"_missing"
    REASONS["cross tool hash mismatch: "+tool]="target_tool_"+code+"_hash_mismatch"
ERRORS=set(REASONS.values())|{"other_value_error","io_error","runtime_error","other_error","subprocess_error"}
PREFIX=b"RF_RECIPE_DIAGNOSTIC_V1 "
MAX_OUTPUT=34*1024**2

def reason(exc):
    # Interpret only fixed exact messages. Never emit exception text or argv.
    if type(exc) is ValueError:
        msg=exc.args[0] if len(exc.args)==1 and type(exc.args[0]) is str else None
        return REASONS.get(msg,"other_value_error")
    if isinstance(exc,OSError):return "io_error"
    if isinstance(exc,RuntimeError):return "runtime_error"
    if type(exc).__module__=="subprocess":return "subprocess_error"
    return "other_error"

def breadcrumb(phase,error=None):
    if phase not in GUEST_PHASES or error is not None and error not in ERRORS:
        raise ValueError("invalid diagnostic enum")
    line="RF_RECIPE_DIAGNOSTIC_V1 phase "+phase if error is None else "RF_RECIPE_DIAGNOSTIC_V1 failure "+phase+" "+error
    print(line,file=sys.stderr,flush=True)

def parse_stderr(raw):
    observed=[];failure=None
    for line in io.BytesIO(raw):
        if not line.startswith(PREFIX):continue
        # Only exact ASCII complete rows; any forged/out-of-order diagnostic
        # stream is marked invalid. Guest breadcrumbs are not proof.
        words=line.removesuffix(b"\n").split(b" ")
        try:parts=[w.decode("ascii") for w in words]
        except UnicodeDecodeError:return {"status":"INVALID","last_guest_phase":None,"guest_reason":None}
        if not line.endswith(b"\n") or failure is not None:
            return {"status":"INVALID","last_guest_phase":None,"guest_reason":None}
        if len(parts)==3 and parts[1]=="phase" and parts[2] in GUEST_PHASES:
            pos=GUEST_PHASES.index(parts[2])
            if (not observed and pos!=0) or (observed and pos<=GUEST_PHASES.index(observed[-1])):
                return {"status":"INVALID","last_guest_phase":None,"guest_reason":None}
            observed.append(parts[2])
        elif len(parts)==4 and parts[1]=="failure" and observed and parts[2]==observed[-1] and parts[3] in ERRORS:
            failure=parts[3]
        else:return {"status":"INVALID","last_guest_phase":None,"guest_reason":None}
    return {"status":"GUEST_REPORTED_FAILURE" if failure else "BREADCRUMB_ONLY" if observed else "NOT_OBSERVED",
            "last_guest_phase":observed[-1] if observed else None,"guest_reason":failure}

def read_output(path):
    from zlib_proof_boundary import read_regular
    try:
        st=path.lstat()
        if stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size==0:
            return b"",{"status":"EMPTY","bytes":0,"sha256":hashlib.sha256(b"").hexdigest()}
        data=read_regular(path,MAX_OUTPUT)
        return data,{"status":"HASHED","bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
    except FileNotFoundError:return None,{"status":"NOT_PRESENT"}
    except (OSError,ValueError,RuntimeError):return None,{"status":"REFUSED"}

def receipt(host_phase,exit_code,stderr,stderr_info,stdout_info):
    if host_phase not in HOST_PHASES or type(exit_code) is not int or not 1<=exit_code<=255:
        raise ValueError("invalid host diagnostic enum")
    return {"schema":"libiconv-recipe-failure-diagnostic-v1","status":"FAILED_NO_ACCEPTANCE",
            "host_phase":host_phase,"host_exit_code":exit_code,"guest":parse_stderr(stderr or b""),
            "guest_stderr":stderr_info,"partial_guest_stdout":stdout_info,
            "target_recipe_observed":False,"source_assembly_verified":False,
            "historical_binary_correspondence_verified":False,"relink_verified":False,"release_authorized":False}

def main():
    root=Path(sys.argv[1]);raw,stderr=read_output(root/"container.stderr")
    _,stdout=read_output(root/"recipe-output.tar")
    print(json.dumps(receipt(sys.argv[2],int(sys.argv[3]),raw,stderr,stdout),sort_keys=True,separators=(",",":")))
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("failure_diagnostic_unavailable")
