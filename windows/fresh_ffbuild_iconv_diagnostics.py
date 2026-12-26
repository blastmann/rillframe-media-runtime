"""Fixed failure-only diagnostic vocabulary; never output raw exceptions or logs."""
import hashlib
import errno
import io
import json
from pathlib import Path
import stat
import sys

GUEST_PHASES=("guest_preflight","manifest_parse","stage_verify","source_index","commit_metadata","copy_source",
              "reconstruct_index","snapshot_before","generator_tools","autogen","snapshot_after","generated_diff",
              "target_segment","target_context","target_recipe","raw_archives","postprocess","post_archives",
              "trace_validate","stage_reverify","finalize")
HOST_PHASES=("request","artifact_download","prepare_group","prepare_evidence","prepare_runner","image_manifest",
             "image_pull","image_verify","container_create","container_inspect","guest_execute","guest_exit",
             "container_cleanup","output_verify","stage_reverify","result_validate","result_move")
REASONS={
    "nonroot Linux required":"guest_nonroot","isolated network namespace required":"guest_network",
    "invalid mount record":"guest_mount_record","duplicate mount point":"guest_mount_duplicate",
    "read only mount required":"guest_mount_readonly","private tmpfs required":"guest_mount_tmpfs",
    "scratch tmpfs cap":"guest_tmpfs_cap","unexpected guest credentials":"guest_credentials",
    "guest evidence bound":"guest_evidence_bound","same-run stage witness mismatch":"stage_witness_mismatch",
    "same-fetch commit metadata mismatch":"commit_metadata_mismatch","complete copied iconv/gnulib source mismatch":"copy_manifest_mismatch",
    "index reconstruction modified copied source":"copy_changed_by_index","guest copy/snapshot deadline":"snapshot_deadline",
    "generated source byte bound":"generated_source_bound","generated discovery node limit":"generated_node_bound",
    "generated symlink escapes actual iconv root":"generated_link_escape","generated link traverses non-directory":"generated_link_non_directory",
    "generated link resolves root or unresolved path":"generated_link_unresolved","dangling generated symlink":"generated_link_dangling",
    "required generated output missing":"generated_required_missing","generator changed HEAD":"generator_head_changed",
    "generator changed authentic index":"generator_index_changed","po.m4 index changed":"generator_po_changed",
    "nested VCS metadata appeared":"nested_git_appeared","combined guest scratch limit":"guest_scratch_bound","guest scratch sample repeated ENOENT":"guest_scratch_sample_churn",
    "guest scratch sample directory changed":"guest_scratch_directory_changed",
    "guest scratch sample repeated directory churn":"guest_scratch_directory_churn_exhausted",
    "guest scratch root identity changed":"guest_scratch_root_changed","guest scratch root missing":"guest_scratch_root_missing",
    "guest scratch directory unsafe type":"guest_scratch_unsafe_directory_type",
    "guest scratch sample unexpected directory":"guest_scratch_unexpected_directory",
    "guest scratch sample volume changed":"guest_scratch_volume_changed",
    "guest scratch mount table bound":"guest_scratch_mount_table_bound",
    "guest scratch nested mount":"guest_scratch_nested_mount",
    "guest scratch mount identity":"guest_scratch_mount_identity",
    "guest scratch mount volume":"guest_scratch_mount_volume",
    "guest scratch allocation stat":"guest_scratch_allocation_stat",
    "guest scratch kernel allocation cap":"guest_scratch_kernel_allocation_cap",
    "combined guest scratch allocated limit":"guest_scratch_allocated_cap",
    "guest private PID namespace":"guest_private_pid_namespace",
    "guest process table bound":"guest_process_table_bound",
    "guest process stat malformed":"guest_process_stat_malformed",
    "guest owned process group not drained":"guest_process_group_not_drained",
    "guest command left live children":"guest_command_left_live_children",
    "guest source transport prohibited":"guest_source_transport_prohibited",
    "guest scratch monitor incomplete":"guest_scratch_monitor_incomplete",
    "guest scratch sample inconsistent entry":"guest_scratch_entry_changed",
    "guest scratch sample incomplete directory walk":"guest_scratch_incomplete_walk",
    "bounded command failed":"bounded_command_failed","command deadline":"command_deadline","command output cap":"command_output_bound",
    "proof deadline":"proof_deadline","sampled scratch cap":"scratch_bound","required generator/tool missing":"generator_tool_missing",
    "unexpected install root":"install_root_refused","unexpected eligible install archives":"install_archive_set",
    "stage flag projection mismatch":"stage_flag_projection_mismatch","stage flag receipt mismatch":"stage_flag_receipt_mismatch",
    "unexpected inherited absent flag":"inherited_flag","target compiler mismatch":"target_compiler_mismatch",
    "target tool hash mismatch":"target_tool_hash_mismatch","target environment mismatch":"target_environment_mismatch",
    "unexpected target tool location":"target_tool_location","strict archive parser mismatch":"archive_parser_mismatch",
    "postprocess trace cap":"postprocess_trace_cap","postprocess trace fields":"postprocess_trace_fields",
    "postprocess trace identity":"postprocess_trace_identity","postprocess trace count":"postprocess_trace_count",
    "strip input does not match raw archive":"strip_input_mismatch","ranlib input chain mismatch":"ranlib_input_mismatch",
    "shrunken output does not match actual ranlib output":"postprocess_output_mismatch",
    "immutable guest stage changed":"guest_stage_changed","unexpected output file":"guest_output_set",
    "output bound":"guest_output_bound","unverified same-run intake":"host_intake_refused",
    "manifest mismatch":"host_manifest_mismatch","hosted disk floor":"host_disk_floor",
    "initial disk floor":"host_disk_floor","Docker command failed":"docker_command_failed",
    "Docker command bound":"docker_command_bound","Owned container removal failed":"docker_cleanup_failed",
    "iconv container exit":"container_exit_refused","host stage changed":"host_stage_changed",
    "evidence changed":"host_evidence_changed","guest runner changed":"host_runner_changed",
    "guest authentic Git index mismatch":"guest_index_mismatch","guest receipt schema":"guest_receipt_schema",
    "generator tool record":"generator_tool_record","generator tool version":"generator_tool_version",
    "generator uutils identity mismatch":"generator_uutils_identity_mismatch","generator tool path mismatch":"generator_tool_path_mismatch",
    "generator context":"generator_context","generated diff before identity mismatch":"generated_before_mismatch",
    "generated diff reconstructed count":"generated_count_mismatch","strict raw archive receipt":"archive_receipt_mismatch",
    "raw/post tool observation mismatch":"postprocess_receipt_mismatch","guest material mismatch":"guest_material_mismatch",
}
for field in ("CFLAGS","CPPFLAGS","CXXFLAGS","LDFLAGS","STAGE_CFLAGS","STAGE_CXXFLAGS","STAGE_LDFLAGS"):
    REASONS["pinned image flag mismatch: "+field]="image_flag_"+field.lower()+"_mismatch"
for field in ("FFBUILD_PREFIX","FFBUILD_TOOLCHAIN","FFBUILD_CROSS_PREFIX","VARIANT","TARGET","ADDINS_STR"):
    REASONS["pinned image field mismatch: "+field]="image_field_"+field.lower()+"_mismatch"
for tool,code in (("gcc","gcc"),("g++","gxx"),("ar","ar"),("ranlib","ranlib"),("strip","strip"),("objdump","objdump"),("ld","ld"),("nm","nm")):
    REASONS["missing target tool "+tool]="target_tool_"+code+"_missing"
    REASONS["cross tool hash mismatch: "+tool]="target_tool_"+code+"_hash_mismatch"
# Enumerate only kernel errno labels; never expose arbitrary OSError text,
# filename, path, subprocess argv, or runtime-specific exception.
IO_REASON={getattr(errno,n):"io_"+n.lower() for n in
           ("ENOENT","ENOSPC","EACCES","EPERM","EIO","EMFILE","ENFILE","ENOMEM","EFBIG",
            "EROFS","ESTALE","ENOTDIR","EISDIR","ELOOP","EXDEV","EPIPE","ETIMEDOUT")
           if hasattr(errno,n)}
class ScratchSampleIOError(OSError):
    """Fixed errno only; distinguishes known scratch scan from recipe IO."""
    def __init__(self,code):
        super().__init__(code,"guest scratch sample IO")
SAMPLE_IO_REASON={code:"scratch_sample_"+label for code,label in IO_REASON.items()}
ERRORS=set(REASONS.values())|set(IO_REASON.values())|set(SAMPLE_IO_REASON.values())|{"scratch_sample_io_error","other_value_error","io_error","runtime_error","other_error","subprocess_error","missing_field","invalid_encoding"}
PREFIX=b"RF_FRESH_ICONV_DIAGNOSTIC_V1 "
MAX_STREAM=34*1024**2

def reason(exc):
    if type(exc) is ValueError:
        msg=exc.args[0] if len(exc.args)==1 and type(exc.args[0]) is str else None
        return REASONS.get(msg,"other_value_error")
    if isinstance(exc,UnicodeError):return "invalid_encoding"
    if isinstance(exc,KeyError):return "missing_field"
    if isinstance(exc,ScratchSampleIOError):return SAMPLE_IO_REASON.get(exc.errno,"scratch_sample_io_error")
    if isinstance(exc,OSError):return IO_REASON.get(exc.errno,"io_error")
    if isinstance(exc,RuntimeError):return "runtime_error"
    if type(exc).__module__=="subprocess":return "subprocess_error"
    return "other_error"

def breadcrumb(phase,error=None):
    if phase not in GUEST_PHASES or error is not None and error not in ERRORS:raise ValueError("invalid diagnostic enum")
    print(PREFIX.decode()+("phase "+phase if error is None else "failure "+phase+" "+error),file=sys.stderr,flush=True)

def guest_trace(raw):
    phases=[];failure=None
    invalid={"status":"INVALID","last_guest_phase":None,"guest_reason":None}
    if not isinstance(raw,bytes) or len(raw)>MAX_STREAM:return invalid
    for line in io.BytesIO(raw):
        if not line.startswith(PREFIX):continue
        if not line.endswith(b"\n") or failure is not None:return invalid
        try:parts=line[:-1].decode("ascii").split(" ")
        except UnicodeDecodeError:return invalid
        if len(parts)==3 and parts[1]=="phase" and parts[2] in GUEST_PHASES:
            pos=GUEST_PHASES.index(parts[2])
            if pos!=len(phases):return invalid
            phases.append(parts[2])
        elif len(parts)==4 and parts[1]=="failure" and phases and parts[2]==phases[-1] and parts[3] in ERRORS:
            failure=parts[3]
        else:return invalid
    return {"status":"GUEST_REPORTED_FAILURE" if failure else "BREADCRUMB_ONLY" if phases else "NOT_OBSERVED",
            "last_guest_phase":phases[-1] if phases else None,"guest_reason":failure}

def read_output(path):
    from zlib_proof_boundary import read_regular
    try:
        st=path.lstat()
        if stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size==0:
            return b"",{"status":"EMPTY","bytes":0,"sha256":hashlib.sha256(b"").hexdigest()}
        raw=read_regular(path,MAX_STREAM)
        return raw,{"status":"HASHED","bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
    except FileNotFoundError:return None,{"status":"NOT_PRESENT"}
    except (OSError,ValueError,RuntimeError):return None,{"status":"REFUSED"}

def capture_guest(work,cli_rc):
    raw,stderr=read_output(work/"command.err");_,stdout=read_output(work/"command.out")
    return {"docker_cli_exit_code":cli_rc if type(cli_rc) is int and -255<=cli_rc<=255 else None,
            "container_exit_code":None,"guest":guest_trace(raw or b""),"guest_stderr":stderr,"partial_guest_stdout":stdout}

def observe_exit(raw):
    # Actual stopped container state only; not a guess from the Docker CLI rc.
    import re
    if type(raw) is not bytes or len(raw)>64:return None
    m=re.fullmatch(rb"exited/(0|[1-9][0-9]{0,2})\n?",raw)
    return int(m[1]) if m and int(m[1])<=255 else None

def failure(phase,error,guest,cleanup_failed,cli_rc):
    if phase not in HOST_PHASES or error not in ERRORS:raise ValueError("invalid host enum")
    return {"schema":"fresh-iconv-failure-diagnostic-v1","status":"FAILED_NO_ACCEPTANCE","host_phase":phase,"host_reason":error,
            "last_docker_cli_exit_code":cli_rc if type(cli_rc) is int and -255<=cli_rc<=255 else None,
            "guest_observation":guest,"container_cleanup_failed":bool(cleanup_failed),"component_build_accepted":False,
            "source_assembly_verified":False,"actual_link_closure_verified":False,"relink_verified":False,"release_authorized":False}
