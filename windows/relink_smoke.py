"""Representative same-job modified FFmpeg library relink + actual libmpv decode.

Run only inside the owned network-isolated candidate guest, after immutable
original runtime stages have been produced. The modified DLL is never staged.
"""
from pathlib import Path, PurePosixPath
from contextlib import contextmanager
import errno
import re
import os
import shutil
import stat
import struct
import subprocess
import tarfile
import wave

import fresh_whole_prefix as whole

MARKER="rillframe-relink-smoke-v1"
FFMPEG_REV="6821e70fc6c4ed591f2772de32eb5f3796fe7dd7"
ARCHIVE_ROLE="relink-inputs/opaque_ffbuild_prefix/lib/libavutil.a"
PROOF="source-policy/relink-smoke.json"
FFMPEG_ARCHIVES=frozenset(("libavcodec.a","libavdevice.a","libavfilter.a","libavformat.a","libavutil.a","libswresample.a","libswscale.a"))
OTHER_LGPL_ARCHIVES=frozenset(("libfribidi.a","libgmp.a","libgme.a","libmp3lame.a","libtwolame.a","libaribb24.a",
                             "libchromaprint.a","libbluray.a","libiconv.a","libplacebo.a","libssh.a","libudfread.a","libsoxr.a","libuchardet.a"))

def need(ok,reason):
    if not ok:raise ValueError(reason)

def modified_source(raw):
    need(raw.count(b"return FFMPEG_VERSION;")==1 and raw.count(b"return FFMPEG_CONFIGURATION;")==1
         and MARKER.encode() not in raw,"pinned FFmpeg version source drift")
    marker=b' "'+MARKER.encode()+b'"'
    return raw.replace(b"return FFMPEG_VERSION;",b"return FFMPEG_VERSION"+marker+b";").replace(
        b"return FFMPEG_CONFIGURATION;",b"return FFMPEG_CONFIGURATION"+marker+b";")

def selected_lgpl_archives(material,rows):
    chosen={}
    for row in material["materials"]:
        name=PurePosixPath(row["path"]).name
        if name not in FFMPEG_ARCHIVES|OTHER_LGPL_ARCHIVES:continue
        need(name not in chosen,"ambiguous ordinary uncombined static library identity")
        domain=row["domain"];base={"opaque_ffbuild_prefix":"/opt/ffbuild","direct_build":"/work/producer/work/mpv/build"}
        need(domain in base,"unexpected uncombined library domain")
        path=PurePosixPath(row["path"]);need(path.is_relative_to(base[domain]) and ".." not in path.parts,"uncombined archive path escaped")
        role="relink-inputs/"+domain+"/"+path.relative_to(base[domain]).as_posix()
        need(rows.get(role)=={"bytes":row["bytes"],"sha256":row["sha256"]},"uncombined observed library identity differs")
        chosen[name]={"role":role,"bytes":row["bytes"],"sha256":row["sha256"]}
    need(FFMPEG_ARCHIVES<=set(chosen),"required uncombined FFmpeg library missing")
    return chosen

def parse_smoke(raw,expected):
    rows=[line for line in raw.decode("utf-8",errors="replace").splitlines() if line.startswith("api=")]
    need(len(rows)==1,"replacement smoke did not return exact result")
    m=re.fullmatch(r"api=([0-9]+) marker=([01]) decode=1 eof=1",rows[0])
    need(m and int(m.group(1))>0 and int(m.group(2))==expected,"replacement ABI/marker/decode result differs")
    return {"api_version":int(m.group(1)),"modified_marker":bool(expected),"synthetic_pcm_decoded":True,"eof":True}

def verify_relink_prefix_directories(root):
    """Check the actual owned guest prefix before the expensive direct build.

    No-follow, bounded, read-only. On Linux with ALL capabilities dropped,
    UID 0 still needs owner write/search access to move directories across
    parents. The exact final COPY must establish UID/GID 0; modes must already
    permit the ordinary owner operations. Do not compensate with chmod/chown.
    """
    need(root.resolve(strict=True)==root,"SDK isolation prefix root alias")
    root_dev=root.lstat().st_dev; count=0
    def check(path, info):
        name=ascii(path.relative_to(root).as_posix())[:256]
        mode=stat.S_IMODE(info.st_mode)
        need(stat.S_ISDIR(info.st_mode) and info.st_dev==root_dev
             and (info.st_uid,info.st_gid)==(0,0) and mode&stat.S_IRWXU==stat.S_IRWXU,
             f"SDK isolation directory {name} uid={info.st_uid} gid={info.st_gid} mode={mode:04o}")
    def walkerr(error):raise error
    check(root,root.lstat())
    for directory,dirs,files in os.walk(root,followlinks=False,onerror=walkerr):
        count+=len(dirs)+len(files);need(count<=whole.MAX_ROWS,"SDK isolation prefix entry bound")
        for name in list(dirs):
            path=Path(directory)/name;info=path.lstat()
            if stat.S_ISLNK(info.st_mode):dirs.remove(name);continue
            check(path,info)
        for name in files:
            path=Path(directory)/name;info=path.lstat()
            need(info.st_dev==root_dev and (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)),
                 "SDK isolation prefix special or cross-device entry")


def relocate_tree(source, destination):
    """Move only entries in the owned disposable guest; never copy a lower tree.

    Overlayfs can reject renaming a lower-layer directory with EXDEV even
    between siblings. Its individual file/symlink renames are still same-mount
    operations. Recreate only the directory structure in the upper layer,
    move each leaf without following links, and remove the old directories.
    Any non-directory EXDEV or other unexpected error fails closed.
    """
    need(not os.path.lexists(destination),"SDK isolation destination exists")
    info=source.lstat()
    need(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode),
         "SDK isolation special entry")
    try:
        source.rename(destination)
        return
    except OSError as error:
        if error.errno!=errno.EXDEV or not stat.S_ISDIR(info.st_mode):raise
    destination.mkdir(mode=0o700)
    moved=[]
    try:
        created=destination.lstat()
        need((created.st_uid,created.st_gid)==(info.st_uid,info.st_gid),"SDK isolation directory owner differs")
        for child in sorted(source.iterdir()):
            relocate_tree(child,destination/child.name)
            moved.append(child.name)
        os.chmod(destination,stat.S_IMODE(info.st_mode))
        os.utime(destination,ns=(info.st_atime_ns,info.st_mtime_ns))
        source.rmdir()
    except BaseException:
        # No compiler/linker is run until concealment has succeeded. Roll
        # back completed moves; if rollback itself fails the guest is rejected.
        os.chmod(destination,0o700)
        for name in reversed(moved):relocate_tree(destination/name,source/name)
        destination.rmdir()
        raise

@contextmanager
def hidden_tree(source,destination):
    need(source.parent==destination.parent and source.is_dir() and not source.is_symlink(),
         "SDK isolation root boundary")
    relocate_tree(source,destination)
    try:
        need(not os.path.lexists(source) and destination.is_dir() and not destination.is_symlink(),
             "SDK original tree not isolated")
        yield
    finally:
        relocate_tree(destination,source)
        need(source.is_dir() and not source.is_symlink() and not os.path.lexists(destination),
             "SDK original tree not restored")

def run_guest(work, runtime_root, receipt, env):
    mpv=work/"work/mpv";ff=mpv/"ffmpeg";source=ff/"libavutil/version.c"
    archive=Path("/opt/ffbuild/lib/libavutil.a");linked=mpv/"build/libmpv-2.dll"
    original=work/"out/runtime/libmpv-2.dll";staged=runtime_root/"out/runtime/libmpv-2.dll"
    old_archive=receipt["members"][ARCHIVE_ROLE]
    need(whole.file_identity(archive)==old_archive and whole.file_identity(original)==whole.file_identity(staged)
         and whole.file_identity(staged)["sha256"]==receipt["runtime_binary_sha256"],"immutable original rebuild inputs")
    source_raw=whole.read(source)
    need(whole.cmd(["git","-C",str(ff),"rev-parse","HEAD"],capture=True).decode().strip()==FFMPEG_REV
         and whole.cmd(["git","-C",str(ff),"show","HEAD:libavutil/version.c"],capture=True)==source_raw,"pinned FFmpeg marker source differs")
    served=runtime_root/"out/sources/ffmpeg.tar.gz"
    served_identity=whole.file_identity(served)
    need(served_identity==receipt["members"]["out/sources/ffmpeg.tar.gz"],"served FFmpeg source archive identity")
    with tarfile.open(served,"r:gz") as tar:
        names=[m for m in tar if m.name=="ffmpeg/libavutil/version.c"]
        need(len(names)==1 and names[0].isfile() and 0<names[0].size<=128*1024,"served FFmpeg version source member")
        served_raw=tar.extractfile(names[0]).read(128*1024+1)
    need(served_raw==source_raw,"served FFmpeg source differs from actual configured build")
    config_sha=whole.file_identity(ff/"config.h")["sha256"]
    scratch=work.parent/"relink-smoke";scratch.mkdir()
    exe=scratch/"probe.exe";dll=scratch/"libmpv-2.dll"
    c_source=Path(__file__).with_name("relink_smoke.c")
    log=scratch/"commands.log"
    def execute(args,*,cwd=scratch,timeout=600,execution_env=env):
        # Only the owned isolated guest; logs never leave local scratch.
        with log.open("ab") as fp:
            subprocess.run(args,cwd=cwd,env=execution_env,stdin=subprocess.DEVNULL,stdout=fp,stderr=subprocess.STDOUT,timeout=timeout,check=True)
        need(log.stat().st_size<=16*1024**2,"replacement local log cap")
    def probe(expected,execution_env=env):
        p=subprocess.run(["wine",str(exe),str(expected)],cwd=scratch,env=execution_env,stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=90,check=True)
        need(len(p.stdout)<=1024**2,"replacement smoke output cap")
        return parse_smoke(p.stdout,expected)
    execute([env["CC"],"-std=gnu11","-O2","-I"+str(mpv/"artifact-libmpv/include"),str(c_source),"-o",str(exe)],timeout=120)
    # Pure synthetic PCM test vector, no external/user media.
    with wave.open(str(scratch/"synthetic.wav"),"wb") as wav:
        wav.setnchannels(1);wav.setsampwidth(2);wav.setframerate(48000)
        wav.writeframes(struct.pack("<48000h",*(1000 if i%32<16 else -1000 for i in range(48000))))
    shutil.copyfile(original,dll);baseline=probe(0)
    # Construct the exact portable SDK solely from immutable retained actual
    # linked inputs and the served source archive/generated header closure.
    import relink_sdk as sdk
    material=whole.json.loads((runtime_root/"out/build/link-material-preservation.json").read_bytes())
    plan,roles=sdk.capture_link_plan(runtime_root,material,receipt)
    plan["compile_argv"],required=sdk.compile_capture(ff,env)
    export=scratch/"sdk-export";export.mkdir()
    review=scratch/"review-source";review.mkdir()
    plan["source_members"],plan["generated_members"]=sdk.stage_served_sources(ff,served,required,review,export)
    plan.update(schema="windows-clean-relink-sdk-v1",pinned_base_image=whole.BASE,served_ffmpeg_source_sha256=served_identity["sha256"])
    sdk.verify_portable_plan(plan,receipt)
    export_identity=sdk.export_sdk(review,export,plan)
    clean=scratch/"clean-sdk";clean.mkdir()
    sdk.materialize_inputs(clean,runtime_root,plan,roles)
    clean_ff=sdk.materialize_served_source(clean,export,served,plan)
    clean_source=clean_ff/"libavutil/version.c"
    need(whole.read(clean_source)==served_raw,"clean SDK served source mismatch")
    clean_source.write_bytes(modified_source(served_raw))
    clean_archive=clean/"inputs/prefix/lib/libavutil.a"
    need(whole.file_identity(clean_archive)==old_archive,"clean SDK original archive differs")
    # Physically hide both original writable build and dependency prefix. The
    # linker/compile stage can only resolve clean SDK bytes or exact pinned tools.
    hidden_mpv=work/"work/mpv-original-hidden"
    hidden_prefix=Path("/opt/ffbuild-original-hidden")
    need(not hidden_mpv.exists() and not hidden_prefix.exists(),"SDK isolation target exists")
    clean_env={k:v for k,v in env.items() if k not in {"LIBRARY_PATH","CPATH","C_INCLUDE_PATH","CPLUS_INCLUDE_PATH","PKG_CONFIG_PATH"}}
    clean_env["PATH"]=":".join(p for p in env["PATH"].split(":") if p and not p.startswith(("/opt/ffbuild",str(mpv))))
    for tool in (plan["compile_argv"][0],plan["link_argv"][0],env["AR"],env["RANLIB"]):
        resolved=Path(shutil.which(tool,path=clean_env["PATH"])).resolve()
        need(resolved.is_relative_to("/opt/ct-ng"),"SDK selected compiler/archive driver outside pinned cross-toolchain")
    original_members=whole.cmd([env["AR"],"t",str(clean_archive)],capture=True).decode().splitlines()
    need(original_members.count("version.o")==1,"SDK original libavutil version.o archive member")
    prefix=Path("/opt/ffbuild")
    verify_relink_prefix_directories(prefix)
    with hidden_tree(mpv,hidden_mpv), hidden_tree(prefix,hidden_prefix):
        need(not os.path.lexists(mpv) and not os.path.lexists(prefix),"SDK original source/prefix not isolated")
        execute(plan["compile_argv"],cwd=clean_ff,execution_env=clean_env)
        obj=clean_ff/"libavutil/version.o"
        need(obj.is_file(),"SDK modified LGPL source object not rebuilt")
        execute([env["AR"],"r",str(clean_archive),str(obj)],cwd=clean,execution_env=clean_env)
        execute([env["RANLIB"],str(clean_archive)],cwd=clean,execution_env=clean_env)
        new_archive=whole.file_identity(clean_archive)
        need(new_archive!=old_archive and whole.file_identity(clean_ff/"config.h")["sha256"]==config_sha,
             "SDK modified archive/config identity differs")
        execute(plan["link_argv"],cwd=clean,execution_env=clean_env)
        checked_inputs=sdk.validate_clean_map(clean,plan,new_archive)
        replacement=whole.file_identity(clean/"libmpv-2.dll")
        need(replacement["sha256"]!=receipt["linked_binary_sha256"],"SDK relinked DLL unchanged")
        shutil.copyfile(clean/"libmpv-2.dll",dll);modified=probe(1,clean_env)
        need(baseline["api_version"]==modified["api_version"],"replacement ABI mismatch")
    # Compare the exact original prefix inventory (ordinary bytes, file modes,
    # and symlink targets) after restoration, not merely the retained copy.
    restored=scratch/"prefix-restored.json"
    whole.prefix_inventory(prefix,restored)
    need(whole.file_identity(restored)==whole.file_identity(work/"prefix-after.json"),"SDK restored prefix differs")
    server=shutil.which("wineserver",path=env["PATH"])
    if server:execute([server,"-w"],timeout=30)
    need(whole.file_identity(original)==whole.file_identity(staged) and whole.file_identity(staged)["sha256"]==receipt["runtime_binary_sha256"]
         and whole.file_identity(runtime_root/ARCHIVE_ROLE)==old_archive,"original candidate mutated during replacement smoke")
    return {"schema":"windows-libavutil-relink-smoke-v1","original_runtime_sha256":receipt["runtime_binary_sha256"],
            "original_linked_sha256":receipt["linked_binary_sha256"],"original_archive_sha256":old_archive["sha256"],
            "modified_archive_sha256":new_archive["sha256"],"modified_linked_sha256":replacement["sha256"],
            "original_config_sha256":config_sha,"modified_source_sha256":whole.sha(modified_source(source_raw)),
            "original_source_sha256":whole.sha(source_raw),"ffmpeg_revision":FFMPEG_REV,
            "served_source_archive_sha256":served_identity["sha256"],"served_source_member_verified":True,"full_companion_only_rebuild_verified":False,
            "clean_sdk_relink_verified":True,"original_prefix_and_work_hidden_during_link":True,"clean_sdk_linked_input_count":checked_inputs,
            "source_dependency_count":len(required),"sdk_export_index_sha256":export_identity["sha256"],"sdk_export_index_bytes":export_identity["bytes"],
            "sdk_plan_sha256":whole.sha(whole.canonical(plan)),
            "baseline":baseline,"replacement":modified,"test_dll_uploaded":False,"complete_relink_rights_reviewed":False}

def verify_receipt(receipt,runtime):
    need(type(receipt) is dict and set(receipt)=={"schema","original_runtime_sha256","original_linked_sha256","original_archive_sha256",
         "modified_archive_sha256","modified_linked_sha256","original_config_sha256","modified_source_sha256","original_source_sha256","ffmpeg_revision",
         "baseline","replacement","test_dll_uploaded","complete_relink_rights_reviewed","served_source_archive_sha256","served_source_member_verified","full_companion_only_rebuild_verified",
         "clean_sdk_relink_verified","original_prefix_and_work_hidden_during_link","clean_sdk_linked_input_count","source_dependency_count",
         "sdk_export_index_sha256","sdk_export_index_bytes","sdk_plan_sha256"} and receipt["schema"]=="windows-libavutil-relink-smoke-v1"
         and receipt["original_runtime_sha256"]==runtime["runtime_binary_sha256"] and receipt["original_linked_sha256"]==runtime["linked_binary_sha256"]
         and receipt["original_archive_sha256"]==runtime["members"][ARCHIVE_ROLE]["sha256"]
         and receipt["original_config_sha256"]==runtime["members"]["out/build/config.h"]["sha256"] and receipt["ffmpeg_revision"]==FFMPEG_REV
         and receipt["served_source_archive_sha256"]==runtime["members"]["out/sources/ffmpeg.tar.gz"]["sha256"]
         and receipt["served_source_member_verified"] is True and receipt["full_companion_only_rebuild_verified"] is False
         and receipt["clean_sdk_relink_verified"] is True and receipt["original_prefix_and_work_hidden_during_link"] is True
         and type(receipt["clean_sdk_linked_input_count"]) is int and receipt["clean_sdk_linked_input_count"]>0
         and type(receipt["source_dependency_count"]) is int and receipt["source_dependency_count"]>0
         and type(receipt["sdk_export_index_bytes"]) is int and 0<receipt["sdk_export_index_bytes"]<=1024*1024
         and whole.SHA.fullmatch(receipt["sdk_export_index_sha256"]) and whole.SHA.fullmatch(receipt["sdk_plan_sha256"])
         and receipt["test_dll_uploaded"] is False and receipt["complete_relink_rights_reviewed"] is False,
         "replacement smoke original candidate binding")
    for key in ("modified_archive_sha256","modified_linked_sha256","modified_source_sha256","original_source_sha256"):
        need(whole.SHA.fullmatch(receipt[key]),"replacement smoke identity")
    need(receipt["modified_archive_sha256"]!=receipt["original_archive_sha256"] and receipt["modified_linked_sha256"]!=receipt["original_linked_sha256"]
         and receipt["modified_source_sha256"]!=receipt["original_source_sha256"],"replacement smoke candidate unchanged")
    base,new=receipt["baseline"],receipt["replacement"]
    need(type(base.get("api_version")) is int and base["api_version"]>0
         and base=={"api_version":base["api_version"],"modified_marker":False,"synthetic_pcm_decoded":True,"eof":True}
         and new=={**base,"modified_marker":True},"replacement smoke ABI/marker/decode proof")
    return receipt

GME_RECIPE="scripts.d/50-gme.sh"
GME_ORIGINAL_BLOB="d625baf3eec3d19c866e827b6b0a9cde8261d6e1"
GME_ARCHIVE="lib/libgme.a"
GME_PROOF="source-policy/gme-lgpl-profile.json"
GME_EFFECTIVE_RECIPE_SHA="10d3e6df058c5042f0765ed6df3598955491c46e40b8d71a2afaceef7cf9c899"

def gme_recipe(raw):
    need(whole.git_blob(raw)==GME_ORIGINAL_BLOB,"pinned GME recipe identity")
    text=raw.decode("utf-8")
    old=" -DENABLE_UBSAN=OFF ..\n"
    new=" -DENABLE_UBSAN=OFF -DGME_YM2612_EMU=Nuked ..\n    grep -Fx 'GME_YM2612_EMU:STRING=Nuked' CMakeCache.txt\n"
    need(text.count(old)==1,"GME configuration recipe seam")
    return text.replace(old,new).encode()

def gme_proof(members,before,after):
    need(len(members)<=256*1024,"GME archive member bound")
    names=members.decode("ascii").splitlines()
    need(0<len(names)<=4096 and all(re.fullmatch(r"[A-Za-z0-9_.+-]+",n) for n in names),
         "GME archive member names")
    nuked=[n for n in names if re.fullmatch(r"(?:.*-)?Ym2612_Nuked(?:\.cpp)?\.(?:o|obj)",n)]
    need(len(nuked)==1 and not any("YM2612_MAME" in n.upper() or "YM2612_GENS" in n.upper() for n in names),
         "GME actual default LGPL Nuked archive selection not proven")
    row=before["files"].get(GME_ARCHIVE)
    need(row and row.get("kind")=="file" and row==after["files"].get(GME_ARCHIVE),"GME archive changed across runtime")
    return {"schema":"windows-gme-lgpl-nuked-v1","source_commit":"579fc3b64ae20fe3c1adbd4561c44c9f222136b9",
            "archive_sha256":row["sha256"],"member_list_sha256":whole.sha(members),
            "nuked_member":nuked[0],"gpl_mame_member_absent":True,"source_rights_reviewed":False}
