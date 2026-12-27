"""Representative same-job modified FFmpeg library relink + actual libmpv decode.

Run only inside the owned network-isolated candidate guest, after immutable
original runtime stages have been produced. The modified DLL is never staged.
"""
from pathlib import Path, PurePosixPath
import re
import shutil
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
    def execute(args,*,cwd=scratch,timeout=600):
        # Only the owned isolated guest; logs never leave local scratch.
        with log.open("ab") as fp:
            subprocess.run(args,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=fp,stderr=subprocess.STDOUT,timeout=timeout,check=True)
        need(log.stat().st_size<=16*1024**2,"replacement local log cap")
    def probe(expected):
        p=subprocess.run(["wine",str(exe),str(expected)],cwd=scratch,env=env,stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=90,check=True)
        need(len(p.stdout)<=1024**2,"replacement smoke output cap")
        return parse_smoke(p.stdout,expected)
    execute([env["CC"],"-std=gnu11","-O2","-I"+str(mpv/"artifact-libmpv/include"),str(c_source),"-o",str(exe)],timeout=120)
    # Pure synthetic PCM test vector, no external/user media.
    with wave.open(str(scratch/"synthetic.wav"),"wb") as wav:
        wav.setnchannels(1);wav.setsampwidth(2);wav.setframerate(48000)
        wav.writeframes(struct.pack("<48000h",*(1000 if i%32<16 else -1000 for i in range(48000))))
    shutil.copyfile(original,dll);baseline=probe(0)
    source.write_bytes(modified_source(served_raw))
    execute(["make","-j4","libavutil/libavutil.a"],cwd=ff)
    built=ff/"libavutil/libavutil.a";new_archive=whole.file_identity(built)
    need(new_archive!=old_archive,"modified LGPL archive did not rebuild")
    shutil.copyfile(built,archive)
    need(whole.file_identity(archive)==new_archive and whole.file_identity(ff/"config.h")["sha256"]==config_sha,
         "modified archive/config identity differs")
    # Force the actual existing linker target to rebuild, not its cached output.
    linked.rename(scratch/"original-linked.dll")
    execute(["ninja","-C",str(mpv/"build"),"libmpv-2.dll"],cwd=mpv)
    replacement=whole.file_identity(linked)
    need(replacement["sha256"]!=receipt["linked_binary_sha256"],"relinked DLL unchanged")
    shutil.copyfile(linked,dll);modified=probe(1)
    need(baseline["api_version"]==modified["api_version"],"replacement ABI mismatch")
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
            "baseline":baseline,"replacement":modified,"test_dll_uploaded":False,"complete_relink_rights_reviewed":False}

def verify_receipt(receipt,runtime):
    need(type(receipt) is dict and set(receipt)=={"schema","original_runtime_sha256","original_linked_sha256","original_archive_sha256",
         "modified_archive_sha256","modified_linked_sha256","original_config_sha256","modified_source_sha256","original_source_sha256","ffmpeg_revision",
         "baseline","replacement","test_dll_uploaded","complete_relink_rights_reviewed","served_source_archive_sha256","served_source_member_verified","full_companion_only_rebuild_verified"} and receipt["schema"]=="windows-libavutil-relink-smoke-v1"
         and receipt["original_runtime_sha256"]==runtime["runtime_binary_sha256"] and receipt["original_linked_sha256"]==runtime["linked_binary_sha256"]
         and receipt["original_archive_sha256"]==runtime["members"][ARCHIVE_ROLE]["sha256"]
         and receipt["original_config_sha256"]==runtime["members"]["out/build/config.h"]["sha256"] and receipt["ffmpeg_revision"]==FFMPEG_REV
         and receipt["served_source_archive_sha256"]==runtime["members"]["out/sources/ffmpeg.tar.gz"]["sha256"]
         and receipt["served_source_member_verified"] is True and receipt["full_companion_only_rebuild_verified"] is False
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
