"""Current main GPL candidate observations only; never distribution admission."""
import hashlib
import re
import struct
from zipfile import ZipFile

from promotion import need, small, entry_digest, zipfiles

ABIS={"arm64-v8a":183,"armeabi-v7a":40,"x86_64":62}
JNI=set("create init destroy attachSurface detachSurface command setOptionString observeProperty grabThumbnail rillframeTrackSnapshotApiVersion rillframeRequestTrackSnapshotV1".split()) | {op+"Property"+kind for op in ("get","set") for kind in ("Int","Double","Boolean","String")}

def exact(value,keys):
    need(type(value) is dict and set(value)==set(keys),"current observation shape")

def flags(value,yes,no):
    need(all(value[k] is True for k in yes) and all(value[k] is False for k in no),"current observation authority scope")

def sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}",value) is not None

def source_path(value):
    need(type(value) is str and 0<len(value)<=4096 and not value.startswith("/") and "\\" not in value and not any(ord(c)<32 or ord(c)==127 for c in value),"current unsafe source path")
    value.encode("utf-8","strict")
    parts=value.split("/")
    need(len(parts)<=128 and all(p not in ("",".","..") and p.casefold()!=".git" for p in parts),"current unsafe source component")
    return value

def deferred_policy(name,pin,url):
    if (name,pin,url)==("mpv-android","fdf74f6830c47dbaa8a22ac79726e8303f1db5af","https://github.com/mpv-android/mpv-android.git"):
        return {"path":"app/src/main/jniLibs","target":"libs/","gitBlob":"2f36f26d381a244aea335c0a8fa6f6d3c6ea5c38","generatedPath":"app/src/main/libs"}
    return None

def group_inventory(g,pin,url):
    exact(g,{"group","declaredPin","archiveName","archiveSha256","archiveBytes","tree","gitRepositories","noticeCandidates","originalSourceObserved","deferredGeneratedJniLink"})
    tree=g["tree"];exact(tree,{"entries","files","payloadBytes","inventorySha256"})
    need(all(type(tree[k]) is int for k in ("entries","files","payloadBytes")) and 0<tree["files"]<=tree["entries"]<=100000 and 0<=tree["payloadBytes"]<=768*1024*1024 and sha(tree["inventorySha256"]),"current source inventory summary")
    rows=g["gitRepositories"]
    need(type(rows) is list and len(rows)<=128,"current Git repository observation bound")
    if url.endswith(".git"):
        need(bool(rows),"current Git root observation missing")
        seen=set();links=0
        for i,r in enumerate(rows):
            exact(r,{"path","commit","tree","commitBodySha256","treeListingSha256","gitlinks"})
            path=r["path"]
            if i==0:need(path=="." and r["commit"]==pin,"current Git root pin")
            else:source_path(path)
            need(path not in seen and all(type(r[k]) is str and re.fullmatch(r"[0-9a-f]{40}",r[k]) for k in ("commit","tree")) and all(sha(r[k]) for k in ("commitBodySha256","treeListingSha256")) and type(r["gitlinks"]) is int and 0<=r["gitlinks"]<=127,"current Git observation shape")
            seen.add(path);links+=r["gitlinks"]
        need(links==len(rows)-1,"current Git recursive observation count")
    else:need(not rows,"unexpected Git observations for release archive")
    policy=deferred_policy(g["group"],pin,url)
    need(g["deferredGeneratedJniLink"]==policy and (g["group"]!="mpv-android" or policy is not None),"current deferred JNI policy")
    return tree["payloadBytes"]

def elf(raw,abi,player):
    cls=1 if abi=="armeabi-v7a" else 2
    need(len(raw)>=(64 if cls==2 else 52) and raw[:7]==b"\x7fELF"+bytes([cls,1,1]),"current ELF header")
    a=struct.unpack_from("<HHIQQQIHHHHHH" if cls==2 else "<HHIIIIIHHHHHH",raw,16)
    typ,mach,ver,entry,phoff,shoff,fl,ehsize,phsize,phnum,shsize,shnum,shstr=a
    need((typ,mach,ver,ehsize)==(3,ABIS[abi],1,64 if cls==2 else 52) and phsize==(56 if cls==2 else 32) and 0<phnum<128 and phoff+phnum*phsize<=len(raw),"current ELF program table")
    alignment=4096 if cls==1 else 16384
    loads=0
    for i in range(phnum):
        p=struct.unpack_from("<IIQQQQQQ" if cls==2 else "<IIIIIIII",raw,phoff+i*phsize)
        if cls==2:t,f,off,va,pa,filesz,memsz,align=p
        else:t,off,va,pa,filesz,memsz,f,align=p
        if t==1:
            need(align>=alignment and align&(align-1)==0 and (off-va)%align==0 and filesz<=memsz and off+filesz<=len(raw),"current ELF LOAD alignment")
            loads+=1
    need(loads>0,"current ELF missing LOAD")
    if not player:return
    need(shsize==(64 if cls==2 else 40) and 0<shnum<=8192 and shoff+shnum*shsize<=len(raw),"current ELF section table")
    sections=[struct.unpack_from("<IIQQQQIIQQ" if cls==2 else "<IIIIIIIIII",raw,shoff+i*shsize) for i in range(shnum)]
    dyn=[s for s in sections if s[1]==11];need(len(dyn)==1,"current ELF dynamic symbol table")
    s=dyn[0];off,size,lnk,ent=s[4],s[5],s[6],s[9]
    need(0<lnk<len(sections) and ent==(24 if cls==2 else 16) and size%ent==0 and size//ent<=250000 and off+size<=len(raw),"current ELF dynamic symbols")
    st=sections[lnk];need(st[1]==3 and st[4]+st[5]<=len(raw),"current ELF dynamic strings")
    data=raw[st[4]:st[4]+st[5]];exported=set()
    for i in range(size//ent):
        if cls==2:n,info,other,idx,val,sz=struct.unpack_from("<IBBHQQ",raw,off+i*ent)
        else:n,val,sz,info,other,idx=struct.unpack_from("<IIIBBH",raw,off+i*ent)
        if info!=0x12 or other&3 or not 0<idx<len(sections):continue
        need(n<len(data),"current ELF symbol name offset")
        end=data.find(b"\0",n);need(end>=0,"current ELF symbol name")
        prefix=b"Java_is_xyz_mpv_MPVLib_"
        if data[n:end].startswith(prefix):exported.add(data[n+len(prefix):end].decode("ascii"))
    need(JNI<=exported,"current player JNI export set")

ORDINARY_MATERIAL_PATHS = {"build/ordinary-materials.json", "build/ndk-NOTICE",
                           "build/android_ordinary_materials.py"}


def inspect_ordinary_materials(z, files, m, strict_json, match_bytes, native_rows):
    present = ORDINARY_MATERIAL_PATHS & set(files)
    if not present:
        return {}
    need(present == ORDINARY_MATERIAL_PATHS and
         m["schema"] == "rillframe-android-media-fresh-candidate-v1", "ordinary component coverage")
    from android_ordinary_materials import project, E, ARCHES
    raw = small(z, "build/ordinary-materials.json")
    obj = strict_json(raw)
    reconstructed = project(obj["generated"], obj["sdk"], obj["installed"], obj["runtimeZip"],
                            obj["candidateManifest"], obj["sourceObservation"], obj["nativeDynamicObservation"])
    need(E.canonical(obj) == E.canonical(reconstructed) and raw == E.canonical(reconstructed) + b"\n",
         "ordinary component schema or authority")
    expected = {r["library"]: {k: r[k] for k in ("bytes", "sha256")} for r in native_rows}
    need(E.canonical(obj["installed"]) == E.canonical(expected) and
         E.canonical(obj["runtimeZip"]) == E.canonical(m["runtime_zip"]) and
         E.canonical(obj["sdk"]["metadata"]["source.properties"]) == E.canonical(m["ndk_properties"]),
         "ordinary component candidate bytes")
    for path, pin in (("android-runtime.zip", obj["runtimeZip"]),
                      ("build/fresh-candidate.json", obj["candidateManifest"]),
                      ("build/source-evidence.json", obj["sourceObservation"]),
                      ("build/native-link-observation.json", obj["nativeDynamicObservation"]),
                      ("build/ndk.properties", obj["sdk"]["metadata"]["source.properties"]),
                      ("build/ndk-NOTICE", obj["sdk"]["metadata"]["NOTICE"])):
        match_bytes(z, files, path, pin)
    # Existing ordinary artifact already retains these exact generated config bytes.
    # Other generated/SDK metadata remain hash-only observations, not independent raw verification.
    for arch in ARCHES:
        for role, file in (("ffmpeg-config.h", "ffmpeg"), ("mpv-config.h", "mpv")):
            pin = {k: obj["generated"][arch][role][k] for k in ("bytes", "sha256")}
            match_bytes(z, files, "build/" + file + "-" + arch + ".h", pin)
    return {"androidOrdinaryMaterialObservationSha256": hashlib.sha256(raw).hexdigest(),
            "androidOrdinaryMaterialCandidateBindingVerified": True}


SELECTED_LINK_PATHS = {"build/ordinary-selected-link-observation.json", "build/android_ordinary_selected_link.py"}
SELECTED_BINDINGS = {"runtimeZip": "android-runtime.zip", "candidateManifest": "build/fresh-candidate.json",
                     "sourceObservation": "build/source-evidence.json",
                     "nativeDynamicObservation": "build/native-link-observation.json",
                     "materialsObservation": "build/ordinary-materials.json"}


def inspect_selected_link(z, files, m, strict_json, match_bytes, native_rows):
    present = SELECTED_LINK_PATHS & set(files)
    if not present:
        return {}
    import android_link_evidence as E
    need(present == SELECTED_LINK_PATHS and ORDINARY_MATERIAL_PATHS <= set(files) and
         m["schema"] == "rillframe-android-media-fresh-candidate-v1", "selected observation coverage")
    raw = small(z, "build/ordinary-selected-link-observation.json")
    obj = strict_json(raw)
    exact(obj, {"schema", *SELECTED_BINDINGS, "linker", "links", "selectedLinkReplayBytesObserved",
                "sourceAttributionVerified", *E.NEGATIVE})
    need(obj["schema"] == "android-ordinary-selected-link-observation-v1" and
         raw == E.canonical(obj) + b"\n", "selected observation schema")
    flags(obj, {"selectedLinkReplayBytesObserved"}, {"sourceAttributionVerified", *E.NEGATIVE})
    expected = {r["library"]: {k: r[k] for k in ("bytes", "sha256")} for r in native_rows}
    exact(expected, E.LINKS | E.SDK)
    exact(obj["links"], E.LINKS)
    E.meta(obj["linker"], 512 * E.MIB)
    need(obj["linker"]["sha256"] == "e056852f9ab38648c7eed62e29673998e038110641b36d84d5556b5ffc2ecc0d", "selected linker pin")
    for role, row in obj["links"].items():
        exact(row, {"rawReplay", "shipped", "selectedSha256", "selectedCount", "install", "captureTerminal"})
        for name in ("rawReplay", "shipped", "captureTerminal"):
            E.meta(row[name], 512 * E.MIB)
        need(E.canonical(row["shipped"]) == E.canonical(expected[role]) and
             sha(row["selectedSha256"]) and type(row["selectedCount"]) is int and
             0 < row["selectedCount"] <= 32768, "selected observation role")
        install = row["install"]
        if set(install) == {"unchanged"}:
            need(install["unchanged"] is True and E.canonical(row["rawReplay"]) == E.canonical(row["shipped"]),
                 "selected unchanged chain")
        else:
            exact(install, {"stripReceiptSha256", "stripInput", "stripArgvSha256"})
            E.meta(install["stripInput"], 512 * E.MIB)
            need(E.canonical(install["stripInput"]) == E.canonical(row["rawReplay"]) and
                 sha(install["stripReceiptSha256"]) and sha(install["stripArgvSha256"]), "selected strip chain")
    for field, path in SELECTED_BINDINGS.items():
        E.meta(obj[field], 512 * E.MIB)
        match_bytes(z, files, path, obj[field])
    return {"androidOrdinarySelectedLinkObservationSha256": hashlib.sha256(raw).hexdigest(),
            "androidOrdinarySelectedLinkCandidateBindingVerified": True}


def inspect_observations(z,files,m,strict_json,match_bytes):
    source=strict_json(small(z,"build/source-evidence.json"))
    yes={"allDeclaredSourceArchivesObserved","allDeclaredGroupsHaveNoticeCandidates"}
    no={"fullCorrespondingSourceVerified","noticeCompletenessVerified","distributionRightsReviewed","actualLinkClosureVerified","relinkVerified","releaseAuthorized"}
    exact(source,yes|no|{"schema","groups","appliedPatchSha256","declaredPatchSha256"})
    need(source["schema"]=="android-source-observation-v1","current source schema");flags(source,yes,no)
    lock={}
    for line in small(z,"build/sources.lock").decode("ascii").splitlines():
        name,pin,url=line.split(" ");lock[name]=(name+".tar.gz" if url.endswith(".git") else url.rsplit("/",1)[1],pin,url)
    groups=source["groups"];need(type(groups) is list and len(groups)==len(lock)==16,"current source groups")
    seen=set();notices=set();payload=0
    for g in groups:
        name=g["group"];need(name in lock and name not in seen,"current source group");seen.add(name)
        archive,pin,url=lock[name];r=m["sources"][archive]
        payload+=group_inventory(g,pin,url)
        need(g["archiveName"]==archive and g["declaredPin"]==pin and g["originalSourceObserved"] is True and type(g["archiveBytes"]) is int and g["archiveBytes"]==r["bytes"] and g["archiveSha256"]==r["sha256"],"current source archive identity")
        need(g==strict_json(small(z,"build/source-evidence-"+name+".json")),"current per-group receipt mismatch")
        ns=g["noticeCandidates"];need(type(ns) is list and 0<len(ns)<=256,"current notice count")
        group_notice_bytes=0;source_paths=set();leaf_names=set()
        for n in ns:
            exact(n,{"sourcePath","outputName","bytes","sha256","kind"})
            path=source_path(n["sourcePath"]);leaf=source_path(n["outputName"])
            need("/" not in leaf and type(n["bytes"]) is int and 0<n["bytes"]<=4*1024*1024 and sha(n["sha256"]),"current notice leaf")
            embedded={"lua":"doc/readme.html","gas-preprocessor":"gas-preprocessor.pl"}
            expected_kind="embedded_candidate" if embedded.get(name)==path else "named_notice_candidate"
            expected_leaf=("embedded-" if expected_kind=="embedded_candidate" else "nested-")+hashlib.sha256(path.encode()).hexdigest()[:24] if expected_kind=="embedded_candidate" or "/" in path else path
            need(leaf==expected_leaf and n["kind"]==expected_kind and (expected_kind=="embedded_candidate" or re.match(r"(?i)^(licen[cs]e|copying|copyright|notice)",path.rsplit("/",1)[-1])),"current notice source projection")
            need(path not in source_paths and leaf.casefold() not in leaf_names,"current notice alias")
            source_paths.add(path);leaf_names.add(leaf.casefold());group_notice_bytes+=n["bytes"]
            key=name+"/"+leaf;need(key not in notices and key in m["observed_notices"] and n["kind"] in ("embedded_candidate","named_notice_candidate"),"current notice identity")
            need(m["observed_notices"][key]=={k:n[k] for k in ("bytes","sha256")},"current notice manifest mismatch")
            notices.add(key);match_bytes(z,files,"licenses/"+key,{k:n[k] for k in ("bytes","sha256")})
        need(group_notice_bytes<=32*1024*1024,"current notice aggregate")
    need(seen==set(lock) and notices==set(m["observed_notices"]) and len(notices)<=256 and payload<=2*1024*1024*1024,"current source notice coverage")
    for name,k in (("mpv-android-applied.patch","appliedPatchSha256"),("end-file-reason.patch","declaredPatchSha256")):
        need(sha(source[k]) and entry_digest(z,"build/"+name)==source[k],"current patch observation")
    generated=set()
    for arch in ("arm64","armv7l","x86_64"):
        rec=strict_json(small(z,"build/generated-"+arch+".json"))
        exact(rec,{"schema","architecture","files","configuredNinjaGraphObserved","actualLinkCommandVerified","actualLinkClosureVerified"})
        need(rec["schema"]=="android-generated-build-observation-v1" and rec["architecture"]==arch,"current generated identity")
        flags(rec,{"configuredNinjaGraphObserved"},{"actualLinkCommandVerified","actualLinkClosureVerified"})
        expected={"generated-"+arch+"-"+name for name in ("crossfile.txt","ffmpeg-config.mak","mpv-meson-dependencies.json","mpv-meson-targets.json","mpv-meson-buildoptions.json","mpv-configured-ninja-commands.txt")}
        need(set(rec["files"])==expected,"current generated material coverage")
        for name,r in rec["files"].items():match_bytes(z,files,"build/"+name,r)
        generated|=expected
    rec=strict_json(small(z,"build/native-link-observation.json"))
    yes={"actualDynamicDependenciesObserved","deferredGeneratedJniLinkResolved"};no={"actualStaticLinkInputsVerified","actualLinkClosureVerified","relinkVerified","releaseAuthorized"}
    exact(rec,yes|no|{"schema","libraries"});need(rec["schema"]=="android-native-dynamic-observation-v1","current native observation schema");flags(rec,yes,no)
    rows=rec["libraries"];need(type(rows) is list and len(rows)==30,"current native record count")
    seen=set()
    with z.open("android-runtime.zip") as packed, ZipFile(packed) as runtime:
        natives=zipfiles(runtime)
        for r in rows:
            exact(r,{"library","bytes","sha256","needed","dynamicReportSha256"})
            name=r["library"];need(name in natives and name not in seen and r["sha256"]==m["native_libraries_sha256"][name] and sha(r["dynamicReportSha256"]),"current native record identity");seen.add(name)
            need(type(r["needed"]) is list and len(r["needed"])<=64 and all(type(v) is str and re.fullmatch(r"[A-Za-z0-9_.+-]+",v) for v in r["needed"]),"current dynamic report shape")
            need(0<natives[name].file_size<=128*1024*1024,"current native bound")
            match_bytes(runtime,natives,name,{k:r[k] for k in ("bytes","sha256")})
            elf(runtime.read(name),name.split("/")[1],name.endswith("/libplayer.so"))
        need(seen==set(natives),"current native coverage")
    ordinary = inspect_ordinary_materials(z,files,m,strict_json,match_bytes,rows)
    selected = inspect_selected_link(z,files,m,strict_json,match_bytes,rows)
    return {"androidSourceObservationSha256":entry_digest(z,"build/source-evidence.json"),"androidNativeObservationSha256":entry_digest(z,"build/native-link-observation.json"),"androidDeclaredSourceGroupsObserved":16,"androidObservedNoticeCount":len(notices),"androidGeneratedMaterialCount":len(generated),"androidNativeAlignmentVerified":True,"androidPlayerJniExportsVerified":True,**ordinary,**selected}
