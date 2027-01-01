"""Read-only inventory of concrete gaps in one already reviewed GPL candidate.

No artifact retrieval, source extraction, tool execution or license decision.
Input is the exact previously retained small public metadata, not a new seed.
"""
import hashlib
import json
import re

PINS={
    "review-receipt.json":"88f36a43d0431bc9ebc597a8ff3309e0d39a0583614d319e3db519e1f5d71053",
    "fresh-candidate.json":"ffcd007e9b18285c14115183ae37c05934104512be39db345662edaaf5e79444",
    "source-evidence.json":"00d65a8f9030ad366278cf83a62aa01f045b08d64997f790417189b9d8447133",
    "native-link-observation.json":"332009550d79605f911066e330e4766b318ec101ac520dc896e8036db547993e",
    "SHA256SUMS":"2743ba900dbc296b1a0013b657513a89ddd15f200aea6c91c4d0fc55816e1703"}
ARCHES=("arm64","armv7l","x86_64")
ABIS=("arm64-v8a","armeabi-v7a","x86_64")
LIBS="mpv player c++_shared avcodec avdevice avfilter avformat avutil swresample swscale".split()
NATIVES={f"lib/{abi}/lib{n}.so" for abi in ABIS for n in LIBS}
CONFIGS={f"{lib}-{arch}.h" for lib in ("ffmpeg","mpv") for arch in ARCHES}
NEGATIVE=("fullCorrespondingSourceVerified","noticeCompletenessVerified","distributionRightsReviewed",
          "actualLinkClosureVerified","relinkVerified","releaseAuthorized","consumerLockUpdateAuthorized")

def need(ok,code):
    if not ok:raise ValueError(code)

def sha(data):return hashlib.sha256(data).hexdigest()

def checksum_inventory(raw):
    need(type(raw) is bytes and 0<len(raw)<=128*1024,"checksum bound")
    result={}
    for line in raw.decode("utf-8","strict").splitlines():
        m=re.fullmatch(r"([a-f0-9]{64})  \./([A-Za-z0-9_.+/-]+)",line)
        need(m is not None,"checksum row")
        name=m[2];need(name not in result and all(x not in ("",".","..") for x in name.split("/")),"duplicate/unsafe checksum path")
        result[name]=m[1]
    return result

def flags(raw,expected):
    text=raw.decode("ascii","strict");result={}
    for k,v in expected.items():
        rows=re.findall(r"^\s*#\s*define\s+"+re.escape(k)+r"\b([^\r\n]*)\r?$",text,re.M)
        need(len(rows)==1 and rows[0].strip()==str(v),"unexpected GPL configuration flag")
        result[k]=v
    return result

def classify_needed(libraries):
    packaged={n.rsplit("/",1)[-1] for n in NATIVES}
    observed={n for row in libraries for n in row["needed"]}
    return {"packagedNamesObserved":sorted(observed&packaged),"unbundledDynamicNamesObserved":sorted(observed-packaged),
            "staticLinkInputsInferred":False}

def observe(raw):
    need(type(raw) is dict and set(raw)==set(PINS)|CONFIGS,"exact retained metadata set")
    need(all(type(raw[k]) is bytes and sha(raw[k])==v for k,v in PINS.items()),"exact GPL metadata pins")
    r,m,s,n=(json.loads(raw[k]) for k in ("review-receipt.json","fresh-candidate.json","source-evidence.json","native-link-observation.json"))
    need(r["schema"]=="rillframe-current-media-android-candidate-review-v1" and r["runId"]==53130002552
         and r["artifactId"]==18398801064 and r["recipeRevision"]=="9a17c8d079796c540fb4224a1cddaad2798e9c82"
         and r["artifactSha256"]=="8d8b37160c3c8d5ec339d0ae64110618d1b3efd73f20570e0e1f4de9e25fa637"
         and r["candidateManifestSha256"]==PINS["fresh-candidate.json"] and r["androidSourceObservationSha256"]==PINS["source-evidence.json"]
         and r["androidNativeObservationSha256"]==PINS["native-link-observation.json"] and r["outerChecksumsSha256"]==PINS["SHA256SUMS"]
         and r["validationOnly"] is r["candidateBytesVerified"] is True
         and all(r[k] is False for k in NEGATIVE),"exact GPL review scope")
    sums=checksum_inventory(raw["SHA256SUMS"]);need(len(sums)==128,"exact original outer checksum coverage")
    config={}
    for arch in ARCHES:
        config[arch]={}
        for lib,expected in (("ffmpeg",{"CONFIG_GPL":1,"CONFIG_GPLV3":1,"CONFIG_VERSION3":1,"CONFIG_NONFREE":0,"CONFIG_LGPLV3":0}),
                             ("mpv",{"HAVE_GPL":1,"HAVE_DVBIN":1,"HAVE_VULKAN":0})):
            key=f"{lib}-{arch}.h";need(sha(raw[key])==sums[f"build/{key}"],"exact config bytes")
            config[arch][lib]=flags(raw[key],expected)
    groups=s["groups"];need(len(groups)==16 and len(m["sources"])==16 and len(m["observed_notices"])==45,"retained source/notice counts")
    for g in groups:
        name=g["archiveName"];archive=m["sources"][name]
        need(g["archiveSha256"]==archive["sha256"]==sums[f"sources/{name}"] and g["archiveBytes"]==archive["bytes"]
             and g["declaredPin"]==archive["declared_pin"],"source archive binding")
        for row in g["noticeCandidates"]:
            key=g["group"]+"/"+row["outputName"];notice=m["observed_notices"][key]
            need(row["sha256"]==notice["sha256"]==sums["licenses/"+key] and row["bytes"]==notice["bytes"],"notice binding")
    need(sum(len(g["noticeCandidates"]) for g in groups)==45,"notice coverage")
    needs=n["libraries"];need(len(needs)==30 and {x["library"] for x in needs}==NATIVES and
         all(x["sha256"]==m["native_libraries_sha256"][x["library"]] for x in needs),"native role identity")
    need(n["actualStaticLinkInputsVerified"] is n["actualLinkClosureVerified"] is n["relinkVerified"] is False,"native observation scope")
    sdk=[x for x in needs if x["library"].endswith("/libc++_shared.so")]
    missing_components=[f"build/ffmpeg-components-{a}.h" for a in ARCHES if f"build/ffmpeg-components-{a}.h" not in sums]
    need(len(missing_components)==3 and not any(x.endswith("/version.h") or x.endswith("-version.h") for x in sums),"baseline generated header gap changed")
    need(not {"llvm-strip","llvm-ar","llvm-ranlib"}&set(m["ndk_tool_bytes"]),"baseline tool receipt changed")
    need(not any(x.startswith("licenses/") and x.split("/")[1] in ("ndk","sdk","llvm","libcxx","libc++") for x in sums),"baseline SDK notice projection changed")
    need(s["declaredPatchSha256"]==sums["build/end-file-reason.patch"] and s["appliedPatchSha256"]==sums["build/mpv-android-applied.patch"],"JNI patch identity")
    return {"schema":"android-gpl-existing-material-gap-inventory-v1","profile":"gpl",
        "subject":{"runId":r["runId"],"head":r["recipeRevision"],"artifactId":r["artifactId"],"artifactSha256":r["artifactSha256"],
                   "reviewSha256":PINS["review-receipt.json"],"manifestSha256":PINS["fresh-candidate.json"],"sourceSha256":PINS["source-evidence.json"]},
        "observed":{"archiveCount":len(groups),"sourceArchiveBytes":sum(g["archiveBytes"] for g in groups),
            "sourceTreeFiles":sum(g["tree"]["files"] for g in groups),"sourceTreePayloadBytes":sum(g["tree"]["payloadBytes"] for g in groups),
            "noticeCandidateCount":45,"noticeCandidateBytes":sum(x["bytes"] for g in groups for x in g["noticeCandidates"]),
            "noticeCandidatesByGroup":{g["group"]:[n["sourcePath"] for n in g["noticeCandidates"]] for g in groups},
            "configuredGeneratedMaterials":r["androidGeneratedMaterialCount"],"nativeLibraries":len(needs),
            "sdkPrebuiltPackagedBytes":sum(x["bytes"] for x in sdk),"sdkPrebuiltPackagedRoles":sdk,
            "toolPins":m["ndk_tool_bytes"],"jniPatch":{"declared":s["declaredPatchSha256"],"applied":s["appliedPatchSha256"]},
            "config":config,"dynamic":classify_needed(needs)},
        "missingCollection":[
            {"id":"SDK_ORIGIN_NOTICE","need":"Exact three installed libc++_shared prebuilt bytes, SDK component/source revision/package provenance, applicable component NOTICE/license bytes; distinguish platform-only dynamic libs."},
            {"id":"GENERATED_BUILD_INPUTS","absentNamedPaths":missing_components,"need":"Per-ABI GPL component config; actual generated mpv common/version.h, exact version/timestamp recipe and source generator inputs/outputs; actual compile dependency records incl generated headers/sources."},
            {"id":"ACTUAL_TOOL_AND_STRIP","observedMissingToolPins":["llvm-strip","llvm-ar","llvm-ranlib"],"need":"Pin actual tools used (including strip and any archive tools), actual invocation and SDK origin; do not infer usage from absence or redistribute tools by default."},
            {"id":"SELECTED_SOURCE_NOTICE_MAP","need":"Actual archive/member/direct object source attribution, generated/dependency source mapping and scoped review of header/embedded/vendor/SDK notices; filename candidates alone do not prove completeness."},
            {"id":"SOURCE_REHYDRATION_RECIPE","need":"Rehash exact original archives and normalized inventories in fresh owned root; exact original JNI declaration/applied diff; explicit deterministic version/time change if needed, no reconstructed Git identity; bind exact new recipe and raw outputs."},
            {"id":"LINK_REPLAY_AND_RELEASE_REVIEW","need":"27 actual link captures/clean replays, pre-strip to shipped byte mapping; three SDK prebuilts separate; approved retention/source/notice and release review remain distinct."}],
        "archiveBytesReverified":False,"extractionVerified":False,**{k:False for k in NEGATIVE}}