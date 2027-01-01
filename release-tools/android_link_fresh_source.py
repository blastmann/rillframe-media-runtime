"""Fresh current GPL source receipt binding; old candidate is reference only."""
from pathlib import Path
import hashlib,json,os,re
import android_link_capture_v2 as C
import android_link_owner as O
import android_link_materialize as M
import android_link_private_recipe as R

# Exact prior independently reviewed normalized source inventories. Compressed
# Git TAR bytes and future native outputs are not assumed equal to the seed.
REFERENCE_TREES={
"curl":"263819267832e0f7171b9f96f1b1022a18953d2e76c1b6170b4b8f2c9b78b400",
"dav1d":"602dfb5b4e6098464dd6d42f41ef1251d23665c01d4362f8b7be748fe0751105",
"ffmpeg":"7b24fdeb7f5f611ceea617d204fee2a679638a97e98610f3c24642a46951fa81",
"fontconfig":"d7760e12f9a2950f62802139c6f1187c35a613ceea88d288dc8f23fda90c120c",
"freetype2":"a6b2982398ec1b5151d177eb851acbb3bedd042358c43708450d130186e9d88b",
"fribidi":"0129ccf740f71a3d7139b26896cbbc338e3955d4e89359ee00755fecd3ddedfa",
"gas-preprocessor":"433a088d123f1b54ad880b7145ae8caec0a8004844fc8ceee9fb504cac8b599d",
"harfbuzz":"d2e0c33ffe1d4850dec30da03185510d0662a11554a5491b4e3487d205ff2a30",
"libass":"adfbcdfd8445308831108775e3c2f47f8af3a2386e4f8ad78f59c8f3d8bc1adc",
"libplacebo":"5dad9d5f57efeb39253f690b3811126052fc1e1b3510b48783c71374c94c2fcf",
"libxml2":"a65b4668b5e9b4e836fb1c3e3e29abf7d74ae61eea7e83a1d2727032c92b6a0e",
"lua":"580b5ef16ca378a4523183fe79d0486209454a99db4fd07b77765197ac0ebea3",
"mbedtls":"18bc50eefd923e6091ce8d73d81732cb311d54341b885d5cc644b32299fa1035",
"mpv":"d129f0e0dfc5a6d7fef7dde0ff6d66190eabe181c9d44e6b587afafce0cec50e",
"mpv-android":"88edb8ebe9ba24cd91e73a3179c2612cbb9c1b22ea3c24d5cdf4c1a40738d018",
"unibreak":"3d62b2d3caa93c13aadfb0349935fe808cba6163e606d087925d018fad5e016e"}
FALSE=C.AUTHORITY
APPLIED_PATCH_SHA="dfee732bde338c86c8e74c4e0069bf23f341fc472c10c2a7da65bf6be97660e6"

def require(ok,reason):
    if not ok:raise ValueError(reason)

def request(env):
    mode=env.get("RILLFRAME_ANDROID_LINK_EVIDENCE","off")
    if mode=="off":return None
    require(mode==O.MODE and env.get("RILLFRAME_ANDROID_PROFILE")=="gpl" and
            env.get("RILLFRAME_ANDROID_EVIDENCE_PUBLISH")=="false","FRESH_OPT_IN")
    version=env.get("RILLFRAME_CANDIDATE_VERSION","");head=env.get("GITHUB_SHA","");run=env.get("GITHUB_RUN_ID","")
    require(bool(re.fullmatch(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})",version)) and
            version!=O.GPL_SEED["seedCandidateVersion"] and bool(re.fullmatch(r"[0-9a-f]{40}",head)) and
            run.isascii() and run.isdigit() and int(run)>0,"FRESH_SUBJECT")
    d={"candidateVersion":version,"recipeRevision":head,"runId":int(run)}
    O.request_scope(env,d)
    return d

def validate_groups(obs,lock_rows):
    require(obs["schema"]=="android-source-observation-v1" and
            obs["allDeclaredGroupsHaveNoticeCandidates"] is True and
            obs["allDeclaredSourceArchivesObserved"] is True and
            obs["declaredPatchSha256"]==R.PATCH_SHA and
            obs["appliedPatchSha256"]==APPLIED_PATCH_SHA and
            all(obs[k] is False for k in ("actualLinkClosureVerified","distributionRightsReviewed",
                "fullCorrespondingSourceVerified","noticeCompletenessVerified","releaseAuthorized","relinkVerified")),
            "FRESH_SOURCE_RECEIPT")
    require(type(obs["groups"]) is list and len(obs["groups"])==16,"FRESH_GROUP_COUNT")
    groups={g["group"]:g for g in obs["groups"]}
    require(len(groups)==16 and set(groups)==set(REFERENCE_TREES)=={n for n,_,_ in lock_rows},
            "FRESH_GROUPS")
    for n,p,u in lock_rows:
        g=groups[n]
        require(g["declaredPin"]==p and g["originalSourceObserved"] is True and
                g["archiveName"]==(n+".tar.gz" if u.endswith(".git") else u.rsplit("/",1)[1]) and
                g["tree"]["inventorySha256"]==REFERENCE_TREES[n] and
                type(g["archiveBytes"]) is int and 0<g["archiveBytes"]<=M.MAX_ARCHIVE and
                bool(C.HEX.fullmatch(g["archiveSha256"])),"FRESH_GROUP_PIN")
        repos=g["gitRepositories"]
        require(type(repos) is list and (bool(repos) if u.endswith(".git") else not repos),"FRESH_GIT_SCOPE")
        if u.endswith(".git"):
            require(len(repos)<=128 and repos[0]["path"]=="." and repos[0]["commit"]==p,"FRESH_GIT_ROOT")
        else:require(g["archiveSha256"]==p,"FRESH_RELEASE_ARCHIVE")
    return groups

def bind_fresh(root,private,env):
    """Caller executes the normal exact source producer first, then binds its
    new actual source evidence and original archive bytes before any NDK link."""
    subject=request(env);require(subject is not None,"FRESH_OPT_IN")
    return _bind_sources(root,private,subject)

def _bind_sources(root,private,subject,*,retain_inventory=False):
    """Shared source verification after independent route-specific admission."""
    root=C.canonical(root);private=O.private_dir(private)
    require(not C.beneath(private,root),"FRESH_PRIVATE_SCOPE")
    lock=root/"android/sources.lock";require(C.digest(lock)["sha256"]==M.LOCK_SHA,"FRESH_LOCK")
    obs,raw=O.bounded_json(root/"out/build/source-evidence.json",256*1024)
    lock_rows=M.SC.source_lock(lock);groups=validate_groups(obs,lock_rows)
    require(C.digest(root/"out/build/mpv-android-applied.patch")["sha256"]==APPLIED_PATCH_SHA,"FRESH_APPLIED_PATCH")
    archive_root=C.canonical(root/"out/sources")
    require({p.name for p in archive_root.iterdir()}=={g["archiveName"] for g in groups.values()},"FRESH_ARCHIVE_CENSUS")
    result=[]
    for n,p,u in lock_rows:
        g=groups[n];archive=archive_root/g["archiveName"]
        meta={"bytes":g["archiveBytes"],"sha256":g["archiveSha256"]}
        require(C.digest(archive,M.MAX_ARCHIVE)==meta,"FRESH_ARCHIVE_PIN")
        deferred=M.S.deferred_jni_policy(n,p,u) is not None
        inventory=M.S.tar_inventory(archive,not u.endswith(".git"),deferred)
        require(M.S.inventory_summary(inventory)==g["tree"],"FRESH_ARCHIVE_TREE")
        if retain_inventory:
            with (private/("inventory-"+n+".json")).open("xb") as f:
                f.write(M.S.canonical(inventory))
        result.append({"group":n,"archive":g["archiveName"],**meta,"tree":g["tree"]})
    host=root/"work/mpv-android"
    for n,(_,after) in R.JNI.items():R.exact_bytes(host/n,after)
    binding={"schema":"android-private-gpl-fresh-source-binding-v1",**subject,
             "referenceSeedMetadataSha256":O.GPL_SEED["seedMetadataSha256"],
             "sourceEvidenceSha256":hashlib.sha256(raw).hexdigest(),"groups":result,
             "newFreshGitSourceReceiptObserved":True,"originalArchiveBytesReverified":True,
             "originalCandidateBinaryEquivalent":False,"noticeCompletenessVerified":False,**FALSE}
    C.write_json(private/"fresh-source-binding.json",binding)
    return binding

if __name__=="__main__":
    import sys
    try:
        if sys.argv[1:]==["request"]:
            request(os.environ)
        elif len(sys.argv)==4 and sys.argv[1]=="bind":
            bind_fresh(Path(sys.argv[2]),Path(sys.argv[3]),os.environ)
            print("ANDROID_PRIVATE_GPL_FRESH_SOURCE_BOUND")
        else:raise ValueError("FRESH_CLI")
    except Exception:
        print("ANDROID_PRIVATE_GPL_FRESH_SOURCE_NONPASS",file=sys.stderr);sys.exit(125)