"""Promote only an independently reviewed exact ordinary Windows candidate ticket.

The hosted outer artifact is authenticated, then only fixed ordinary asset
filenames are copied byte-for-byte. No candidate code or archive member is
executed. The current trusted validators recheck the historical producer scope
and every inner member; no assertion of complete companion-only rebuild or
commercial/Store rights is made by this intake.
"""
from pathlib import Path
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
from zipfile import ZipFile

import promotion as p

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"windows"))
import consumer_package as package
import fresh_whole_prefix as whole
import reviewed_candidate_scope as review
import whole_candidate_handoff as handoff

REPO="blastmann/rillframe-media-runtime"
WORKFLOW=".github/workflows/windows-whole-fresh-prefix.yml"
WORKFLOW_ID=469218305
PROMOTER=REPO+"/.github/workflows/promote-runtime.yml@refs/heads/main"
REQUIRED_STEPS={"Verify full graph and receipt boundaries",
                "Verify reviewed public candidate scope request before expensive build",
                "Build observed whole graph and stage ordinary consumer packages locally",
                "Verify reviewed same-run public ordinary package set",
                "Upload only verified ordinary runtime and numbered source ZIPs"}
SAME_RUN_REQUIRED_STEPS=REQUIRED_STEPS|{"Require explicit compatible same-run publication intent before build",
                                      "Bind verified public package-set digest for same-run release"}
SAME_RUN_RELEASE_STEP="Verify and publish exact same-run reviewed Windows package"
MAX_OUTER=12*1024**3
MAX_META=whole.MAX_META


def ticket(args):
    p.need(p.SHA.fullmatch(args.expected_head or "") and p.RUN.fullmatch(args.artifact_id or "")
           and all(whole.SHA.fullmatch(x or "") for x in (args.artifact_sha256,args.package_set_sha256,args.reviewed_scope_sha256)),
           "Windows promotion blocked: corresponding sources, notices, actual link closure and relink require an exact reviewed ordinary candidate ticket (head, artifact ID/hash, package-set hash, scope hash)")
    return {"head":args.expected_head,"artifact_id":int(args.artifact_id),"artifact_sha256":args.artifact_sha256,
            "package_set_sha256":args.package_set_sha256,"reviewed_scope_sha256":args.reviewed_scope_sha256}


def same_run_context(env,run_id,t):
    p.need(p.RUN.fullmatch(run_id) and env.get("GITHUB_ACTIONS")=="true" and
           env.get("GITHUB_REPOSITORY")==REPO and env.get("GITHUB_REF")=="refs/heads/main" and
           env.get("GITHUB_WORKFLOW_REF")==REPO+"/"+WORKFLOW+"@refs/heads/main" and
           env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT")=="1" and
           env.get("GITHUB_RUN_ID")==run_id and env.get("GITHUB_SHA")==t["head"] and
           env.get("GITHUB_JOB")=="release","Windows same-run publication requires exact dependent main first-attempt release job")


def same_run_metadata(run_id,t):
    same_run_context(os.environ,run_id,t)
    def checked(row):
        expected={"id":int(run_id),"path":WORKFLOW,"head_branch":"main","event":"workflow_dispatch",
                  "workflow_id":WORKFLOW_ID,"head_sha":t["head"],"run_attempt":1,
                  "status":"in_progress","conclusion":None}
        p.need(type(row) is dict and all(k in row and type(row[k]) is type(v) and row[k]==v for k,v in expected.items()) and
               row["head_repository"]["full_name"]==row["repository"]["full_name"]==REPO,
               "Windows same-run producer identity")
        return row
    prefix=f"repos/{REPO}/actions/runs/{run_id}"
    run=checked(p.api(prefix))
    checked(p.api(prefix+"/attempts/1"))
    p.need(p.api(f"repos/{REPO}/git/ref/heads/main")["object"]["sha"]==t["head"],
           "Windows same-run producer main moved")
    return run


def hosted_run(run_id,t,*,same_run=False):
    run=same_run_metadata(run_id,t) if same_run else p.run_metadata(REPO,run_id,WORKFLOW,"main","workflow_dispatch",WORKFLOW_ID)
    p.need(run["head_sha"]==t["head"] and run["run_attempt"]==1,"Windows producer head/attempt differs from reviewed ticket")
    result=p.api(f"repos/{REPO}/actions/runs/{run['id']}/attempts/1/jobs?per_page=100")
    rows=result["jobs"]
    count=len(rows)
    p.need(type(result["total_count"]) is int and result["total_count"]==count and
           (count in (2,3) if same_run else count in (1,2,3)),"Windows candidate job coverage")
    if count==3:
        # The exact base-only qualification job is mutually exclusive with a
        # runtime candidate. Accept its inert sibling, never an actual probe.
        siblings={j["name"]:j for j in rows}
        p.need(len(siblings)==3 and set(siblings)=={"build","release","base_qualification"},
               "Windows candidate exact base qualification sibling coverage")
        p.need(all(type(j.get("id")) is int and j["id"]>0 and type(j.get("run_id")) is int and
                   j["run_id"]==run["id"] and type(j.get("head_sha")) is str and j["head_sha"]==run["head_sha"] and
                   type(j.get("run_attempt")) is int and j["run_attempt"]==1 for j in rows) and
               len({j["id"] for j in rows})==3,"Windows candidate exact three job identities")
        base=siblings["base_qualification"]
        p.need(base["status"]=="completed" and base["conclusion"]=="skipped" and
               type(base.get("steps")) is list and not base["steps"],"Windows base qualification sibling must be skipped without steps")
        rows=[siblings["build"],siblings["release"]]
        count=2
    if same_run:
        jobs={j["name"]:j for j in rows}
        p.need(set(jobs)=={"build","release"} and len(jobs)==2,"Windows same-run exact job coverage")
        release=jobs["release"]
        p.need(all(type(j.get("id")) is int and j["id"]>0 and type(j.get("run_id")) is int and
                   type(j.get("run_attempt")) is int for j in jobs.values()) and
               jobs["build"]["id"]!=release["id"] and release["run_id"]==run["id"] and
               release["head_sha"]==run["head_sha"] and release["run_attempt"]==1 and release["status"]=="in_progress" and
               release["conclusion"] is None,"Windows same-run release job identity")
        release_steps={s["name"]:s for s in release["steps"]}
        p.need(len(release_steps)==len(release["steps"]) and SAME_RUN_RELEASE_STEP in release_steps and
               release_steps[SAME_RUN_RELEASE_STEP]["status"]=="in_progress" and
               release_steps[SAME_RUN_RELEASE_STEP]["conclusion"] is None,
               "Windows same-run current release step identity")
        job=jobs["build"]
    elif count==2:
        # The new default-nonpublishing producer has a skipped release job.
        # Accept only that exact inert sibling, never an active or published
        # sibling as if it were a legacy single-job candidate.
        jobs={j["name"]:j for j in rows}
        p.need(len(jobs)==2 and set(jobs)=={"build","release"},"Windows candidate exact skipped sibling")
        release=jobs["release"]
        p.need(release["run_id"]==run["id"] and release["head_sha"]==run["head_sha"] and
               release["run_attempt"]==1 and release["status"]=="completed" and
               release["conclusion"]=="skipped","Windows candidate release sibling must be skipped")
        job=jobs["build"]
    else:job=rows[0]
    p.need(job["name"]=="build" and job["run_id"]==run["id"] and job["head_sha"]==run["head_sha"]
           and job["run_attempt"]==1 and job["status"]=="completed" and job["conclusion"]=="success","Windows candidate job identity")
    steps=job["steps"];by_name={s["name"]:s for s in steps}
    if not same_run and count==2:
        inert=SAME_RUN_REQUIRED_STEPS-REQUIRED_STEPS
        p.need(inert<=set(by_name) and all(by_name[n]["status"]=="completed" and by_name[n]["conclusion"]=="skipped"
                                          for n in inert),"Windows candidate same-run release steps must be skipped")
    required=SAME_RUN_REQUIRED_STEPS if same_run else REQUIRED_STEPS
    p.need(len(by_name)==len(steps) and required<=set(by_name) and all(by_name[n]["status"]=="completed"
           and by_name[n]["conclusion"]=="success" for n in required),"Windows candidate required actual gate steps did not succeed")
    return run


def historical_scope(root,version,t):
    # Fetch only the approved public commit object if the promoter's shallow
    # checkout lacks it. Never execute scripts from historical producer bytes.
    head=t["head"]
    args=["git","-C",str(root)]
    if subprocess.run([*args,"cat-file","-e",head+"^{commit}"],capture_output=True,timeout=30).returncode:
        subprocess.run([*args,"fetch","--no-tags","--depth=1",f"https://github.com/{REPO}.git",head],check=True,timeout=120)
    p.need(subprocess.check_output([*args,"rev-parse",head+"^{commit}"],timeout=30).decode().strip()==head,"historical producer revision differs")
    def blob(path,limit):
        spec=head+":"+path
        size=int(subprocess.check_output([*args,"cat-file","-s",spec],timeout=30))
        p.need(0<size<=limit,"historical reviewed scope/pin size")
        data=subprocess.check_output([*args,"show",spec],timeout=30)
        p.need(len(data)==size,"historical reviewed scope/pin blob changed")
        return data
    raw=blob(review.SCOPE_PATH,512*1024)
    p.need(whole.sha(raw)==t["reviewed_scope_sha256"],"historical producer reviewed scope differs from ticket")
    pins=blob(review.PINS_PATH,MAX_META)
    doc=json.loads(raw,object_pairs_hook=whole.unique_json_object)
    p.need(raw==whole.canonical(doc),"historical reviewed scope encoding differs")
    return review.check_scope(doc,version,whole.sha(pins),review.reviewed_tree_sha(root,head,require_scope=True))


def candidate_artifact(run,version,t):
    name=f"windows-reviewed-consumer-candidate-{version}-{run['head_sha']}"
    result=p.api(f"repos/{REPO}/actions/runs/{run['id']}/artifacts?per_page=100")
    p.need(result["total_count"]==len(result["artifacts"])==1,"Windows candidate artifact coverage")
    row=result["artifacts"][0]
    p.need(row["name"]==name and row["id"]==t["artifact_id"] and row["digest"]=="sha256:"+t["artifact_sha256"]
           and row["expired"] is False and type(row["size_in_bytes"]) is int and 0<row["size_in_bytes"]<=MAX_OUTER,
           "Windows original candidate artifact differs from reviewed ticket")
    identity=p.api(f"repos/{REPO}/actions/artifacts/{row['id']}")
    p.need(all(identity[k]==row[k] for k in ("id","name","digest","expired","size_in_bytes"))
           and identity["workflow_run"]["id"]==run["id"] and identity["workflow_run"]["head_sha"]==run["head_sha"],
           "Windows candidate original artifact/run identity differs")
    return row


def download(run,version,t,target):
    row=candidate_artifact(run,version,t)
    with target.open("xb") as output:
        subprocess.run(["gh","api","--hostname","github.com",f"repos/{REPO}/actions/artifacts/{row['id']}/zip"],
                       stdout=output,check=True,timeout=900)
    p.need(target.stat().st_size==row["size_in_bytes"] and p.digest(target)==t["artifact_sha256"],"Windows hosted outer artifact bytes differ")
    return row


def ordinary_zip_member(info):
    mode=info.external_attr>>16
    return (not info.is_dir() and not info.external_attr&0x10 and stat.S_IFMT(mode) in (0,stat.S_IFREG) and not info.flag_bits&1
            and info.compress_type in (0,8) and 0<=info.file_size<=package.MAX_ZIP)


def unpack_outer(outer,output,version,t):
    """Only copy exact fixed regular top-level files, never generic extraction."""
    base=f"rillframe-media-windows-x64-{version}"
    allowed={base+".zip","package-set.json",*(base+f"-source-{n:02d}.zip" for n in range(1,17))}
    output.mkdir()
    with ZipFile(outer) as z:
        rows=z.infolist();names=[r.filename for r in rows]
        p.need(3<=len(rows)<=18 and len(names)==len(set(names)) and set(names)<=allowed
               and {base+".zip","package-set.json",base+"-source-01.zip"}<=set(names)
               and all(ordinary_zip_member(r) and r.file_size>0 for r in rows)
               and sum(r.file_size for r in rows)<=MAX_OUTER,"Windows outer candidate member set/size")
        meta=z.getinfo("package-set.json")
        p.need(meta.file_size<=64*1024 and whole.sha(z.read(meta))==t["package_set_sha256"],"Windows reviewed package-set digest differs")
        for info in rows:
            with z.open(info) as src,(output/info.filename).open("xb") as dest:
                total=0
                while block:=src.read(1024**2):
                    total+=len(block);p.need(total<=info.file_size,"Windows outer asset size exceeded")
                    dest.write(block)
                p.need(total==info.file_size,"Windows outer asset truncated")


def identity_env(run,version):
    return {"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":REPO,"GITHUB_WORKFLOW_REF":whole.WORKFLOW,
            "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
            "GITHUB_SHA":run["head_sha"],"GITHUB_RUN_ID":str(run["id"]),"RILLFRAME_CANDIDATE_VERSION":version}


def verify_inner_members(z,checksums_sha):
    infos=z.infolist();names=[i.filename for i in infos]
    p.need(1<=len(infos)<=whole.MAX_ROWS and len(set(n.casefold() for n in names))==len(names)
           and all(ordinary_zip_member(i) for i in infos) and sum(i.file_size for i in infos)<=package.MAX_ZIP,
           "Windows inner ZIP members unsafe or excessive")
    for name in names:handoff.relative(name)
    info=z.getinfo("SHA256SUMS");p.need(info.file_size<=MAX_META,"Windows inner checksum manifest cap")
    raw=z.read(info);p.need(whole.sha(raw)==checksums_sha,"Windows inner checksum digest differs")
    checks={}
    for line in raw.decode("ascii").splitlines():
        m=re.fullmatch(r"([0-9a-f]{64})  \./(.+)",line)
        p.need(m is not None and m[2] not in checks,"Windows malformed or duplicate checksum row")
        checks[m[2]]=m[1]
    p.need(set(checks)==set(names)-{"SHA256SUMS"},"Windows inner checksum member coverage")
    for name,sha in checks.items():
        with z.open(name) as src:
            actual=package.digest_zip_member(src)
        p.need(actual=={"bytes":z.getinfo(name).file_size,"sha256":sha},"Windows inner checksum/member bytes differ")
    return {name:{"bytes":z.getinfo(name).file_size,"sha256":sha} for name,sha in checks.items()}


def verify_bytes(output,run,version,scope,t):
    p.need(p.digest(output/"package-set.json")==t["package_set_sha256"],"Windows reviewed package-set bytes changed")
    env=identity_env(run,version)
    doc=package.verify_package_set(output,env)
    identity=handoff.same_run(env,doc["fresh_local_image_id"])
    with ZipFile(output/doc["runtime"]["name"]) as z:
        rows=verify_inner_members(z,doc["runtime"]["checksums_sha256"])
        p.need(rows["runtime/libmpv-2.dll"]["sha256"]==doc["runtime"]["runtime_binary_sha256"],"Windows actual DLL digest differs")
        with z.open("runtime/libmpv-2.dll") as f:
            dos=f.read(64);p.need(len(dos)==64 and dos[:2]==b"MZ","Windows runtime PE DOS header")
            offset=struct.unpack_from("<I",dos,60)[0];p.need(64<=offset<65536,"Windows runtime PE offset")
            f.seek(offset);p.need(f.read(6)==b"PE\0\0\x64\x86","Windows runtime x64 PE header")
        p.need(z.getinfo("build/recipe.txt").file_size<=128 and z.read("build/recipe.txt")== (run["head_sha"]+"\n").encode(),"Windows runtime recipe revision")
        p.need(z.getinfo("build/config.h").file_size<=MAX_META,"Windows config cap")
        package.check_runtime_config(z.read("build/config.h"))
        for name in ("licenses/third-party/index.json","licenses/toolchain/same-image.json"):
            if name in rows:p.need(rows[name]["bytes"]<=MAX_META,"Windows runtime notice metadata cap")
        p.need(all(row["bytes"]<=256*1024 for name,row in rows.items()
                   if name.startswith("licenses/third-party/") and name!="licenses/third-party/index.json"),
               "Windows runtime notice text cap")
        p.need(z.getinfo("build/consumer-candidate.json").file_size<=64*1024,"Windows runtime receipt cap")
        receipt=json.loads(z.read("build/consumer-candidate.json"),object_pairs_hook=whole.unique_json_object)
        p.need(receipt["schema"]=="windows-consumer-package-candidate-v1" and receipt["status"]=="LOCAL_CONSUMER_LAYOUT_ONLY"
               and all(receipt.get(k)==v for k,v in identity.items()) and all(receipt.get(k) is False for k in handoff.NEGATIVE)
               and receipt["runtime_binary_sha256"]==doc["runtime"]["runtime_binary_sha256"]
               and receipt["source_companion_index_sha256"]==doc["source"]["index_sha256"],"Windows runtime/source companion receipt binding")
    members={};member_casefold=set();index=None
    for i,part in enumerate(doc["source"]["parts"]):
        with ZipFile(output/part["name"]) as z:
            rows=verify_inner_members(z,part["checksums_sha256"])
            if i==0:
                raw=z.read("source-companion-index.json");index=json.loads(raw,object_pairs_hook=whole.unique_json_object)
                p.need(raw==whole.canonical(index),"Windows source index encoding differs")
                del rows["source-companion-index.json"]
            aliases={name.casefold() for name in rows}
            p.need(not member_casefold&aliases,"Windows duplicate or casefold-aliased source part member")
            member_casefold.update(aliases);members.update(rows)
    p.need(index is not None and members==index["members"],"Windows source index actual member identity differs")
    p.need(review.verify_public_package(output,env,scope,doc) is True,"Windows reviewed source/notice/relink/playback gate failed")
    return [output/doc["runtime"]["name"],*[output/r["name"] for r in doc["source"]["parts"]],output/"package-set.json"]


def windows_release_title(version):return f"Rillframe Media Runtime windows {version}"


def windows_release_notes(run,t):
    return (f"Unchanged ordinary candidate from https://github.com/{REPO}/actions/runs/{run['id']} "
            f"(attempt 1, source {run['head_sha']}). No rebuild or repacking.\n\n"
            f"Reviewed artifact ID: {t['artifact_id']}\n"
            f"Original artifact SHA-256: {t['artifact_sha256']}\n"
            f"Package-set SHA-256: {t['package_set_sha256']}\n"
            f"Historical reviewed scope SHA-256: {t['reviewed_scope_sha256']}\n\n"
            "See SHA256SUMS and included matching sources, notices and representative rebuild/relink SDK. "
            "Dependency release, not a complete source-only rebuild or commercial/Store rights assertion.")


def windows_gh_upload(tag,path):
    # Large immutable per-asset transfer, separate from 60s metadata commands.
    # Never clobber or overwrite an existing asset. A lost response can be
    # resolved by a new exact-ticket dispatch inspecting the existing draft.
    return subprocess.check_output(["gh","release","upload",tag,str(path),"--repo",REPO],timeout=1800)


def verify_draft_assets(draft,tag,title,notes,expected):
    p.need(draft["tagName"]==tag and draft["name"]==title and draft["body"]==notes
           and draft["isPrerelease"] is False and type(draft["isDraft"]) is bool,
           "Windows existing release/draft ticket identity differs; leaving untouched")
    assets=draft["assets"];actual={}
    for row in assets:
        name=row["name"]
        p.need(name not in actual and name in expected and row["state"]=="uploaded"
               and (row["size"],row["digest"])==expected[name],
               "Windows draft asset incomplete, unexpected or digest mismatch; leaving untouched")
        actual[name]=expected[name]
    if not draft["isDraft"]:
        p.need(actual==expected,"Windows published exact-ticket release asset coverage differs")
    return actual


def publish_windows(run,version,t,assets,out,*,before_publish=None):
    """Create/resume only the exact ticket draft, never overwrite old bytes."""
    tag=f"windows-v{version}";title=windows_release_title(version);notes=windows_release_notes(run,t)
    paths=list(assets);names={p.name for p in paths}
    p.need(len(names)==len(paths) and "SHA256SUMS" not in names,"Windows conflicting release asset names")
    checksums=out/"SHA256SUMS"
    checksums.write_text("".join(f"{p.digest(path)}  {path.name}\n" for path in sorted(paths)),encoding="ascii",newline="\n")
    paths.append(checksums)
    expected={path.name:(path.stat().st_size,"sha256:"+p.digest(path)) for path in paths}
    refname=f"refs/tags/{tag}";ref_endpoint=f"repos/{REPO}/git/ref/tags/{tag}"
    def ref_check(ref):
        p.need(ref["ref"]==refname and ref["object"]["type"]=="commit" and ref["object"]["sha"]==run["head_sha"],
               "Windows release tag differs from approved producer commit")
    def inspect():
        ref_check(p.api(ref_endpoint))
        draft=json.loads(p.gh("release","view",tag,"--repo",REPO,"--json","tagName,name,body,isDraft,isPrerelease,assets"))
        return draft,verify_draft_assets(draft,tag,title,notes,expected)
    remote=subprocess.run(["git","ls-remote","--exit-code","--tags",f"https://github.com/{REPO}.git",refname],capture_output=True,timeout=30)
    p.need(remote.returncode in (0,2),"Could not verify Windows release tag")
    listed=p.gh("api","--hostname","github.com","--paginate",f"repos/{REPO}/releases?per_page=100","--jq",".[].tag_name").decode().splitlines()
    p.need(listed.count(tag)<=1,"Ambiguous existing Windows release/draft")
    if remote.returncode==2:
        p.need(tag not in listed,"Windows release/draft exists without matching tag; leaving untouched")
        ref_check(json.loads(p.gh("api","--hostname","github.com","--method","POST",f"repos/{REPO}/git/refs","-f",f"ref={refname}","-f",f"sha={run['head_sha']}")))
        ref_check(p.api(ref_endpoint))
        p.gh("release","create",tag,"--repo",REPO,"--verify-tag","--title",title,"--notes",notes,"--draft","--latest=false")
    else:
        # A tag without the exact ticket-bearing draft cannot prove ownership.
        p.need(tag in listed,"Windows existing tag lacks an exact resumable draft; leaving untouched")
    draft,actual=inspect()
    if not draft["isDraft"]:
        print(f"Windows exact-ticket release already published and verified: {tag}");return
    for path in sorted(paths):
        if path.name in actual:continue
        windows_gh_upload(tag,path)
        draft,actual=inspect()
        p.need(draft["isDraft"] and path.name in actual,"Windows uploaded asset not yet verified; leaving draft unpublished")
    draft,actual=inspect()
    p.need(draft["isDraft"] and actual==expected,"Windows draft asset coverage incomplete; leaving draft unpublished")
    ref_check(p.api(ref_endpoint))
    if before_publish is not None:
        # Same-run automatic publication can lose its exact live main/run
        # fence while the immutable draft uploads take time. Recheck it at
        # the visibility boundary; a refusal leaves the exact draft intact.
        before_publish()
        ref_check(p.api(ref_endpoint))
    p.gh("release","edit",tag,"--repo",REPO,"--draft=false","--latest=false")
    final,actual=inspect()
    p.need(not final["isDraft"] and actual==expected,"Windows published release identity differs")
    print(f"Windows exact-ticket release published and verified: {tag}")


def promote(args):
    t=ticket(args)
    same_run=getattr(args,"same_run_windows",False)
    p.need(type(same_run) is bool and (not same_run or args.publish),"Windows same-run mode requires publication intent")
    if same_run:same_run_context(os.environ,args.run_id,t)
    elif args.publish:
        p.need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")==REPO
               and os.environ.get("GITHUB_REF")=="refs/heads/main" and os.environ.get("GITHUB_WORKFLOW_REF")==PROMOTER
               and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and os.environ.get("GITHUB_RUN_ATTEMPT")=="1",
               "Windows publication requires the exact main first-attempt promoter workflow")
    run=hosted_run(args.run_id,t,same_run=True) if same_run else hosted_run(args.run_id,t)
    scope=historical_scope(ROOT,args.version,t)
    with tempfile.TemporaryDirectory(prefix="media-windows-promotion-") as tmp:
        out=Path(tmp).resolve();outer=out/"original-actions-artifact.zip";output=out/"packages"
        original=download(run,args.version,t,outer)
        unpack_outer(outer,output,args.version,t)
        assets=verify_bytes(output,run,args.version,scope,t)
        print(f"Verified exact original reviewed Windows candidate artifact {t['artifact_id']} and matching package-set/source assets without repacking")
        if same_run:
            def same_run_fence():
                # Hash before the final metadata/live-head reads so a long
                # local read cannot turn an earlier live census into approval.
                p.need(p.digest(outer)==t["artifact_sha256"] and candidate_artifact(run,args.version,t)==original,
                       "Windows same-run artifact changed before publication")
                hosted_run(args.run_id,t,same_run=True)
            same_run_fence()
            publish_windows(run,args.version,t,assets,out,before_publish=same_run_fence)
        elif args.publish:publish_windows(run,args.version,t,assets,out)
        else:p.release(REPO,f"windows-v{args.version}",windows_release_title(args.version),run,assets,out,False)
