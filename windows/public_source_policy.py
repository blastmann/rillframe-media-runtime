"""Public ordinary-Git source selection, not corresponding-source or rights approval.

Bound only the historical exact public recipe/commit/tree cohort. The other
acquisition strategies require explicit source-policy implementations. No
untracked file or unknown nested archive becomes selectable merely by being
present in a source-cache TAR. No Git admin content or remote credentials read.
"""
from __future__ import annotations
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tomllib
from urllib.parse import urljoin, urlsplit

SCHEMA="windows-public-ordinary-git-source-witness-v1"
MAX_FILES=100_000
MAX_BYTES=2*1024**3
MAX_MEMBER=256*1024**2
CHUNK=1024**2
SHA=re.compile(r"[0-9a-f]{64}\Z")
ARCHIVE_SUFFIX=(".zip",".tar",".tgz",".tar.gz",".tar.xz",".tar.bz2",".7z",".rar",".jar",".crate",".xz",".gz",".bz2",".zst")
SECRET_NAMES={".netrc",".npmrc","id_rsa","id_ed25519","credentials","credentials.json","secrets.json",".gitconfig"}


def need(ok,msg):
    if not ok:raise ValueError(msg)


def canonical(value):
    return (json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")


def public_pins(path):
    data=json.loads(path.read_bytes())
    need(data.get("schema")=="windows-public-ordinary-git-origin-pins-v1" and data.get("historical_run_id")==52050678436
         and data.get("metadata_artifact_sha256")=="4bd4776fbb5cf2e3d8379742d70907b9a5433fed0f4342acb525eb1276d857ba"
         and data.get("upstream_recipe_commit")=="a205323295fe2ab7b3b7c459c73cd5b025fdce48"
         and len(data.get("ordinary_git",{}))==58 and len(data.get("unresolved_stages",{}))==32
         and len(data.get("recursive_git",{}))==18 and set(data["recursive_git"])<=set(data["unresolved_stages"])
         and len(data.get("custom_git",{}))==9 and set(data["custom_git"])<=set(data["unresolved_stages"])
         and not (set(data["custom_git"])&set(data["recursive_git"]))
         and data.get("public_origin_scope_reviewed") is False and data.get("distribution_rights_reviewed") is False,
         "unexpected ordinary public origin pin set")
    return data


def path_parts(name):
    need(type(name) is str and bool(name) and not name.startswith("/") and "\\" not in name and not re.match(r"^[A-Za-z]:",name)
         and not any(ord(c)<32 or ord(c)==127 for c in name),"unsafe public Git path")
    parts=name.split("/")
    need(all(x not in ("",".","..") and x.casefold() not in (".git",".hg",".svn") for x in parts),"public Git administrative or aliased path")
    return parts


def secret_name(name):
    parts=path_parts(name)
    return any(x.casefold() in SECRET_NAMES or x.casefold()==".env" or x.casefold().startswith(".env.") for x in parts)


def archive_name(name,head):
    return name.casefold().endswith(ARCHIVE_SUFFIX) or head.startswith((b"PK\x03\x04",b"PK\x05\x06",b"PK\x07\x08",b"\x1f\x8b",b"\xfd7zXZ\x00",b"7z\xbc\xaf\x27\x1c",b"Rar!",b"BZh",b"\x28\xb5\x2f\xfd")) or head[257:262]==b"ustar"


def stable_stat(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def tracked_record(root,name,mode,oid):
    parts=path_parts(name);path=root.joinpath(*parts)
    for parent in [path.parent,*path.parent.parents]:
        if parent==root:break
        need(stat.S_ISDIR(parent.lstat().st_mode) and not parent.is_symlink(),"tracked source path traverses link")
    st=path.lstat();actual_mode=stat.S_IMODE(st.st_mode)
    need(actual_mode<=0o777,"tracked source special mode")
    if mode=="120000":
        need(stat.S_ISLNK(st.st_mode),"tracked symlink changed type")
        target=os.readlink(path);raw=target.encode("utf-8",errors="strict")
        actual=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        need(actual==oid,"tracked symlink blob changed")
        return {"path":name,"type":"symlink","mode":actual_mode,"bytes":0,"content_sha256":None,"link_target":target},None
    need(mode in ("100644","100755") and stat.S_ISREG(st.st_mode) and bool(st.st_mode&0o111)==(mode=="100755"),"tracked regular source mode changed")
    size=st.st_size;need(0<=size<=MAX_MEMBER,"tracked source member cap")
    raw_sha=hashlib.sha256();git_sha=hashlib.sha1(b"blob "+str(size).encode()+b"\0");total=0;head=b""
    with path.open("rb") as stream:
        while block:=stream.read(CHUNK):
            total+=len(block);need(total<=size,"tracked source grew")
            raw_sha.update(block);git_sha.update(block)
            if not head:head=block[:512]
    need(total==size and git_sha.hexdigest()==oid and stable_stat(path.lstat())==stable_stat(st),"tracked Git blob differs from checkout")
    reason="sensitive_name_unreviewed" if secret_name(name) else "nested_archive_unreviewed" if archive_name(name,head) else None
    return {"path":name,"type":"file","mode":actual_mode,"bytes":size,"content_sha256":raw_sha.hexdigest(),"link_target":None},reason


def generated_record(root,name,expected_sha):
    parts=path_parts(name);path=root.joinpath(*parts)
    for parent in [path.parent,*path.parent.parents]:
        if parent==root:break
        need(stat.S_ISDIR(parent.lstat().st_mode) and not parent.is_symlink(),"generated source path traverses link")
    st=path.lstat();need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)<=0o777 and st.st_size<=MAX_MEMBER,"unapproved generated source file kind or cap")
    total=0;digest=hashlib.sha256();head=b""
    with path.open("rb") as f:
        while block:=f.read(CHUNK):
            total+=len(block);need(total<=st.st_size,"generated source grew");digest.update(block)
            if not head:head=block[:512]
    need(total==st.st_size and digest.hexdigest()==expected_sha and stable_stat(path.lstat())==stable_stat(st),"generated source checksum changed")
    reason="sensitive_name_unreviewed" if secret_name(name) else "nested_archive_unreviewed" if archive_name(name,head) else None
    return {"path":name,"type":"file","mode":stat.S_IMODE(st.st_mode),"bytes":total,"content_sha256":expected_sha,"link_target":None},reason


def vendor_rows(root,rust,pin):
    expected=pin["vendor_receipt"]
    for key in ("source_commit","effective_lock_sha256","tracked_lock_git_blob","tracked_lock_sha256"):
        need(rust.get(key)==expected[key],"vendor source/lock identity drift")
    for key in ("registry_inventory_sha256","registry_packages","vendor_config_sha256","vendor_members","vendor_payload_bytes"):
        need(rust["vendor"].get(key)==expected["vendor"][key],"vendor observed registry/file inventory drift")
    lock_raw=(root/"Cargo.lock").read_bytes();need(hashlib.sha256(lock_raw).hexdigest()==rust["effective_lock_sha256"],"vendor effective lock digest")
    packages=tomllib.loads(lock_raw.decode("utf-8"))["package"]
    names={f"{p['name']}-{p['version']}":p["checksum"] for p in packages if p.get("source")=="registry+https://github.com/rust-lang/crates.io-index"}
    need(len(names)==rust["vendor"]["registry_packages"] and set(names)=={x.name for x in (root/"vendor").iterdir()},"fixed vendor registry package set")
    yield generated_record(root,".cargo/config.toml",rust["vendor"]["vendor_config_sha256"])
    for dirname,pin_digest in sorted(names.items()):
        need(re.fullmatch(r"[A-Za-z0-9_.+\-]+",dirname) and SHA.fullmatch(pin_digest),"vendor package identity")
        prefix="vendor/"+dirname+"/";checksum_name=prefix+".cargo-checksum.json"
        checksum_raw=(root/checksum_name).read_bytes();checksum=json.loads(checksum_raw)
        need(checksum.get("package")==pin_digest and isinstance(checksum.get("files"),dict),"vendor source registry checksum")
        yield generated_record(root,checksum_name,hashlib.sha256(checksum_raw).hexdigest())
        for name,digest in sorted(checksum["files"].items()):
            path_parts(name);need(SHA.fullmatch(digest),"vendor source member digest")
            yield generated_record(root,prefix+name,digest)


def selected_symlink_is_internal(row,rows):
    """Resolve only against selected path metadata, never the real filesystem."""
    def parts(value):
        if not value or value.startswith("/") or "\\" in value or re.match(r"^[A-Za-z]:",value):return None
        return value.split("/")
    dirs={p.as_posix() for n in rows for p in PurePosixPath(n).parents}|{"."}
    current=list(PurePosixPath(row["path"]).parent.parts);pending=parts(row["link_target"])
    if pending is None:return False
    seen={row["path"]};steps=0
    while pending:
        steps+=1
        if steps>256:return False
        item=pending.pop(0)
        if item in ("", "."):continue
        if item=="..":
            if not current:return False
            current.pop();continue
        if item.casefold() in (".git",".hg",".svn"):return False
        current.append(item);name="/".join(current);target=rows.get(name)
        if target and target["type"]=="symlink":
            if name in seen:return False
            seen.add(name);current.pop();tail=parts(target["link_target"])
            if tail is None:return False
            pending=tail+pending
        elif pending:
            if target is not None or name not in dirs:return False
        elif target is None and name not in dirs:return False
    return True


def prune_unresolved_links(selected,excluded):
    """Omit unresolved public source symlinks and their dependents explicitly."""
    rows={r["path"]:r for r in selected}
    while True:
        rejected=[name for name,row in rows.items() if row["type"]=="symlink" and not selected_symlink_is_internal(row,rows)]
        if not rejected:break
        for name in rejected:
            del rows[name];excluded.append({"path":name,"reason":"unresolved_tracked_symlink"})
    return list(rows.values())


PUBLIC_GIT_HOSTS={"github.com","gitlab.freedesktop.org","code.videolan.org","gitlab.com","gitlab.gnome.org",
                  "gitlab.xiph.org","aomedia.googlesource.com","chromium.googlesource.com","boringssl.googlesource.com",
                  "git.code.sf.net","git.savannah.gnu.org","git.git.savannah.gnu.org"}


def exact_public_git_url(parent,url):
    """Resolve only declared public HTTPS origins; do not fetch or inspect credentials."""
    if type(url) is not str or not url or len(url)>2048 or any(ord(c)<33 or ord(c)>126 for c in url):return None
    if url.startswith(("../","./")):
        depth=len(urlsplit(parent).path.strip("/").split("/"))
        for part in url.split("/"):
            if part=="..":
                depth-=1
                if depth<0:return None
            elif part not in ("", "."):depth+=1
        url=urljoin(parent.rstrip("/")+"/",url)
    try:
        u=urlsplit(url)
        if u.scheme!="https" or u.netloc not in PUBLIC_GIT_HOSTS or u.username or u.password or u.port or u.query or u.fragment:return None
    except ValueError:return None
    if not re.fullmatch(r"/[A-Za-z0-9._~/-]+",u.path) or len(u.path[1:].split("/"))<2 or any(x in ("",".","..") for x in u.path[1:].split("/")):return None
    return url


def git_tree(repo,identity):
    listing=subprocess.check_output(["git","-c","core.hooksPath="+os.devnull,"-C",str(repo),"ls-tree","-r","-z","--full-tree",identity["commit"]],timeout=60)
    need(len(listing)<=16*1024**2 and hashlib.sha256(listing).hexdigest()==identity["git_tree_listing_sha256"],"pinned public Git tree listing drift")
    found={}
    for line in listing.split(b"\0"):
        if not line:continue
        meta,sep,path=line.partition(b"\t");need(bool(sep),"Git tree row")
        mode,kind,oid=meta.decode("ascii").split(" ");name=path.decode("utf-8",errors="strict");path_parts(name)
        need(name not in found and len(found)<MAX_FILES and re.fullmatch(r"[0-9a-f]{40}",oid)
             and ((kind=="blob" and mode in ("100644","100755","120000")) or (kind=="commit" and mode=="160000")),"pinned recursive Git tree row")
        found[name]=(mode,kind,oid)
    need(sum(k=="commit" for _,k,_ in found.values())==identity["gitlink_count"],"pinned Gitlink count differs")
    return found


def gitmodules(repo,entries):
    if not any(kind=="commit" for _,kind,_ in entries.values()):return {}
    mode,kind,oid=entries[".gitmodules"]
    need(kind=="blob" and mode in ("100644","100755"),"Gitlink requires tracked .gitmodules")
    record,reason=tracked_record(repo,".gitmodules",mode,oid)
    need(reason is None and record["bytes"]<=64*1024,"Gitlink .gitmodules cap")
    path=repo/".gitmodules"
    # Use Git's parser on the verified single file, with includes disabled.
    raw=subprocess.check_output(["git","config","--null","--no-includes","--file",str(path),"--get-regexp",r"^submodule\..*\.(path|url|update)$"],timeout=30)
    need(len(raw)<=256*1024,"Gitlink module config cap")
    sections={}
    for item in raw.split(b"\0"):
        if not item:continue
        key,sep,value=item.partition(b"\n");need(bool(sep),"Gitlink config row")
        section,field=key.decode("utf-8",errors="strict").rsplit(".",1)
        need(field in ("path","url","update") and section.startswith("submodule."),"Gitlink config field")
        slot=sections.setdefault(section,{})
        need(field not in slot,"duplicate Gitlink config field");slot[field]=value.decode("utf-8",errors="strict")
    result={}
    for row in sections.values():
        need("path" in row and "url" in row,"Gitlink origin declaration missing")
        path_parts(row["path"]);need(row["path"] not in result,"duplicate Gitlink path")
        update=row.get("update","default")
        need(update in ("default","checkout","merge","rebase","none"),"unreviewed Gitlink update declaration")
        result[row["path"]]={"url":row["url"],"update":update}
    return result


def absent_gitlink(repo,path):
    parts=path_parts(path);current=repo
    for part in parts[:-1]:
        current=current/part
        if not os.path.lexists(current):return True
        need(current.is_dir() and not current.is_symlink(),"unacquired Gitlink ancestor aliases source")
    leaf=current/parts[-1]
    if not os.path.lexists(leaf):return True
    return leaf.is_dir() and not leaf.is_symlink() and not any(leaf.iterdir())


def recursive_git_selection(root,pin,repos,rust=None):
    """Traverse actual acquired repositories using Gitlinks and exact public origin.

    Missing Gitlinks are explicit, never initialized in the build tree. Source
    selection does not assert that an unacquired repository was unused/optional.
    """
    expected={r["relative_repository"]:r for r in pin["git_repositories"]}
    observed={r["relative_repository"]:r for r in repos}
    need(len(expected)==len(pin["git_repositories"]) and len(observed)==len(repos) and observed==expected,"recursive pinned Git repo identity drift")
    custom="root_origins" in pin
    if custom:
        roots=pin["root_origins"];overrides=pin["gitlink_overrides"]
        need(roots and set(roots)<=set(expected) and set(overrides)<=set(roots) and "." not in overrides,"custom Git root/override pin coverage")
        for path,origin in roots.items():
            if path!=".":path_parts(path)
            need(set(origin)=={"public_origin","recipe_revision","actual_commit"} and expected[path]["commit"]==origin["actual_commit"]
                 and exact_public_git_url(origin["public_origin"],origin["public_origin"]) is not None,"explicit recipe Git root identity")
            if re.fullmatch(r"[0-9a-f]{40}",origin["recipe_revision"]):
                need(origin["recipe_revision"]==origin["actual_commit"],"explicit recipe Git commit differs")
    else:
        need("." in expected,"recursive source missing root")
        roots={".":{"public_origin":pin["public_origin"],"actual_commit":expected["."]["commit"]}};overrides={}
    selected=[];excluded=[];missing=[];acquired=[];overridden=[];seen=set();visited={};total=0
    vendor=pin.get("vendor_receipt") is not None
    def add(row,reason):
        nonlocal total
        path=row["path"];need(path not in seen and len(seen)<MAX_FILES,"duplicate or excessive recursive source membership")
        seen.add(path);total+=row["bytes"];need(total<=MAX_BYTES,"recursive source byte cap")
        if secret_name(path):reason="sensitive_name_unreviewed"
        if reason:excluded.append({"path":path,"reason":reason})
        else:selected.append(row)
    def visit(rel,origin,depth):
        need(depth<=16 and rel not in visited,"recursive Gitlink cycle or depth")
        visited[rel]=origin;record=expected[rel];repo=root if rel=="." else root.joinpath(*path_parts(rel));need(repo.is_dir() and not repo.is_symlink() and repo.resolve(strict=True)==repo,"acquired Gitlink checkout alias")
        entries=git_tree(repo,record);modules=gitmodules(repo,entries)
        for name,(mode,kind,oid) in entries.items():
            path=name if rel=="." else rel+"/"+name
            if kind=="commit":
                need(name in modules,"Gitlink lacks exact parent-bound origin declaration")
                mod=modules[name];url=exact_public_git_url(origin,mod["url"])
                # Unknown URLs are not fetched or selected. An absent link
                # still has a bound parent path/commit, but its origin is
                # explicitly unresolved and the raw URL is never copied.
                info={"path":path,"commit":oid,"public_origin":url,"update":mod["update"]}
                if path in expected:
                    need(url is not None,"unreviewed acquired public Gitlink URL form or host")
                    child=expected[path]
                    override=overrides.get(path)
                    if override is not None:
                        declared=roots[path]
                        need(override=={"parent_commit":oid,"parent_origin":url,"parent_update":mod["update"],
                                        "actual_commit":child["commit"],"actual_origin":declared["public_origin"]}
                             and child["commit"]!=oid,"recipe Gitlink override identity drift")
                        actual_origin=declared["public_origin"]
                        overridden.append({"path":path,**override,"parent_gitlink_acquired":False})
                        acquired.append({"path":path,"commit":child["commit"],"public_origin":actual_origin,
                                         "tree":child["tree"],"recipe_override":True})
                        visit(path,actual_origin,depth+1)
                    else:
                        need(child["commit"]==oid,"acquired Gitlink commit differs from parent")
                        if path in roots:need(roots[path]["public_origin"]==url,"recipe child public origin differs")
                        acquired.append({**info,"tree":child["tree"]});visit(path,url,depth+1)
                else:
                    need(absent_gitlink(repo,name),"unobserved Gitlink directory contains source")
                    missing.append(info)
                continue
            if vendor and rel=="." and name=="Cargo.lock":
                need(rust is not None and oid==rust["tracked_lock_git_blob"],"recursive vendor tracked lock blob")
                row,reason=generated_record(root,name,rust["effective_lock_sha256"])
            else:row,reason=tracked_record(repo,name,mode,oid)
            row={**row,"path":path};add(row,reason)
    # A fixed recipe can independently clone several public roots. Those
    # exact paths/commits/origins are explicit pins, not a broad arbitrary
    # multi-repository allowance. Root traversal comes before nested overrides.
    for rel,source in sorted(roots.items(),key=lambda item:(0 if item[0]=="." else len(path_parts(item[0])),item[0])):
        origin=exact_public_git_url(source["public_origin"],source["public_origin"])
        need(origin is not None,"recursive public source root URL")
        if rel in visited:need(visited[rel]==origin,"explicit root traversal origin differs")
        else:visit(rel,origin,0)
    need(set(visited)==set(expected) and {r["path"] for r in overridden}==set(overrides),"unbound recursive source repository or recipe override")
    if vendor:
        need(rust is not None,"missing recursive vendor observation")
        for row,reason in vendor_rows(root,rust,pin):add(row,reason)
    else:need(rust is None,"unexpected recursive source vendor input")
    missing.sort(key=lambda x:x["path"]);acquired.sort(key=lambda x:x["path"])
    if "known_unacquired_gitlinks" in pin:need(missing==pin["known_unacquired_gitlinks"],"known unacquired Gitlink identity drift")
    selected=prune_unresolved_links(selected,excluded)
    return selected,excluded,acquired,missing,vendor,sorted(overridden,key=lambda x:x["path"])


def recursive_witness(root,name,dh,repos,pin,rust=None,*,archive_cwd=None):
    need(dh==pin["download_command_sha256"],"recursive pinned download command drift")
    selected,excluded,acquired,missing,vendor,overridden=recursive_git_selection(root,pin,repos,rust)
    archive_relative=None
    if "root_origins" in pin:
        archive_relative=pin["archive_root_relative"]
        # Upstream download.sh writes tar from its current shell directory,
        # which may differ from WORKDIR after the exact custom recipe eval.
        # Verify that actual cwd before cache creation instead of guessing paths.
        expected_cwd=root if archive_relative=="." else root.joinpath(*path_parts(archive_relative))
        need(archive_cwd is not None and archive_cwd==expected_cwd and expected_cwd.resolve(strict=True)==expected_cwd,"custom acquisition archive root differs from exact recipe")
        if archive_relative!=".":
            prefix=archive_relative+"/"
            need(not acquired and not missing and not overridden and not vendor and set(pin["root_origins"])=={archive_relative},"unsupported nested custom archive root scope")
            need(all(r["path"].startswith(prefix) for r in selected+excluded),"source selection outside actual archive root")
            selected=[{**r,"path":r["path"][len(prefix):]} for r in selected]
            excluded=[{**r,"path":r["path"][len(prefix):]} for r in excluded]
            selected=prune_unresolved_links(selected,excluded)
    need(selected,"empty recursive source selection")
    return {"schema":SCHEMA,"stage":name,"download_command_sha256":dh,"source_rights_reviewed":False,
            "complete_corresponding_source_verified":False,"public_origin_scope_reviewed":False,
            "status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION",**({"explicit_source_roots":pin["root_origins"]} if "root_origins" in pin else {"public_origin":pin["public_origin"]}),
            "git_repository":pin["git_repositories"][0],"acquired_gitlinks":acquired,"unresolved_gitlinks":missing,
            "recipe_overridden_gitlinks":overridden,**({"archive_root_relative":archive_relative} if archive_relative is not None else {}),
            "selected":sorted(selected,key=lambda r:r["path"]),"excluded":sorted(excluded,key=lambda r:r["path"]),
            "tracked_selection_complete":not excluded and not missing,"locked_vendor_members_verified":vendor}


def shaderc_deps_roots(raw):
    """Read the exact pinned declaration without executing its Python syntax."""
    need(type(raw) is bytes and 0<len(raw)<=64*1024,"shaderc DEPS byte bound")
    try:module=ast.parse(raw.decode("utf-8",errors="strict"))
    except (SyntaxError,UnicodeError) as exc:raise ValueError("shaderc DEPS syntax") from exc
    need(sum(1 for _ in ast.walk(module))<=2048,"shaderc DEPS syntax node bound")
    assignments={}
    for stmt in module.body:
        need(isinstance(stmt,ast.Assign) and len(stmt.targets)==1 and isinstance(stmt.targets[0],ast.Name),"shaderc DEPS only fixed assignments")
        name=stmt.targets[0].id;need(name in ("use_relative_paths","vars","deps") and name not in assignments,"shaderc DEPS assignment set")
        assignments[name]=stmt.value
    need(set(assignments)=={"use_relative_paths","vars","deps"} and isinstance(assignments["use_relative_paths"],ast.Constant)
         and assignments["use_relative_paths"].value is True,"shaderc DEPS relative source declarations")
    def pairs(node):
        need(isinstance(node,ast.Dict),"shaderc DEPS literal dictionary")
        rows={}
        for key,value in zip(node.keys,node.values):
            need(isinstance(key,ast.Constant) and type(key.value) is str and key.value not in rows,"shaderc DEPS unique string keys")
            rows[key.value]=value
        return rows
    variables={}
    for key,value in pairs(assignments["vars"]).items():
        need(isinstance(value,ast.Constant) and type(value.value) is str and len(value.value)<=2048,"shaderc DEPS literal variable")
        variables[key]=value.value
    def expression(node,depth=0):
        need(depth<=12,"shaderc DEPS expression depth")
        if isinstance(node,ast.Constant) and type(node.value) is str:result=node.value
        elif isinstance(node,ast.BinOp) and isinstance(node.op,ast.Add):result=expression(node.left,depth+1)+expression(node.right,depth+1)
        elif isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=="Var" and len(node.args)==1 and not node.keywords and isinstance(node.args[0],ast.Constant) and type(node.args[0].value) is str:
            need(node.args[0].value in variables,"shaderc DEPS undefined variable");result=variables[node.args[0].value]
        else:raise ValueError("shaderc DEPS unsupported expression")
        need(len(result)<=4096,"shaderc DEPS expression bound");return result
    result={}
    for path,value in pairs(assignments["deps"]).items():
        path_parts(path);need(path.startswith("third_party/"),"shaderc DEPS source root scope")
        url,sep,revision=expression(value).rpartition("@")
        need(bool(sep) and re.fullmatch(r"[0-9a-f]{40}",revision) and exact_public_git_url(url,url)==url,"shaderc DEPS exact public checkout")
        result[path]={"public_origin":url,"recipe_revision":revision,"actual_commit":revision}
    need(result,"shaderc DEPS empty public source selection")
    return result


def verify_shaderc_deps(root,pin):
    """Bind source acquisition recipe's exact DEPS and driver Git blobs."""
    root_pin=next(r for r in pin["git_repositories"] if r["relative_repository"]==".")
    entries=git_tree(root,root_pin)
    for path,key in (("DEPS","shaderc_deps_git_blob"),("utils/git-sync-deps","shaderc_driver_git_blob")):
        mode,kind,oid=entries[path]
        need(kind=="blob" and oid==pin[key] and mode in ("100644","100755"),"shaderc DEPS/driver pinned Git blob")
        record,reason=tracked_record(root,path,mode,oid)
        need(reason is None and record["bytes"]<=128*1024,"shaderc DEPS/driver source bound")
    actual=shaderc_deps_roots((root/"DEPS").read_bytes())
    expected={k:v for k,v in pin["root_origins"].items() if k!="."}
    need(actual==expected and len(actual)==7,"shaderc DEPS exact fixed dependency scope differs")


# The pinned libffi checkout explicitly requests CRLF for four MSVC files.
# Git's worktree bytes therefore differ from the public LF blob bytes even on
# the Linux acquisition runner. No other repository/path receives this rule.
LIBFFI_CRLF_COMMIT="720d8f0c4f3f9b22135ab766c47fb5769cfcd41f"
LIBFFI_ATTRIBUTES_BLOB="f7d3833e78677816b69113970f13020e4507aa1b"
LIBFFI_ATTRIBUTES=b"*\ttext=auto\n\n*.sln\ttext eol=crlf\n*.vcxproj*\ttext eol=crlf\n"
LIBFFI_CRLF={
    "msvc_build/aarch64/Ffi_staticLib.sln":("d9119dfac297d989a769bcc98cec3ef0fc76b461","e23ef14e6baa2785fce0a8e9f9759f9380a1034ee7c0fcb9514e0b633e88fae5"),
    "msvc_build/aarch64/Ffi_staticLib.vcxproj":("3187699ca178ff942dc40887f46e64114f49c1f0","8171504c3712e969101fd723e24b287a60261593e214bcedbb886c37e3f6543a"),
    "msvc_build/aarch64/Ffi_staticLib.vcxproj.filters":("1f8c6e13ef59bdf8d4c9e6b311b8f5975de7f6d1","46b406c298fbbdba6212e8d8aabae0bda2d5a2ffe337c77b85ecf8dd3055ee0d"),
    "msvc_build/aarch64/Ffi_staticLib.vcxproj.user":("be2507870701e486845b81bbf2a525758fa0e980","e953b026d0f383188c753487df0a4d879fa5da5ba82ac979aa877db84e89a060"),
}


def libffi_checkout_scope(root,pin,listing):
    need(pin["git_repository"]["commit"]==LIBFFI_CRLF_COMMIT and
         pin["public_origin"]=="https://github.com/libffi/libffi.git", "unexpected libffi checkout transform source")
    rows=listing.split(b"\0")
    attrs=b"100644 blob "+LIBFFI_ATTRIBUTES_BLOB.encode()+b"\t.gitattributes"
    need(rows.count(attrs)==1 and not any(row.endswith(b"/.gitattributes") for row in rows),"libffi checkout attributes scope differs")
    row,reason=tracked_record(root,".gitattributes","100644",LIBFFI_ATTRIBUTES_BLOB)
    need(reason is None and row["content_sha256"]==hashlib.sha256(LIBFFI_ATTRIBUTES).hexdigest(),"libffi checkout attributes content drift")
    for name,(oid,_) in LIBFFI_CRLF.items():
        need(rows.count(b"100644 blob "+oid.encode()+b"\t"+name.encode())==1,"libffi CRLF tree member drift")


def libffi_checkout_record(root,name,mode,oid):
    need(name in LIBFFI_CRLF and mode=="100644" and oid==LIBFFI_CRLF[name][0],"unreviewed libffi CRLF checkout member")
    raw=subprocess.check_output(["git","-c","core.hooksPath="+os.devnull,"-C",str(root),"cat-file","blob",oid],timeout=60)
    need(len(raw)<=64*1024 and b"\r" not in raw and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==oid,
         "libffi public CRLF source blob changed")
    transformed=raw.replace(b"\n",b"\r\n");digest=hashlib.sha256(transformed).hexdigest()
    need(digest==LIBFFI_CRLF[name][1],"libffi pinned checkout transform digest differs")
    row,reason=generated_record(root,name,digest)
    need(row["bytes"]==len(transformed) and row["mode"]&0o111==0,"libffi CRLF checkout mode or length drift")
    return row,reason


def witness(root,name,dh,repos,pins,rust=None):
    base={"schema":SCHEMA,"stage":name,"download_command_sha256":dh,"source_rights_reviewed":False,
          "complete_corresponding_source_verified":False,"public_origin_scope_reviewed":False}
    custom=pins.get("custom_git",{}).get(name)
    if custom is not None:
        if name=="50-shaderc":verify_shaderc_deps(root,custom)
        return recursive_witness(root,name,dh,repos,custom,rust,archive_cwd=Path.cwd().resolve(strict=True))
    recursive=pins.get("recursive_git",{}).get(name)
    if recursive is not None and not recursive.get("special_non_git_pending"):
        return recursive_witness(root,name,dh,repos,recursive,rust)
    pin=pins["ordinary_git"].get(name);vendor=False
    if pin is None and name=="50-rav1e":
        pin=pins["explicit_origin_candidates"][name];vendor=True
    if pin is None:
        need(name in pins["unresolved_stages"],"unexpected source stage outside reviewed cohort")
        return {**base,"status":"UNRESOLVED_SOURCE_ACQUISITION","selected":[],"excluded":[],"tracked_selection_complete":False}
    need(dh==pin["download_command_sha256"] and repos==[pin["git_repository"]] and pin["git_repository"].get("gitlink_count",0)==0,"public origin pinned Git source drift or unresolved Gitlinks")
    need(pin["public_origin"].startswith("https://") and "@" not in pin["public_origin"] and "?" not in pin["public_origin"],"public origin URL scope")
    listing=subprocess.check_output(["git","-c","core.hooksPath="+os.devnull,"-C",str(root),"ls-tree","-r","-z","--full-tree",pin["git_repository"]["commit"]],timeout=60)
    need(len(listing)<=16*1024**2 and hashlib.sha256(listing).hexdigest()==pin["git_repository"]["git_tree_listing_sha256"],"pinned public Git tree listing drift")
    libffi=name=="45-libffi"
    if libffi:libffi_checkout_scope(root,pin,listing)
    selected=[];excluded=[];total=0;seen=set()
    def add(row,reason):
        nonlocal total
        path=row["path"];need(path not in seen and len(seen)<MAX_FILES,"duplicate or excessive source witness membership")
        seen.add(path);total+=row["bytes"];need(total<=MAX_BYTES,"tracked Git source byte cap")
        if secret_name(path):reason="sensitive_name_unreviewed"
        if reason:excluded.append({"path":path,"reason":reason})
        else:selected.append(row)
    for line in listing.split(b"\0"):
        if not line:continue
        meta,sep,path=line.partition(b"\t");need(bool(sep),"Git tree row")
        mode,kind,oid=meta.decode("ascii").split(" ");name_text=path.decode("utf-8",errors="strict")
        need(kind=="blob" and re.fullmatch(r"[0-9a-f]{40}",oid),"ordinary Git source membership drift")
        if vendor and name_text=="Cargo.lock":
            need(rust is not None and oid==rust["tracked_lock_git_blob"],"vendor source tracked lock blob")
            add(*generated_record(root,name_text,rust["effective_lock_sha256"]))
        elif libffi and name_text in LIBFFI_CRLF:add(*libffi_checkout_record(root,name_text,mode,oid))
        else:add(*tracked_record(root,name_text,mode,oid))
    if vendor:
        need(rust is not None,"missing reviewed vendor observation")
        for row,reason in vendor_rows(root,rust,pin):add(row,reason)
    else:need(rust is None,"unexpected vendor input in ordinary Git cohort")
    selected=prune_unresolved_links(selected,excluded)
    need(bool(selected) and len(seen)==len(selected)+len(excluded),"empty ordinary Git source selection")
    return {**base,"status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION","public_origin":pin["public_origin"],"git_repository":pin["git_repository"],
            "selected":sorted(selected,key=lambda r:r["path"]),"excluded":sorted(excluded,key=lambda r:r["path"]),"tracked_selection_complete":not excluded,
            "locked_vendor_members_verified":vendor}
