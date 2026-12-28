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


# The generated public windows-sys API module has a path component named
# Credentials but contains declarations, not secrets. Only these exact
# checksum-verified Cargo.lock members from the two pinned vendors qualify.
PUBLIC_VENDOR_BINDINGS={
    ("31435de9d76fddd38f6dcc31d4014574cebb2092","vendor/windows-sys-0.59.0/src/Windows/Win32/Security/Credentials/mod.rs"):(56550,"84b0634b59b1d591fcb4c11b95bbb80d61d4642f7341c3c1b6c83abbd5a62faf"),
    ("96cfcc3fd91df21ba982117dc8459f293837c908","vendor/windows-sys-0.61.2/src/Windows/Win32/Security/Credentials/mod.rs"):(58963,"d74be8a909f4414dcac508ee9840c0e9a0824d72a90bd6a803c1db7131417b5d"),
    ("96cfcc3fd91df21ba982117dc8459f293837c908","vendor/windows-sys-0.101.0/src/Windows/Win32/Security/Credentials/mod.rs"):(60266,"d88d8bd92028a1435b44130efa1abcbf070e5aba80e816ce9b278892bf093e2b"),
}


# Collateral fixture bytes required to preserve the original Cargo vendor
# checksum manifest. These 11 tiny opaque files were individually verified
# from the locked public crates (flate2 MIT/Apache-2.0, mp4parse MPL-2.0,
# system-deps MIT/Apache-2.0). No nested archive is expanded or executed.
PUBLIC_VENDOR_ARCHIVES={
    ('31435de9d76fddd38f6dcc31d4014574cebb2092','vendor/flate2-1.1.2/examples/hello_world.txt.gz'):(33,'8b4c5972b92b8ee8dc99116e278afb9165276ddb13c0d334c8da2770fd4d1f7d'),
    ('31435de9d76fddd38f6dcc31d4014574cebb2092','vendor/flate2-1.1.2/tests/corrupt-gz-file.bin'):(7128,'083dd284aa1621916a2d0f66ea048c8d3ba7a722b22d0d618722633f51e7d39c'),
    ('31435de9d76fddd38f6dcc31d4014574cebb2092','vendor/flate2-1.1.2/tests/good-file.gz'):(6766,'87296963e53024a74752179ce7e54087565d358a85d3e65c3b37ef36eaa3d4a6'),
    ('31435de9d76fddd38f6dcc31d4014574cebb2092','vendor/flate2-1.1.2/tests/multi.gz'):(53,'efa3341da052f95056314cc6920e02a3da15bdef30234b2552fb407812db5cc6'),
    ('96cfcc3fd91df21ba982117dc8459f293837c908','vendor/flate2-1.1.11/examples/hello_world.txt.gz'):(33,'8b4c5972b92b8ee8dc99116e278afb9165276ddb13c0d334c8da2770fd4d1f7d'),
    ('96cfcc3fd91df21ba982117dc8459f293837c908','vendor/flate2-1.1.11/tests/good-file.gz'):(6766,'87296963e53024a74752179ce7e54087565d358a85d3e65c3b37ef36eaa3d4a6'),
    ('96cfcc3fd91df21ba982117dc8459f293837c908','vendor/flate2-1.1.11/tests/multi.gz'):(53,'efa3341da052f95056314cc6920e02a3da15bdef30234b2552fb407812db5cc6'),
    ('96cfcc3fd91df21ba982117dc8459f293837c908','vendor/mp4parse-0.17.0/tests/corrupt/invalid-avif-colr-multiple.zip'):(1963,'9abddcbc47fde6da20263a29b770c6a9e76c8ab8dc785ef8512f35d9cb3206ed'),
    ('96cfcc3fd91df21ba982117dc8459f293837c908','vendor/system-deps-9.0.1/src/tests/test.tar.gz'):(344,'5135f7d6b869ae8802228aed4328f2aecf8f38ba597da89ced03b30d6afc3a35'),
    ('96cfcc3fd91df21ba982117dc8459f293837c908','vendor/system-deps-9.0.1/src/tests/test.tar.xz'):(388,'9b15167891c06d78995781683e9f5db58091a1678b9cedc9f2e04a53b549166e'),
    ('96cfcc3fd91df21ba982117dc8459f293837c908','vendor/system-deps-9.0.1/src/tests/test.zip'):(784,'cc4f4303d8673b3265ed92c7fbdbbe840b6f96f1e24d6bb92b3990f0c2238b9d'),
}


def public_vendor_archive(row, source_commit, vendor_verified):
    return (vendor_verified is True and row.get("type")=="file" and row.get("link_target") is None
            and not secret_name(row["path"]) and type(row.get("mode")) is int and 0<=row["mode"]<=0o777 and row["mode"]&0o111==0
            and type(row.get("bytes")) is int and 0<row["bytes"]<=8*1024
            and PUBLIC_VENDOR_ARCHIVES.get((source_commit,row.get("path")))==(row.get("bytes"),row.get("content_sha256")))


def public_vendor_binding(row, source_commit, vendor_verified):
    return (vendor_verified is True and row.get("type")=="file" and row.get("link_target") is None
            and type(row.get("mode")) is int and 0<=row["mode"]<=0o777 and row["mode"]&0o111==0
            and PUBLIC_VENDOR_BINDINGS.get((source_commit,row.get("path")))==(row.get("bytes"),row.get("content_sha256")))


def public_vendor_binding_for_witness(row,witness):
    source_commit={"50-rav1e":"31435de9d76fddd38f6dcc31d4014574cebb2092",
                   "99-librsvg":"96cfcc3fd91df21ba982117dc8459f293837c908"}.get(witness.get("stage"))
    return (source_commit is not None and witness.get("git_repository",{}).get("commit")==source_commit
            and public_vendor_binding(row,source_commit,witness.get("locked_vendor_members_verified")))


def public_vendor_archive_for_witness(row,witness):
    source_commit={"50-rav1e":"31435de9d76fddd38f6dcc31d4014574cebb2092",
                   "99-librsvg":"96cfcc3fd91df21ba982117dc8459f293837c908"}.get(witness.get("stage"))
    return (source_commit is not None and witness.get("git_repository",{}).get("commit")==source_commit
            and public_vendor_archive(row,source_commit,witness.get("locked_vendor_members_verified")))


def unknown_acquisition_rows(members, witness, *, verified_svn=False):
    expected={r["path"] for r in witness["selected"]};excluded={r["path"] for r in witness.get("excluded",[])}
    need(not excluded&expected,"conflicting source witness disposition")
    return [r for r in members if r["type"]!="directory" and ".git" not in r["path"].split("/")
            and not (verified_svn and r["path"].split("/")[0]==".svn") and r["path"] not in expected and r["path"] not in excluded]


def unknown_acquisition_diagnostic(rows):
    # Names/targets/content of unknown material never leave the runner; only
    # bounded path hashes and type/length are eligible for diagnostics.
    return {"count":len(rows),"members":[{"path_sha256":hashlib.sha256(r["path"].encode("utf-8")).hexdigest(),
             "type":r["type"],"bytes":r["bytes"]} for r in sorted(rows,key=lambda r:r["path"])[:32]]}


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
    need(total==size and git_sha.hexdigest()==oid and stable_stat(path.lstat())==stable_stat(st),
         "tracked Git blob differs from checkout (path_sha256="+hashlib.sha256(name.encode("utf-8")).hexdigest()+", blob="+oid+")")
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
        if secret_name(path):
            reason=None if public_vendor_binding(row,expected["."]["commit"],vendor) else "sensitive_name_unreviewed"
        elif reason=="nested_archive_unreviewed" and public_vendor_archive(row,expected["."]["commit"],vendor):reason=None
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


# Pinned public checkout attributes can request CRLF even on the Linux runner.
# Only exact reviewed stage/root/commit, attribute blob and file OID/byte hashes
# below receive the deterministic transform. No general normalization fallback.
LIBFFI_CRLF_COMMIT="720d8f0c4f3f9b22135ab766c47fb5769cfcd41f"
LIBFFI_ATTRIBUTES_BLOB="f7d3833e78677816b69113970f13020e4507aa1b"
LIBFFI_ATTRIBUTES=b"*\ttext=auto\n\n*.sln\ttext eol=crlf\n*.vcxproj*\ttext eol=crlf\n"
LIBFFI_CRLF={
    "msvc_build/aarch64/Ffi_staticLib.sln":("d9119dfac297d989a769bcc98cec3ef0fc76b461","e23ef14e6baa2785fce0a8e9f9759f9380a1034ee7c0fcb9514e0b633e88fae5"),
    "msvc_build/aarch64/Ffi_staticLib.vcxproj":("3187699ca178ff942dc40887f46e64114f49c1f0","8171504c3712e969101fd723e24b287a60261593e214bcedbb886c37e3f6543a"),
    "msvc_build/aarch64/Ffi_staticLib.vcxproj.filters":("1f8c6e13ef59bdf8d4c9e6b311b8f5975de7f6d1","46b406c298fbbdba6212e8d8aabae0bda2d5a2ffe337c77b85ecf8dd3055ee0d"),
    "msvc_build/aarch64/Ffi_staticLib.vcxproj.user":("be2507870701e486845b81bbf2a525758fa0e980","e953b026d0f383188c753487df0a4d879fa5da5ba82ac979aa877db84e89a060"),
}


LIBSAMPLERATE_CRLF_COMMIT="0844c208f683527c08ea8a80acc13b398aa9c8bf"
LIBSAMPLERATE_ATTRIBUTES_BLOB="9e57d28ecd03acb9d44535f7192fba67a1bffc80"
LIBSAMPLERATE_CRLF={"Win32/libsamplerate-0.def":("b91d79f5b394fb7797470c6792799ff1b74aadb2",
    "be5c2d301193247d6841a65ddb2d53f7720006174c93862afb31078a712851cc")}
PINNED_CRLF_CHECKOUTS={
    ("45-libffi","."):("https://github.com/libffi/libffi.git",LIBFFI_CRLF_COMMIT,
        {".gitattributes":(LIBFFI_ATTRIBUTES_BLOB,hashlib.sha256(LIBFFI_ATTRIBUTES).hexdigest())},LIBFFI_CRLF),
    ("45-libsamplerate","."):("https://github.com/libsndfile/libsamplerate.git",LIBSAMPLERATE_CRLF_COMMIT,
        {".gitattributes":(LIBSAMPLERATE_ATTRIBUTES_BLOB,"f88c2e94a4ff4febe4c5a0f34833f3adb43cf6fc32345506fb75b9c6387dc672")},LIBSAMPLERATE_CRLF),
}


# These additional exact ordinary roots were reviewed against their pinned
# public tree listings and checked-in eol attributes after the samplerate
# failure. All named files are retained, with actual checkout bytes bound.
PINNED_CRLF_CHECKOUTS.update({
    ("45-xxhash","."):("https://github.com/Cyan4973/xxHash.git","2ec67caeb18ec15ae60c0853174331089acddfc0",
        {".gitattributes":("ba40db806ef73596310b969289671389845726ff","71a4e5c731b80709bf8ab16897ae6a84ee5c0e8e19d8d739869cd77fab53ab26")}, {
            "tests/windows/00-test-all.bat":("5107cc2c894bc0d63733f0fb0c0b7913a97c6f9d","d97bcbef3f62c6df0969e6a9612fe6219b5760daf283550c792e221a479aedfd"),
            "tests/windows/build-with-cmake.bat":("eb4f4152651e256731ccbcc765a968006ed76015","43b976a32fa778ae202a46db34885986bb5fa197b4fd6b5de10550cf826c7c6f"),
            "tests/windows/test-long-path.bat":("2d382b23cb87126b2a6fab04ee8e6b27b23fb9aa","190015c523c1f603c5d8ff2fd3e32f24e5fde8bb3e18c76f755132a3068a072b"),
            "tests/windows/test-reserved-names.bat":("126c5ad58f0d8d87f9475da413bbf04a91a309e1","82787d7af014d6610cfd8a7fac681b618ee8e5b9fd788ca6e4c9fa71247996cb"),
            "tests/windows/test-trailing-char.bat":("b541ec1473e7b094533f0c607fbc2d639f19ed84","53192b0334999d941c4d21eac04223c97fe48d79ca2017c3b875f5963eb66328"),
        }),
    ("45-zstd","."):("https://github.com/facebook/zstd.git","9943ea1f2693dc150750b9b90ab728544431091d",
        {".gitattributes":("6212bd405b4a952331871f838c3b878609403e0c","0ee157945a4a1cc81ac5bd2f9d6a985363516201f50cda9602f4a6a16fb778bb")}, {
            "build/VS2008/fullbench/fullbench.vcproj":("5e349dce95644ff02f7bf4177ef0c5cd29e0e2c5","98bb09f34b4c017c8cca9adfc11d24758ae5cd0dbbf1c9895a6e049e21b44e1e"),
            "build/VS2008/fuzzer/fuzzer.vcproj":("32f284684737150e41a2115368f54d52857f6b45","6aad63c0f1f94c90bafb73c823acacb76cafd04599f9a173717bc64e53cbdafa"),
            "build/VS2008/zstd.sln":("97b88c8d02078443fdee2895e6e1804894a6d215","0c2f51b30d8a1a742f0fc3250bae1dd6f546f826bf536e12c6f68a70ee0ce423"),
            "build/VS2008/zstd/zstd.vcproj":("fc87625a950507e7cc9337fd981a95f0feb92a84","19731c5d0830cd3403c67deaaff57c830c0b693c93ab71509e93750ce4f82e47"),
            "build/VS2008/zstdlib/zstdlib.vcproj":("61c88f5bcb4f900526bd1df3ba7a30f0e59eb26b","596059f52a7a53776afe4fa4c4e8e2c2e1dda1bd096956da06c641a747cd3774"),
            "build/VS2010/datagen/datagen.vcxproj":("aaba4788b9c62c3faad156d7d84d838f79871af8","50969a7c0dbe2115310fbc04af07f397885ac58a337346c31b969d7ae3d8d482"),
            "build/VS2010/fullbench/fullbench.vcxproj":("c78a72eccddda16a6ba776be8f2c989f30ad82cc","f83fab321ad7b671d1d3b21c6f55ac67bcbb84bbd5f3bcf10ddf889282e3457c"),
            "build/VS2010/fuzzer/fuzzer.vcxproj":("ccbd2517de9ec52a1441f533667a68e83290ac5a","cce300946c63b356e20097668e5a3d7113eb21576afb17d8db788b88b332df62"),
            "build/VS2010/libzstd-dll/libzstd-dll.rc":("13e8746ffb5bed68a685ff39ca696ef22ce6d08e","c5fdd8b7fcd01f11e3d24617fb3f4119f142e33e11676a118b4607c594a337da"),
            "build/VS2010/libzstd-dll/libzstd-dll.vcxproj":("ddb8e3216f5028b92f1ca544d2cec9e2a27a0ea1","420d5998ba3a82e400252e9fce9f1b283e515d73b1c165bd187a30ef1702ebde"),
            "build/VS2010/libzstd/libzstd.vcxproj":("09ead245a64d3370fe63a7e25fe1abfa4927dd1a","10e9d6ed1186a42e2614fc605de76d47825c1d3cb9aaad50648316bf4d0e5c32"),
            "build/VS2010/zstd.sln":("528aae8aa01c1e90df746cdc54df292fdcd2ef18","dcf6470e57e9bbdb0df0c9084c56bacd88964a72f77d0a8916af2a6e7f90788c"),
            "build/VS2010/zstd/zstd.rc":("a2118c2df1009239048b6e4d701a987ffce1e66b","00e18d6b05ebccfb6e0eb7649c8e19341193e8fbff73a175c3b0d39354bba6f0"),
            "build/VS2010/zstd/zstd.vcxproj":("230fd7d09e71e01fda88816a5c43ece6a67a2de0","02fc9c7d5ce58aa9183da739eaa29c3f6e0cec54cc75d1e8ed953acb16e4c9b2"),
            "build/VS_scripts/build.VS2010.cmd":("c3bc1763e265ef6d6e938ba0bb721435b1c4366a","99385fe13bf132c2c30639a8372b4fbcd34e21322a8de374a6731a3c91184f99"),
            "build/VS_scripts/build.VS2012.cmd":("d7399a9d677a744529230d550a1d866ae0526c4c","43ec66eb99d7389afeb0b03c1863f751648c10b2f08ce1f5bfcf66c89be02220"),
            "build/VS_scripts/build.VS2013.cmd":("486ba6cf0a57007f60c207b8f6fe04c74623a66c","3e6e170dfc54d05071e6aaa00d653648f83f5d44007954d908dbefca8cae9f8b"),
            "build/VS_scripts/build.VS2015.cmd":("abc41c9a0080570165ee0aebee755a3cf411de49","420a6d81afffccd80f71e44a3d63e0d335a6f01a5098f6ea06def319f614252e"),
            "build/VS_scripts/build.VS2017.cmd":("a810faa532e7dc3ca0cd357433b3ff5956d79e6e","ffca4b2a7e2b8241c858620205eea2fdcec2f79c8dc956ee1fc41b80a2a2f391"),
            "build/VS_scripts/build.VS2017Community.cmd":("133e1b4565d5f92551304c487c321070964defbd","0c0c878a0a9674d1c779fcd26390af46570eede0e3ae3086f735c200b7f48d54"),
            "build/VS_scripts/build.VS2017Enterprise.cmd":("6a70932052bc2f90b021dd8c7a7b879caf42f332","7967e51b6628940ec5ff01fdfe84b141fd017975794d011bf91f194d74517937"),
            "build/VS_scripts/build.VS2017Professional.cmd":("d183519dff275ded399466bafab8af42c8a70264","eb88d7128808d4c8040357e5dca6726619e9da336d50f254bb759cf5bc9e1d21"),
            "build/VS_scripts/build.VSPreview.cmd":("c594bb12c2b338cc4cf4d62491d66243432b47a5","f83b67df6f0e55351a7820c1e0c72a73da62b54a91ad48800c4aec5805255fc4"),
            "build/VS_scripts/build.generic.cmd":("0912d2347a8e91ef07dda64be487ec616e8ca583","584c19064e1a43cbfa3547dc26959581a6f5abc8b0d68bea6224d9289db64207"),
            "contrib/VS2005/fullbench/fullbench.vcproj":("98f8593769a93fa9c4e5a6e5ae1ba1fadeac4c80","3fb6770b780241d07b9a2098355ead61b8a49e21d6c4dcc5aed628ad4d1eee50"),
            "contrib/VS2005/fuzzer/fuzzer.vcproj":("d182535fe2d7a1585aa8ed7e61e2851f21447589","48e345992e0a90b5f8d8b49867e03f42ded95217b932126494271cf78a7673e9"),
            "contrib/VS2005/zstd.sln":("0c31ae126c01ab01a33cb7e88f29f35004c6d59d","1095bb9942dbd88434174043b5c83bb031f7f4b42c7e35974040804492cccbb5"),
            "contrib/VS2005/zstd/zstd.vcproj":("979a7f70e4e5367bf599a1c90d0893c256ddec33","8f6cb46fc18bcf66c8cf156bba30e37b1f93439e6e53d4a2edd6cd0cbf4ab575"),
            "contrib/VS2005/zstdlib/zstdlib.vcproj":("e5e98d14f0e3debf86eb7b190a867e23d711aef6","14150a87851c34e9a522e5937732d93e9d119452c48acd923f12bf4736c7bbd5"),
            "lib/dll/example/build_package.bat":("b0a2859e1ef69f8d098b4367cda151a80f789a63","6ff97d7aacd41a0726306c0bd55112c9ff40c8f1ef5997fac506b903844cf396"),
            "lib/dll/example/fullbench-dll.sln":("72e302e7f5d4dcbffa24b8495fd4eab1c712b11b","af0c9152e1109cea3e7a997e59dc435f032526c238e95681741e2a2f12ad0a74"),
            "lib/dll/example/fullbench-dll.vcxproj":("9a3dc2d8538cb32e9024d4dab21a27e9c79fd159","38a9e5d8a2659d7213dbb754ed8d7835220e2008bf002ac27df4cfdeef400aa9"),
            "programs/windres/zstd.rc":("a2118c2df1009239048b6e4d701a987ffce1e66b","00e18d6b05ebccfb6e0eb7649c8e19341193e8fbff73a175c3b0d39354bba6f0"),
        }),
    ("50-libcurl","."):("https://github.com/curl/curl.git","94d770a2381180ae43a2e9a747a513a36face97d",
        {".gitattributes":("fc4480fb721d3be29a45eba4ade142878484f5c8","162cabfac38546d8805b75294af8b7850e87783a7132fd71c75ad8f3c720a0c6"),
         "projects/Windows/tmpl/.gitattributes":("e6cf9357447f0db891bcbb52d22f087b5ea4fa31","bf874bc40c51efd61d8c714036892d52333cbdff9eaa5890ab9c30d8bf15e38d")}, {
            "projects/Windows/generate.bat":("f0a78f25132997b153aeb8e3ba346f4d1616c329","999b27b05e0f6b9aa2bc1338c3a8d9e1568b0442708baed8defaf2fd99baf061"),
            "projects/Windows/tmpl/curl-all.sln":("8f6afd4e132fa4bbfcbf9970801f8f55d7eda2f0","26f059893df723c76c7b3216632a054434135fdefc31336f6bbe04ffde952a76"),
            "projects/Windows/tmpl/curl.sln":("7e50eed99d3b6d7af885374c4405b63e134ea802","e61fdaccd089f440cb2d27594445305fd1fadbd26146ce715f6f088eef828709"),
            "projects/Windows/tmpl/libcurl.sln":("2eeb679dbc1450a4329102e8deb49ba7151a836f","e21ba3e697ecab3b74f0671c6da34356bbdf197b386a712d8aa58445a93e7d8b"),
        }),
    ("50-libwebp","."):("https://chromium.googlesource.com/webm/libwebp","7dbad401961690e1803006f638add386ac38e6c4",
        {".gitattributes":("fa5a76cf9728a2bfd83cc37828c6520326cef436","b337e9fab9dcb0885c426441d5f6f8a63fdff8c04f4ee1044e3361991bfef39a")}, {
            "gradlew.bat":("9618d8d9607cd91a0efb866bcac4810064ba6fac","0dc553fa66b53404638a5cc51a2fbfbc4f00b661fdc00b52da3acb5ed6868342"),
        }),
    ("50-libopus","."):("https://github.com/xiph/opus.git","02ba31e11009478dfde4a0604f2e56a8cefd7548",
        {".gitattributes":("649c810055f8fe0647ca4ac60852fa8af376b8ab","8849b586b02d3be0144ce83a5fdcb6fefb6825a85b1dbcb8b660acb8db5e6bd2")}, {
            "autogen.bat":("b7c735b1e6eec97fde785fee89c13f0ba91b0dd8","8e5832cadb90219c1f99d016b5628ac87af887f52a99270d431e65db71fa20f5"),
            "dnn/download_model.bat":("f49eaa59d0587d00c044d1b57d2329dab1a603b8","7f2874aa77c786341920422ca40977028b159264db0c0e76220bc22a6f8fac05"),
        }),
    ("50-onevpl","."):("https://github.com/intel/libvpl.git","ec718e8ede859f16d29c3cdeba3a3025031bc83d",
        {".gitattributes":("de7d68d556a8b66a4440562f8c032137c17c7308","fcb880e23c02600acb2257a68499ca23cd9eb3e109f507a4714e97bf14d4ade2")}, {
            "env/cmd/vars.bat":("6ec11938d89b2c1733b2ff73979e2db62a2aa65b","b1851f943ca25d5770ea2f6a80bb94f5cd10ab5ee4e3a097a5596f63080d07a9"),
            "script/bootstrap.bat":("bf4040813a283c40887093e79d518af1080f9e4c","0b372203ddc83be263ca6322e91a173f6bb44ac637319c434562182dc309302c"),
            "script/build.bat":("bae6621dd456b886f1a4d09c4f54c2c4347262aa","280bc01d13d366e151bfcffc23974ad28966c8a287f910709200ff72c6ce7fc2"),
            "script/install.bat":("e1e83b123cf2e5da5513584510d21c39bff8b57d","5a4903b8718cb662ead7084790da453d7c95e8c1baf51f71406434c863188045"),
            "script/lint.bat":("f5cb6997f555ebcc03b7a3323cf6381d59dc44d7","50458a2d06474ad004991ecddff807006c809d167238dd6afcbcbc32d3596b00"),
            "script/test.bat":("0ce9c2bc877d5d160d7f9c459bc7a8e95f03fc60","fcfc41b7ade14f025a1870fc1a249c62ab52ae758e77f25021c177e8a8488ec0"),
        }),
})


def pinned_checkout_scope(root,stage,relative,origin,commit,entries):
    descriptor=PINNED_CRLF_CHECKOUTS.get((stage,relative))
    if descriptor is None:return None
    public_origin,revision,attributes,files=descriptor
    need(origin==public_origin and commit==revision,"unexpected pinned checkout transform source")
    need({path for path in entries if path==".gitattributes" or path.endswith("/.gitattributes")}==set(attributes),
         "pinned checkout attributes scope differs")
    for path,(attrs_oid,attrs_sha) in attributes.items():
        need(entries.get(path)==("100644","blob",attrs_oid),"pinned checkout attributes scope differs")
        row,reason=tracked_record(root,path,"100644",attrs_oid)
        need(reason is None and row["content_sha256"]==attrs_sha,"pinned checkout attributes content drift")
    for name,(oid,_) in files.items():
        need(entries.get(name)==("100644","blob",oid),"pinned CRLF tree member drift")
    return files


def pinned_checkout_record(root,files,name,mode,oid):
    need(name in files and mode=="100644" and oid==files[name][0],"unreviewed pinned CRLF checkout member")
    raw=subprocess.check_output(["git","-c","core.hooksPath="+os.devnull,"-C",str(root),"cat-file","blob",oid],timeout=60)
    need(len(raw)<=64*1024 and b"\r" not in raw and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==oid,
         "pinned public CRLF source blob changed")
    transformed=raw.replace(b"\n",b"\r\n");digest=hashlib.sha256(transformed).hexdigest()
    need(digest==files[name][1],"pinned checkout transform digest differs")
    row,reason=generated_record(root,name,digest)
    need(row["bytes"]==len(transformed) and row["mode"]&0o111==0,"pinned CRLF checkout mode or length drift")
    return row,reason


def pinned_checkout_entries(listing):
    entries={}
    for row in listing.split(b"\0"):
        if not row:continue
        meta,sep,name=row.partition(b"\t");need(sep,"pinned checkout tree member row")
        path=name.decode("utf-8",errors="strict");need(path not in entries,"pinned checkout tree member duplicate")
        entries[path]=tuple(meta.decode("ascii").split(" "))
    return entries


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
    checkout_files=None
    if (name,".") in PINNED_CRLF_CHECKOUTS:
        checkout_files=pinned_checkout_scope(root,name,".",pin["public_origin"],pin["git_repository"]["commit"],pinned_checkout_entries(listing))
    selected=[];excluded=[];total=0;seen=set()
    def add(row,reason):
        nonlocal total
        path=row["path"];need(path not in seen and len(seen)<MAX_FILES,"duplicate or excessive source witness membership")
        seen.add(path);total+=row["bytes"];need(total<=MAX_BYTES,"tracked Git source byte cap")
        if secret_name(path):
            reason=None if public_vendor_binding(row,pin["git_repository"]["commit"],vendor) else "sensitive_name_unreviewed"
        elif reason=="nested_archive_unreviewed" and public_vendor_archive(row,pin["git_repository"]["commit"],vendor):reason=None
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
        elif checkout_files is not None and name_text in checkout_files:add(*pinned_checkout_record(root,checkout_files,name_text,mode,oid))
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
