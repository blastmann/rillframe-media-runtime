"""Bounded proof-only public source projection. Not a build or release tool."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
try:
    import resource
except ImportError:  # pure source tests also run on Windows; main refuses it
    resource = None
import shutil
import signal
import stat
import subprocess
import tarfile
import tempfile
import time
import xml.etree.ElementTree as ET

GIT = (
    ("openssl", "https://github.com/openssl/openssl.git", "c8bd5a57108599ac650bbae77fcabe3109dab2e8", "96ac34688809c56b1afa117c75c0ef303ff19a75"),
    ("vulkan-headers", "https://github.com/KhronosGroup/Vulkan-Headers.git", "b32b336a4e540ca06c830c48deee337b6f5bca20", "545fa82dd52f6c2bba72d6add4dd0aa2452918ac"),
    ("highway", "https://github.com/google/highway.git", "457c891775a7397bdb0376bb1031e6e027af1c48", "606dd7ee4458921c9a7027fc95d12eb86e604f74"),
)
SVN = "https://svn.code.sf.net/p/lame/svn/trunk/lame"
SVN_ROOT = "https://svn.code.sf.net/p/lame/svn"
SVN_UUID = "981c7233-bbb0-e711-95a9-001517a2e1a4"
REV = "7175"
FILE_CAP = 384 * 1024 * 1024
SCRATCH_CAP = 1024 * 1024 * 1024
ARTIFACT_CAP = 192 * 1024 * 1024
EXPANDED_CAP = 384 * 1024 * 1024
MEMBER_CAP = 60_000
LOG_CAP = 1024 * 1024
TREE_LIST_CAP = 8 * 1024 * 1024
DEADLINE_SECONDS = 14 * 60
NOTICE_CAP = 1024
NOTICE_BYTES = 4 * 1024 * 1024


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def sha_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def scratch_size(path):
    total = 0
    for root, dirs, files in os.walk(path, followlinks=False):
        dirs[:] = [d for d in dirs if not Path(root, d).is_symlink()]
        for name in files:
            s = Path(root, name).lstat()
            if stat.S_ISREG(s.st_mode):
                total += s.st_size
    return total


def set_limits():
    require(resource is not None, "Linux resource limits required")
    resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_CAP, FILE_CAP))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


class Runner:
    def __init__(self, scratch, output):
        self.scratch, self.output = scratch, output
        self.deadline = time.monotonic() + DEADLINE_SECONDS
        self.home = scratch / "home"
        self.home.mkdir()
        self.env = {"PATH": os.defpath + ":/usr/bin:/usr/local/bin",
                    "HOME": str(self.home), "LANG": "C", "LC_ALL": "C",
                    "TMPDIR": str(scratch), "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}

    def check(self):
        require(time.monotonic() < self.deadline, "source proof total time limit")
        require(scratch_size(self.scratch) + scratch_size(self.output) <= SCRATCH_CAP,
                "sampled scratch size limit")

    def run(self, argv, *, cwd=None, target=None, stdout_cap=LOG_CAP):
        self.check()
        # Commands and endpoints are constants, no user arguments or shell interpolation.
        log = self.scratch / "command-output"
        err = self.scratch / "command-error"
        out = target or log
        with out.open("wb") as stdout, err.open("wb") as stderr:
            p = subprocess.Popen(argv, cwd=cwd, env=self.env, stdin=subprocess.DEVNULL,
                                 stdout=stdout, stderr=stderr, start_new_session=True,
                                 preexec_fn=set_limits)
            try:
                end = min(self.deadline, time.monotonic() + 240)
                while p.poll() is None:
                    require(time.monotonic() < end, "source command time limit")
                    require(err.stat().st_size <= LOG_CAP, "command stderr limit")
                    if target is None:
                        require(log.stat().st_size <= stdout_cap, "command stdout limit")
                    self.check()
                    time.sleep(0.25)
                require(p.returncode == 0, "public source command failed")
                self.check()
                require(err.stat().st_size <= LOG_CAP, "command stderr limit")
                if target is None:
                    require(log.stat().st_size <= stdout_cap, "command stdout limit")
            finally:
                # Kill only this command's isolated group, including unfinished helpers.
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p.wait()
        if target is None:
            return log.read_bytes()
        return None


def safe_path(name):
    require(name and not name.startswith("/") and "\\" not in name and "\0" not in name,
            "unsafe archive path")
    parts = name.rstrip("/").split("/")
    require(all(p not in ("", ".", "..") for p in parts), "unsafe archive path")
    return PurePosixPath(*parts)


def safe_link(path, link):
    require(link and not link.startswith("/") and "\\" not in link and "\0" not in link,
            "unsafe archive symlink")
    depth = len(path.parts) - 1
    for part in link.split("/"):
        if part == "..":
            depth -= 1
        elif part not in ("", "."):
            depth += 1
        require(depth >= 0, "archive symlink escapes source")


def is_notice(path):
    n = path.name.upper()
    return any(n == word or n.startswith(word + ".") or n.startswith(word + "-")
               for word in ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "AUTHORS"))


def inspect_tar(raw, check=lambda: None):
    require(raw.stat().st_size <= EXPANDED_CAP, "expanded tar byte limit")
    notices, seen, links = [], set(), []
    total = 0
    with tarfile.open(raw, "r:") as archive:
        for member in archive:
            check()
            require(len(seen) < MEMBER_CAP, "member count limit")
            path = safe_path(member.name)
            require(path not in seen, "duplicate archive member")
            seen.add(path)
            require(member.isfile() or member.isdir() or member.issym(), "unsupported archive member")
            if member.issym():
                safe_link(path, member.linkname)
                links.append(str(path))
            require(0 <= member.size <= FILE_CAP, "member size limit")
            total += member.size
            require(total <= EXPANDED_CAP, "expanded member byte limit")
            if member.isfile() and is_notice(path):
                require(len(notices) < NOTICE_CAP and member.size <= NOTICE_BYTES, "notice limit")
                f = archive.extractfile(member)
                require(f is not None, "notice missing")
                with f:
                    digest = hashlib.file_digest(f, "sha256").hexdigest()
                notices.append({"path": str(path), "size": member.size, "sha256": digest})
    require(bool(seen) and bool(notices), "source archive/notice inventory empty")
    return {"member_count": len(seen), "file_bytes": total, "symlinks": sorted(links),
            "notice_candidates": sorted(notices, key=lambda n: n["path"])}


def gzip_bounded(raw, target, check=lambda: None):
    # No source extraction; file content never executes. Header has no filename or time.
    with raw.open("rb") as source, target.open("wb") as out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=6) as z:
            while chunk := source.read(1024 * 1024):
                check()
                z.write(chunk)
                require(out.tell() <= ARTIFACT_CAP, "compressed archive byte cap")
    require(target.stat().st_size <= ARTIFACT_CAP, "compressed archive byte cap")


def git_acquire(r, row, raw):
    name, url, commit, tree = row
    checkout = r.scratch / name
    checkout.mkdir()
    git = ["git", "-c", "credential.helper=", "-c", "core.hooksPath=/dev/null",
           "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
           "-c", "http.followRedirects=false", "-c", "fetch.fsckObjects=true",
           "-c", "transfer.fsckObjects=true", "-c", "fetch.unpackLimit=1"]
    r.run(git + ["init", "--bare", "."], cwd=checkout)
    print(f"{name}: git fetch", flush=True)
    r.run(git + ["fetch", "--no-tags", "--no-recurse-submodules", "--depth=1", url, commit], cwd=checkout)
    print(f"{name}: verify commit/tree and fsck", flush=True)
    require(r.run(git + ["rev-parse", "FETCH_HEAD^{commit}"], cwd=checkout).decode().strip() == commit,
            "git commit mismatch")
    require(r.run(git + ["rev-parse", commit + "^{tree}"], cwd=checkout).decode().strip() == tree,
            "git tree mismatch")
    r.run(git + ["fsck", "--strict", "--no-reflogs", commit], cwd=checkout)
    rows = r.run(git + ["ls-tree", "-r", "-z", commit], cwd=checkout, stdout_cap=TREE_LIST_CAP)
    gitlinks = []
    for entry in rows.split(b"\0"):
        if not entry:
            continue
        header, path = entry.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split()
        if mode == "160000":
            require(kind == "commit" and len(oid) == 40, "invalid gitlink")
            gitlinks.append({"path": str(safe_path(path.decode("utf8"))), "commit": oid})
    print(f"{name}: git archive", flush=True)
    r.run(git + ["archive", "--format=tar", commit], cwd=checkout, target=raw)
    ref = {"kind": "git_export_projection", "url": url, "commit": commit, "tree": tree,
            "missing_gitlinks": gitlinks, "export_attributes_may_omit_or_transform_files": True}
    if name == "highway":
        ref["declared_parent_gitlink"] = {"repo": "https://github.com/libjxl/libjxl",
            "commit": "191cf7e134add38459a460624ddb5fe7a16a176c", "path": "third_party/highway"}
        ref["parent_gitlink_reverified_by_this_job"] = False
    return ref


def check_svn_info(blob):
    require(len(blob) <= LOG_CAP and b"<!DOCTYPE" not in blob.upper(), "invalid SVN info XML")
    entry = ET.fromstring(blob).find("entry")
    require(entry is not None and entry.get("revision") == REV and entry.get("kind") == "dir",
            "SVN revision/kind mismatch")
    require(entry.findtext("url") == SVN and entry.findtext("relative-url") == "^/trunk/lame",
            "SVN path mismatch")
    require(entry.findtext("repository/root") == SVN_ROOT and entry.findtext("repository/uuid") == SVN_UUID,
            "SVN repository mismatch")


def svn_acquire(r, raw):
    # Fixed operative and peg revision, no externals/auth cache; do not invoke source code.
    svn = ["svn", "--non-interactive", "--no-auth-cache", "--config-dir", str(r.home / "svn-config")]
    checkout = r.scratch / "lame"
    r.run(svn + ["checkout", "--ignore-externals", "-r", REV, SVN + "@" + REV, str(checkout)])
    check_svn_info(r.run(svn + ["info", "--xml", str(checkout)]))
    require(not r.run(svn + ["status", "--ignore-externals", str(checkout)]).strip(), "dirty SVN checkout")
    export = r.scratch / "lame-export"
    r.run(svn + ["export", "--ignore-externals", str(checkout), str(export)])
    # GNU tar writes symlinks as symlinks; never follow, normalize metadata and order.
    r.run(["tar", "--sort=name", "--format=ustar", "--mtime=@0", "--owner=0", "--group=0",
           "--numeric-owner", "-cf", str(raw), "-C", str(export), "--", *sorted(p.name for p in export.iterdir())], target=None)
    # Top-level names are sorted and passed after --, never interpreted as options.
    return {"kind": "svn_export_projection", "url": SVN, "revision": int(REV),
            "repository_uuid": SVN_UUID, "externals_not_acquired": True}


def main():
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_OS") == "Linux"
            and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
            and os.environ.get("GITHUB_EVENT_NAME") == "push"
            and os.environ.get("GITHUB_REF") == "refs/heads/proof/windows-media-source-acquisition-20261226-git-only",
            "only exact hosted public proof branch")
    for tool in ("git",):
        require(shutil.which(tool) is not None, f"required stock hosted tool missing: {tool}")
    output = Path.cwd() / "exceptional-source-proof-out"
    require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="exceptional-source-") as scratch:
            r = Runner(Path(scratch), output)
            records = []
            for row in GIT:
                name = row[0]
                raw = r.scratch / "source.tar"
                print(f"Acquiring exact public Git source: {name}", flush=True)
                ref = git_acquire(r, row, raw)
                inv = inspect_tar(raw, lambda: require(time.monotonic() < r.deadline, "source proof total time limit"))
                target = output / (name + ".tar.gz")
                gzip_bounded(raw, target, r.check)
                records.append({"name": name, "reference": ref, "archive": target.name,
                                "sha256": sha_file(target), "bytes": target.stat().st_size,
                                "raw_tar_sha256": sha_file(raw), "inventory": inv})
                raw.unlink()
                # Remove only this runner's exact ephemeral checkout and export.
                shutil.rmtree(r.scratch / name)
                r.check()
                require(scratch_size(output) <= ARTIFACT_CAP, "total artifact size cap")
            require([row["name"] for row in records] == [row[0] for row in GIT],
                    "incomplete Git-only source projection")
            proof = {"schema": "exceptional-public-git-only-source-proof-v2", "records": records,
                     "scope": "three_git_repositories_only",
                     "exceptional_repository_target_count": 4,
                     "exceptional_repository_not_run_count": 1,
                     "all_exceptional_source_projections_acquired": False,
                     "not_run": [{"name": "lame", "kind": "svn", "url": SVN,
                                  "revision": int(REV), "repository_uuid": SVN_UUID,
                                  "status": "NOT_RUN",
                                  "reason": "stock_hosted_subversion_not_available_no_install_authorized"}],
                     "historical_binary_correspondence_verified": False,
                     "transitive_source_completeness_verified": False,
                     "notice_completeness_verified": False, "relink_verified": False,
                     "release_authorized": False, "build_performed": False,
                     "upstream_source_executed": False, "proof_not_full_source_distribution": True,
                     "scratch_aggregate_limit": "sampled; per-file RLIMIT_FSIZE",
                     "acquired_source_projection_count": 3}
            (output / "receipt.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf8")
            require(scratch_size(output) <= ARTIFACT_CAP, "total artifact size cap")
            r.check()
    except BaseException:
        # No artifact upload after failed/incomplete proof; only the exact owned output.
        shutil.rmtree(output)
        raise


if __name__ == "__main__":
    main()
