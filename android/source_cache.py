"""Candidate-only exact public source archive cache; no compiled outputs."""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

CAP = 64 * 1024 * 1024
TOTAL_CAP = 256 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}\Z")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def source_lock(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 16 * 1024, "source lock shape")
    rows = []
    for line in path.read_text(encoding="ascii").splitlines():
        name, pin, url = line.split(" ")
        need(re.fullmatch(r"[a-z0-9-]+", name) and re.fullmatch(r"https://[^\s?#]+", url), "source lock row")
        need(re.fullmatch(r"[0-9a-f]{40}" if url.endswith(".git") else r"[0-9a-f]{64}", pin), "source lock pin")
        rows.append((name, pin, url))
    need(len(rows) == 16 and len({x[0] for x in rows}) == 16 and sum(x[2].endswith(".git") for x in rows) == 8
         and len({x[1] for x in rows if not x[2].endswith(".git")}) == 8, "source lock cardinality")
    return rows


class StableDigestMismatch(ValueError):
    pass


def checked_bytes(path, expected):
    need(SHA.fullmatch(expected), "archive digest shape")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= CAP, "archive file shape")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as f:
        held = os.fstat(f.fileno())
        need((held.st_dev, held.st_ino, held.st_size, held.st_mtime_ns) ==
             (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns), "archive identity changed")
        data = f.read(CAP + 1)
        after = os.fstat(f.fileno())
    named = path.lstat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_mode, s.st_nlink)
    need(identity(before) == identity(after) == identity(named) and len(data) == before.st_size, "archive identity changed")
    if hashlib.sha256(data).hexdigest() != expected:
        raise StableDigestMismatch("archive stable digest mismatch")
    return data


class SourceCache:
    def __init__(self, root, rows):
        self.root = root
        self.expected = {pin: url for _, pin, url in rows if not url.endswith(".git")}
        self.roles = {pin: name for name, pin, url in rows if not url.endswith(".git")}
        need(all(re.fullmatch(r"[a-z0-9-]+", name) for name in self.roles.values()), "archive role shape")
        need(root.is_absolute() and root.parent.resolve(strict=True) == root.parent, "cache root parent")
        root.mkdir(mode=0o700, exist_ok=True)
        need(root.resolve(strict=True) == root and stat.S_ISDIR(root.lstat().st_mode), "cache root alias")

    def validate(self, complete=False):
        seen = set()
        total = 0
        for p in self.root.iterdir():
            need(p.name.endswith(".archive") and p.name[:-8] in self.expected, "unexpected cache entry")
            pin = p.name[:-8]
            need(pin not in seen, "duplicate archive")
            seen.add(pin)
            total += len(checked_bytes(p, pin))
            need(total <= TOTAL_CAP, "cache aggregate cap")
        if complete:
            need(seen == set(self.expected), "incomplete archive cache")

    def materialize(self, pin, dest, url, fetch):
        need(self.expected.get(pin) == url and dest.name == url.rsplit("/", 1)[1], "archive request outside lock")
        self.validate()
        target = self.root / (pin + ".archive")
        need(not dest.exists() and not dest.is_symlink(), "archive destination exists")
        if target.exists() or target.is_symlink():
            data = checked_bytes(target, pin)
            with dest.open("xb") as output:
                output.write(data)
        else:
            # Only newly fetched, physically stable wrong bytes may get one
            # second retrieval of the exact same locked URL. Never retry a
            # cache hit, file alias/identity/size error or a transport error.
            for attempt in (1, 2):
                with tempfile.TemporaryDirectory(prefix=".source-fetch-", dir=dest.parent) as tmp:
                    staged = Path(tmp) / dest.name
                    fetch(url, staged)
                    try:
                        data = checked_bytes(staged, pin)
                    except StableDigestMismatch:
                        print(f"source_cache_fetch_digest_mismatch group={self.roles[pin]} attempt={attempt}", flush=True)
                        if attempt == 2:
                            raise
                        continue
                    break
            with dest.open("xb") as output:
                output.write(data)
            checked_bytes(dest, pin)
            with target.open("xb") as output:
                output.write(data)
        checked_bytes(dest, pin)
        self.validate()


def main():
    need(os.name == "posix" and os.environ.get("GITHUB_ACTIONS") == "true" and
         os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime" and
         os.environ.get("GITHUB_REF") == "refs/heads/main" and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
         and os.environ.get("RILLFRAME_CANDIDATE_VERSION"), "hosted candidate cache only")
    root = Path(os.environ["RUNNER_TEMP"]) / "rillframe-media-android-source-v1"
    cache = SourceCache(root, source_lock(Path(__file__).with_name("sources.lock")))
    if sys.argv[1:] == ["validate"]:
        cache.validate()
    elif sys.argv[1:] == ["validate-complete"]:
        cache.validate(complete=True)
    elif len(sys.argv) == 5 and sys.argv[1] == "materialize":
        pin, raw, url = sys.argv[2:]
        dest = Path(raw)
        need(dest.parent == Path("out/sources") and dest.parent.resolve(strict=True) == Path.cwd()/"out/sources", "owned source output")
        def fetch(url, dest):
            subprocess.run(["/usr/bin/curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                            "--max-filesize", str(CAP), "--max-time", "120", "--retry", "3", url, "-o", str(dest)], check=True, timeout=500)
        cache.materialize(pin, dest, url, fetch)
    else:
        raise ValueError("unknown candidate cache operation")


if __name__ == "__main__":
    main()
