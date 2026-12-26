"""Official Savannah commit metadata only. Never fetch source/tree blobs."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import urllib.error
import urllib.request
import zlib

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-savannah-commit-metadata"
CAP = 16 * 1024
REFS = (
    ("libiconv", "71d2eed23e94264abb1fff81a2caedff0a6ce170"),
    ("gnulib", "8682727b796eb810e023bcdbe9a92f3ae6089952"),
)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http(method, url):
    # No redirect, retry, credentials, or source/tree request.
    request = urllib.request.Request(url, method=method, headers={
        "Accept-Encoding": "identity", "User-Agent": "rillframe-commit-metadata-proof"})
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(request, timeout=15) as response:
            require(response.geturl() == url, "redirect forbidden")
            if method == "HEAD":
                return response.status, response.headers, b""
            raw = response.read(CAP + 1)
            require(len(raw) <= CAP, "compressed commit metadata cap")
            return response.status, response.headers, raw
    except urllib.error.HTTPError as error:
        with error:
            return error.code, error.headers, b""


def decode_commit(blob, commit):
    require(type(blob) is bytes and 0 < len(blob) <= CAP, "compressed commit metadata cap")
    obj = zlib.decompressobj()
    raw = obj.decompress(blob, CAP + 1)
    require(len(raw) <= CAP and obj.eof and not obj.unused_data and not obj.unconsumed_tail,
            "invalid or oversized compressed commit object")
    header, sep, body = raw.partition(b"\0")
    require(sep == b"\0" and header == b"commit " + str(len(body)).encode("ascii"),
            "not an exact Git commit object")
    require(hashlib.sha1(raw).hexdigest() == commit, "commit object SHA1 mismatch")
    headers, sep, _ = body.partition(b"\n\n")
    first = headers.split(b"\n")[0]
    require(sep and re.fullmatch(rb"tree [0-9a-f]{40}", first) and
            sum(line.startswith(b"tree ") for line in headers.split(b"\n")) == 1,
            "invalid commit tree header")
    return first[5:].decode("ascii"), raw


def acquire(name, commit):
    original = "https://git.savannah.gnu.org/git/" + name + ".git"
    canonical = "https://https.git.savannah.gnu.org/git/" + name + ".git"
    suffix = "/info/refs?service=git-upload-pack"
    status, headers, _ = http("HEAD", original + suffix)
    require(status == 302 and headers.get("Location") == canonical + suffix,
            "original official relocation metadata mismatch")
    status, headers, _ = http("HEAD", canonical + suffix)
    require(status == 200 and headers.get("Content-Type") == "application/x-git-upload-pack-advertisement",
            "canonical official repository HEAD mismatch")
    url = canonical + "/objects/" + commit[:2] + "/" + commit[2:]
    status, headers, blob = http("GET", url)
    require(status == 200, "exact loose commit metadata unavailable HTTP " + str(status))
    require(headers.get("Content-Type") == "application/octet-stream" and
            headers.get("Content-Encoding", "identity") == "identity",
            "invalid commit metadata content type")
    require(headers.get("Content-Length") is None or headers["Content-Length"] == str(len(blob)),
            "commit metadata length mismatch")
    tree, raw = decode_commit(blob, commit)
    receipt = {"name": name, "original_repo": original, "canonical_repo": canonical,
               "original_info_refs_head_status": 302, "original_info_refs_location": canonical + suffix,
               "canonical_info_refs_head_status": 200, "commit_metadata_url": url,
               "commit": commit, "tree": tree, "compressed_object_bytes": len(blob),
               "compressed_object_sha256": hashlib.sha256(blob).hexdigest(),
               "raw_commit_object_bytes": len(raw), "raw_commit_object_sha256": hashlib.sha256(raw).hexdigest(),
               "git_commit_sha1_verified": True, "archive": name + ".commit.zlib"}
    return receipt, blob


def main():
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_OS") == "Linux"
            and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
            and os.environ.get("GITHUB_EVENT_NAME") == "push" and os.environ.get("GITHUB_REF") == BRANCH,
            "only exact hosted Savannah metadata proof branch")
    out = Path.cwd() / "windows-savannah-commit-metadata-proof-out"
    require(not out.exists(), "proof output already exists")
    out.mkdir()
    try:
        records = []
        for name, commit in REFS:
            row, blob = acquire(name, commit)
            (out / row["archive"]).write_bytes(blob)
            records.append(row)
        receipt = {"schema": "windows-savannah-exact-commit-metadata-proof-v1", "records": records,
                   "metadata_only": True, "redirects_followed": False, "source_blobs_fetched": False,
                   "tree_contents_fetched": False, "build_performed": False,
                   "historical_binary_correspondence_verified": False,
                   "transitive_source_completeness_verified": False,
                   "notice_completeness_verified": False, "relink_verified": False, "release_authorized": False}
        data = (json.dumps(receipt, indent=2) + "\n").encode()
        require(len(data) <= CAP, "receipt cap")
        (out / "receipt.json").write_bytes(data)
    except BaseException:
        shutil.rmtree(out)
        raise


if __name__ == "__main__":
    main()
