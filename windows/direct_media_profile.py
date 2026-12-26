"""Fixed forward direct-media-v1 material plan; no workflow or build activation.

Metadata pins are official observations, not historical or legal closure. The
future acquisition job must use the existing bounded source-stage Runner and
verify all actual material before any offline target build.
"""
from dataclasses import dataclass
import hashlib
import json
import re
import tomllib

MIB = 1024**2
PROFILE = "direct-media-v1"
METADATA_RECEIPT_SHA256 = "962aeb344f812d6f5074fa3963eb9866607c165c1bed22999a19a6e77204644d"
OBSERVED_PRODUCER = "b670371cb88516420d54138609befb6737e7ac8b"
# The upstream metadata receipt remains historical; the exact build recipe
# below is independently re-pinned from this later tracked producer revision.
PRODUCER_BUILD_RECIPE_REVISION = "2016db5553d3d244ebc3bfba0b1732a8b2d154eb"
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
CRATE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
CRATE_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?\Z")
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class GitPin:
    role: str
    url: str
    commit: str
    tree: str
    blobs: int
    observed_bytes: int | None
    byte_cap: int

    def spec(self):
        return self.role, self.url, self.url, self.commit, self.tree, "sources/" + self.role


# Supplemental official Git tree observation: the pinned C++/WinRT recipe
# invokes this exact winmd revision as a Ninja ExternalProject. It was not
# included in the historical metadata receipt above. Keep the same graph lane.
WINMD = GitPin("winmd", "https://github.com/microsoft/winmd.git", "0f1eae3bfa63fa2ba3c2912cbfe72a01db94cc5a", "aa5cc24ff545e9eeee75661bb704f9565cb05874", 39, 823978, 823978)

GIT = (
    GitPin("mpv", "https://github.com/mpv-player/mpv.git", "97f1d50712d2f1256a6a99a5031a91ba9804e65b", "467aab04354e2ed94198c6c714e40cf5122f6b49", 914, 15878803, 15878803),
    GitPin("ffmpeg", "https://github.com/FFmpeg/FFmpeg.git", "6821e70fc6c4ed591f2772de32eb5f3796fe7dd7", "5a65c7d904cbe3f3c0de06b1da3da9ced42ffa4b", 11458, 95440690, 95440690),
    GitPin("LuaJIT", "https://github.com/LuaJIT/LuaJIT.git", "b82d612fe6d4d9901e63cb9fb9d7ddd201b03180", "08b6b9343928584ba1e650c3b56d0187a258ed05", 232, 4431222, 4431222),
    GitPin("libsixel", "https://github.com/saitoha/libsixel.git", "c6df738c808e73d60ef641f9561c8158e3ec9543", "f6b05f297275549d886f99f0ca36e83dbbee5616", 426, 13087692, 13087692),
    GitPin("libarchive", "https://github.com/libarchive/libarchive.git", "d8f47bcb67378c00ec2000e5f2fd092dcd52351d", "fe697bcca940b2f78184df79e853e1de1f148f43", 1625, 21220986, 21220986),
    # GitLab supplied tree listing rather than the raw commit body. The staged
    # Git fetch must independently bind exactly this reconstructed tree to HEAD.
    GitPin("uchardet", "https://gitlab.freedesktop.org/uchardet/uchardet.git", "ae6302a016088ad07177f86d417b20010053632b", "dd3dd104bf501637606ad57d69c6100b7badcbb6", 313, None, 16*MIB),
    GitPin("subrandr", "https://github.com/afishhh/subrandr.git", "d73d44a65e318580e60f153fa84be5a90dde72df", "2908bbcaa5f3d656331c82cd3abaae9a18e84830", 295, 1869489, 1869489),
    WINMD,
    GitPin("windows-rs", "https://github.com/microsoft/windows-rs.git", "65c0c07b5b88ac031cf56acddd9f892efee1634a", "09b1ae7373df1f42a84b9abe3c5bda6d6aec4626", 2693, 245841048, 245841048),
)
# Only these partitions; no caller-supplied source or URL. Retain existing
# Runner's hard per-file/archive/scratch controls in addition to these lower
# payload limits. Windows-rs is separate because full Git bytes are 245.8 MB.
GIT_PARTITIONS = (
    ("core", ("mpv", "ffmpeg"), 128*MIB),
    ("direct-libs", ("LuaJIT", "libsixel", "libarchive", "uchardet", "subrandr", "winmd"), 64*MIB),
    ("windows-rs", ("windows-rs",), 256*MIB),
)
ARCHIVE_PARTITION = "wraps-and-cppwinrt"
VENDOR_PARTITION = "subrandr-crates"
PARTITIONS = tuple(x[0] for x in GIT_PARTITIONS) + (ARCHIVE_PARTITION, VENDOR_PARTITION)

# Exact small committed/released bytes required before an offline rewrite.
SMALL = (
    ("producer/build.sh", 5543, "b4e20d2fbc7b4fd16657f96310d70439aefcaaaa545c01f66052df5f5e770987"),
    ("producer/windows/ffmpeg-vulkan-portability-subset.patch", 981, "7598698c9b69d364464671e78f98d0cfbfd7aaac20da084ec67d729088485726"),
    ("mpv/ci/build-mingw64-full.sh", 7144, "e7d550051224fe5a6a7254c3b85d90b1062c04ff36010a9b3b302607b66b958d"),
    ("mpv/ci/build-common.sh", 406, "373f1ed969afb3c4ffbf1c51a93a1a04bb23a9730ce61e66d208935646c083a2"),
    ("subrandr/Cargo.lock", 62600, "67eac5608b98706aea0fd5c543110e15c671ccabb2a413fe754ebf390b796f17"),
    ("subrandr/Cargo.toml", 2530, "30f1f99ca00897a9ed80ad2f05efea3a3278c67cd474b7a9173dae40fd4ce1fd"),
    ("subrandr/.cargo/config.toml", 188, "040f010c899d97dabe3d0352f524fca202201f781461389d200b746914c4eeba"),
    ("subrandr/xtask/src/build.rs", 16384, "d5c0b98ec17b1fcb69bb276b6e1373a8ed9f9d81859673869f8e937b53307234"),
    ("subrandr/xtask/src/main.rs", 1351, "8e6be6853c972389731ce150531a20530d4ce0f0ff73e7f714c300e9bdb9eb79"),
)
# The original moving Meson wrap installation is replaced with exact observed
# release assets. A retained version does not imply historical byte equality.
WRAPDB = {"tag": "mujs_1.3.8-1", "commit": "dbfef27a56c82ad4a5d98026be50bf62ff74d8f7", "tree": "aa067d3a59c98ef8bd3f2a31ceda82aca4ef9052"}
CPPWINRT = {"tag": "2.0.250303.1", "commit": "69c78cfc7920367c4ce9cc024cf8c5b8d217fb1b", "tree": "39e541f3c7d620a1622310dd91305e325dd1bb07"}
WRAP_ASSETS = (
    ("mujs.wrap", 320284101, 618, "44b282e74b95ddc52b62a1087c7af86e8bc6c007cd32b903bbc7bc34c4bf91ac"),
    ("mujs-1.3.8.tar.gz", 320284092, 130858, "506d34882f2620a2fdeb6db63dbb7a8ffd98f417689d8f3c84f2feac275e39a9"),
    ("mujs_1.3.8-1_patch.zip", 320284096, 2899, "20bf51cb657b22f02df05815677003f971da5896a7250940fd02bdabab5fe870"),
)
CPP_CMAKE_SHA = "793194473db552c4a8ee607c57cbd0c05f61620556a7d8300b9c0319e6a4c098"
CPP_ARCHIVE = ("cppwinrt-2.0.250303.1.tar.gz", "https://github.com/microsoft/cppwinrt/archive/2.0.250303.1.tar.gz", 16*MIB, "da75b7047f4615a3db582ed8c75ee327f228b05bb47750621593594d2d0459e1")
VENDOR_MEMBER_CAP = 32*MIB
VENDOR_COMPRESSED_CAP = 192*MIB
VENDOR_UNPACKED_CAP = 384*MIB


def fixed_partition(name):
    need(type(name) is str and name in PARTITIONS, "unknown fixed direct-media partition")
    for group, roles, cap in GIT_PARTITIONS:
        if group == name:
            pins = tuple(x for x in GIT if x.role in roles)
            need(tuple(x.role for x in pins) == roles and sum(x.byte_cap for x in pins) <= cap, "invalid fixed partition registry")
            return pins, cap
    raise ValueError("not a fixed Git partition")


def validate_inventory(pin, rows, sizes):
    """Validate actual prepare() inventory against frozen official metadata."""
    import fresh_ffbuild_source_stage as stage
    need(len(rows) == pin.blobs and len({r[0] for r in rows}) == len(rows), "direct Git row count differs")
    need(all(r[1] in ("100644", "100755") and r[2] in sizes for r in rows), "direct Git mode or size missing")
    need(set(sizes) == {r[2] for r in rows} and all(type(x) is int and x >= 0 for x in sizes.values()), "direct Git size table differs")
    need(stage.tree_hash(rows) == pin.tree, "direct Git tree differs")
    actual = sum(sizes[r[2]] for r in rows)
    need(0 < actual <= pin.byte_cap and (pin.observed_bytes is None or actual == pin.observed_bytes), "direct Git byte count differs")
    return actual


def prepare_git_partition(runner, name):
    """Future hosted acquisition seam; not a CLI and no invocation on import.

    The caller owns the existing bounded Runner, fresh scratch and output. This
    returns only verified prepared repositories and authentic same-fetch raw
    metadata. It does not materialize, upload or claim a complete source stage.
    """
    import fresh_ffbuild_source_stage as stage
    import fresh_libiconv_index as index
    pins, cap = fixed_partition(name)
    prepared = []
    total = 0
    for pin in pins:
        repo, reference, rows, sizes = stage.prepare(runner, pin.spec())
        count = validate_inventory(pin, rows, sizes)
        total += count
        need(total <= cap, "direct partition payload cap")
        body, shallow, _ = index.capture_metadata(runner, repo, pin.commit, pin.tree)
        # Reuse generic exact commit/shallow checks without borrowing the
        # libiconv-specific receipt name or claiming index reconstruction.
        original = index.commit_object(body, pin.commit, pin.tree)
        metadata = {"schema": "direct-media-git-metadata-v1", "role": pin.role,
                    "commit_object": original,
                    "shallow_boundary": index.shallow_identity(shallow, pin.commit, original["parents"], True),
                    "metadata_from_same_fetch": True, "index_reconstructed": False}
        prepared.append((pin, repo, reference, rows, sizes, body, shallow, metadata))
    return tuple(prepared)


def verify_small(role, raw):
    need(type(raw) is bytes, "exact material bytes required")
    for path, size, digest in SMALL:
        if role == path:
            need(len(raw) == size and sha(raw) == digest, "direct small material identity differs")
            return
    raise ValueError("unknown direct small material role")


def verify_archive(role, raw):
    """Digest-only gate; a following strict extractor must validate the tree."""
    need(type(raw) is bytes, "exact material bytes required")
    for name, _, size, digest in WRAP_ASSETS:
        if role == name:
            need(len(raw) == size and sha(raw) == digest, "MuJS exact release asset differs")
            return
    name, _, cap, digest = CPP_ARCHIVE
    need(role == name and 0 < len(raw) <= cap and sha(raw) == digest, "C++/WinRT exact archive differs")


def _crate_plan(packages):
    need(type(packages) is list and len(packages) == 264, "subrandr lock package count differs")
    rows = []
    identities = set()
    workspace = 0
    for p in packages:
        need(type(p) is dict and type(p.get("name")) is str and CRATE_NAME.fullmatch(p["name"]) and type(p.get("version")) is str and CRATE_VERSION.fullmatch(p["version"]), "subrandr package identity differs")
        key = (p["name"], p["version"])
        need(key not in identities, "duplicate subrandr package identity")
        identities.add(key)
        if "source" not in p:
            need("checksum" not in p, "workspace package checksum unexpected")
            workspace += 1
            continue
        need(p["source"] == REGISTRY and type(p.get("checksum")) is str and SHA256.fullmatch(p["checksum"]), "unapproved Cargo source or checksum")
        n, v = key
        rows.append({"name": n, "version": v, "sha256": p["checksum"],
                     "url": f"https://static.crates.io/crates/{n}/{n}-{v}.crate"})
    need(workspace == 9 and len(rows) == 255, "subrandr exact source counts differ")
    return sorted(rows, key=lambda x: (x["name"], x["version"]))


def material_plan(lock_raw):
    """Canonical forward plan bound to the exact committed Cargo.lock bytes."""
    verify_small("subrandr/Cargo.lock", lock_raw)
    lock = tomllib.loads(lock_raw.decode("utf-8"))
    need(type(lock.get("version")) is int and lock["version"] == 4, "subrandr lock schema differs")
    crates = _crate_plan(lock["package"])
    groups = []
    for name, _, _ in GIT_PARTITIONS:
        pins, cap = fixed_partition(name)
        groups.append({"name": name, "payload_cap": cap,
                       "sources": [dict(role=p.role, url=p.url, commit=p.commit, tree=p.tree, blob_count=p.blobs,
                                        observed_bytes=p.observed_bytes, byte_cap=p.byte_cap, authentic_git_metadata_required=True) for p in pins]})
    groups.append({"name": ARCHIVE_PARTITION, "payload_cap": CPP_ARCHIVE[2]+sum(x[2] for x in WRAP_ASSETS),
                   "wrapdb": dict(WRAPDB), "mujs": [dict(name=n, asset_id=i, bytes=s, sha256=h, url=f"https://github.com/mesonbuild/wrapdb/releases/download/{WRAPDB['tag']}/{n}") for n,i,s,h in WRAP_ASSETS],
                   "cppwinrt": dict(**CPPWINRT, name=CPP_ARCHIVE[0], url=CPP_ARCHIVE[1], byte_cap=CPP_ARCHIVE[2], sha256=CPP_ARCHIVE[3])})
    groups.append({"name": VENDOR_PARTITION, "registry": REGISTRY, "lock_sha256": sha(lock_raw),
                   "crate_count": 255, "workspace_count": 9, "git_dependencies": 0,
                   "per_crate_compressed_cap": VENDOR_MEMBER_CAP, "aggregate_compressed_cap": VENDOR_COMPRESSED_CAP,
                   "aggregate_unpacked_cap": VENDOR_UNPACKED_CAP, "crates": crates, "actual_vendor_acquired": False})
    return {"schema": PROFILE, "metadata_observation_sha256": METADATA_RECEIPT_SHA256,
            "observed_producer_revision": OBSERVED_PRODUCER,
            "producer_build_recipe_revision": PRODUCER_BUILD_RECIPE_REVISION, "partitions": groups,
            "required_small_material": [dict(role=p, bytes=n, sha256=h) for p,n,h in SMALL],
            "full_source_acquired": False, "complete_source_verified": False, "build_executed": False,
            "historical_correspondence_verified": False, "notice_policy_approved": False, "release_authorized": False}


def canonical_plan(lock_raw):
    return (json.dumps(material_plan(lock_raw), sort_keys=True, separators=(",", ":"), ensure_ascii=True)+"\n").encode("ascii")
