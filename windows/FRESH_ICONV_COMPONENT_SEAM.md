# Fresh libiconv component guest seam (not enabled)
This source-only seam builds no release by itself. A separately reviewed
same-run host caller must authenticate the exact stage artifact with
fresh_ffbuild_source_consumer, materialize the stage once, and pass the
source manifest digest as the guest's only CLI argument. It must place the
exact staged.json, host-stage-verification.json, full-git-trees.json,
libiconv.commit-body, libiconv.shallow, and libiconv-commit-metadata.json
in a read-only /evidence bind. /runner is the read-only exact producer
checkout containing windows/; /stage is the read-only verified source tree.
It must independently validate the pinned linux/amd64 image config and
manifest, Docker inspect before execution (network none, no writable host
mounts, no credentials, capabilities dropped, nonroot, private ipc,
no-new-privileges, bounded memory/CPU/PIDs), with 512/64/32 MiB tmpfs for
/work, /tmp, /out. The guest validates mounts/network and all original staged
bytes again, then rehashes the complete copied iconv/gnulib tree.
The exact original autogen and target configure/make/install suffix run in
the guest only; generated path hashes, actual tool digests/flags, strict
ordinary AMD64 archive members, and raw/postprocess bytes are emitted.
No original historical generated or archive digest is required. The
bounded stdout USTAR contains seven exact members (component-guest.json,
generated-diff.json, bootstrap-log.json, raw/post-libiconv.a and
raw/post-libcharset.a), no source or Git object export. Future host must
strictly parse plain USTAR, reject duplicate/extra/trailing/special files,
validate all guest receipt fields/digests and separately rehash each
archive and stage after container completes. Do not upload evidence or
adopt output until this host caller/validator is implemented and reviewed.
No workflow or build is authorized by this patch; no actual guest test,
source closure, complete toolchain, link/notice/relink, release or integration
claim. The pinned toolchain environment still contains an existing prefix;
this component proof does not establish that all imported inputs derive
from current sources.
