# Fresh iconv development-prefix proof (NOT_RUN)

The direct source and target recipe are unchanged from the already observed
fresh libiconv/libcharset component. Opt-in manual caller inputs:
`build_iconv=true`, `capture_iconv_prefix=true`; existing default false.
The distinct guest profile masks the original image /opt/ffbuild with an
empty read-only bind, disables outside pkg-config discovery, and verifies
the mask before and after the original recipe/postprocessing. All existing
digest, source, index, native-tool, isolated guest, and raw/post receipt gates
remain required. No install, network or toolchain source claim.

Pinned source commit 71d2eed23e94264abb1fff81a2caedff0a6ce170,
tree 74970974c10efbc151f418a920baac6603e05db3. Exact Git tree metadata
and individually addressed blobs from the existing public metadata mirror
confirm source configure.ac a2f41024c15e2d7ed46286600ad42064731b8294
(1.19.1) and libcharset/configure.ac b4cdb0bfa5e744d15a02aaf3ca97356d8eb70395
(1.5), root Makefile.in 32d9f07018c427a725b381815fc8b61958674155
installs iconv.h; libcharset/Makefile.in 85b76f33ebd8458db0dbc401bfdad398ac74b277
installs libcharset.h and localcharset.h. No upstream pkg-config template or
install target was found; no synthetic .pc or .la is accepted into the prefix.
The source transport remains the original pinned canonical GNU Savannah
route; metadata mirror is not a build source.

The exact development prefix requires **three headers and two raw .a files**.
The guest captures it immediately before strip/ranlib; host revalidation
compares both archive bytes independently against raw exported files, checks
mask identity and deterministic bounded USTAR, and retains all prior candidate
materials. Postprocess archives are separate observations; raw digest equality
does not assert postprocess semantic equivalence or adoption. No target
execution, downstream link, complete source/toolchain/runtime closure, legal
or release claim.

Next: original pinned xz recipe scripts.d/25-xz.sh
(cb69ec02a722c822f1ac011a4b4d6eacacea203f, SHA256
cefeb5a7d9525b4eec59a9648cc96939fe6bfa4648135b3ab53cb85b2c685245),
source https://github.com/tukaani-project/xz.git commit
59fe283691c0d18793e3aad43cdf45ea700a3972 tree
da12aa5e66365d669f31b9b545895733a6ee626d. Exact autogen.sh Git blob
231344d4de2c08ca08d9c02bf667dea3e97df04c requires autopoint,
libtoolize, aclocal, autoconf, autoheader and automake; po4a skipped by pinned
original flags. Actual installed liblzma.a, include/lzma.h + lzma/*.h,
lib/pkgconfig/liblzma.pc; version template must be independently inspected.
Original upstream libxml2 recipe scripts.d/25-libxml2.sh
(c5fa6929880075e799e4c2cee5685213f32957d7, SHA256
dbd43da03db0e67a1a0a6e4d7a567af142693f305cb84a1dae09eb4cbf77a021),
source https://github.com/GNOME/libxml2.git commit
83ef3a465137a5cbddd9a41a3f426ffb105d6510 tree
be449448cad73bc1abb609c1224bc0695efbc2f7. Both recipes explicitly declare
base + libiconv dependencies. Only newly authenticated same-run base prefix
(zlib + iconv; no opaque fallback) may be used by future fixed profiles.
Original xz and libxml2 actual downstream proofs remain NOT_RUN.
