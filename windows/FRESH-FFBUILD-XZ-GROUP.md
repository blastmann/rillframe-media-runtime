# Inert next source stage: base-xz (NOT_RUN)

The exact current source profile is additive, selected only by fixed internal
group `base-xz`. Existing default base/base-libpng profiles remain unchanged. Optional manual
proof requires stage_xz=true, build_xz=true, build_zlib=true, build_iconv=true,
capture_iconv_prefix=true; stage_libpng/build_libpng=false.
It stages zlib, libiconv/gnulib and xz from exact original official source
references. It neither builds nor reuses binaries.

XZ pinned recipe scripts.d/25-xz.sh at a205323295fe2ab7b3b7c459c73cd5b025fdce48
Git blob cb69ec02a722c822f1ac011a4b4d6eacacea203f, 831 bytes, SHA256
cefeb5a7d9525b4eec59a9648cc96939fe6bfa4648135b3ab53cb85b2c685245.
Official commit 59fe283691c0d18793e3aad43cdf45ea700a3972 Git tree
da12aa5e66365d669f31b9b545895733a6ee626d, nontruncated recursive official
tree metadata 575 entries, 7,453,762 blob bytes, no gitlinks or symlinks.
Existing strict fetch transport and digest verification unchanged; same-run
source stage must verify all actual objects before any future build.

Pinned src/liblzma/api/lzma/version.h blob
e5aef7b9fc5ff49113b01ead9600b7b2e0da220e declares 5.8.5 STABLE.
Exact original autogen.sh blob 231344d4de2c08ca08d9c02bf667dea3e97df04c
calls autopoint, libtoolize, aclocal, autoconf, autoheader, automake.
The pinned recipe passes --no-po4a --no-doxygen, sets native generated
tool context, then configure --prefix=/opt/ffbuild --disable-symbol-versions
--disable-shared --enable-static --with-pic --host=x86_64-w64-mingw32,
make and DESTDIR install. It explicitly depends on base + libiconv.
Do not invent missing gettext/autopoint tools; a fixed tool check must
fail closed if the pinned OCI image cannot execute the original recipe.

Canonical install prefix planned: lib/liblzma.a, include/lzma.h,
14 include/lzma/*.h headers (base,bcj,block,check,container,delta,filter,
hardware,index,index_hash,lzma12,stream_flags,version,vli),
and lib/pkgconfig/liblzma.pc. Exact source pkg-config template blob
5efb49455f728a4ecc721031d5b51b1ec80e449e declares License: 0BSD,
Cflags.private: -DLZMA_API_STATIC, Libs: -L${libdir} -llzma,
Libs.private: @PTHREAD_CFLAGS@ @LIBS@. A future validator needs exact
component-specific fields and actual substituted flags from builder
receipt, not broadening generic allowlists. Capture raw regular
development files before postprocess; no binaries/executables, .la or
unverified links. Verify original iconv and zlib authenticated same-run merged prefix
read-only before and after. The original xz recipe declares base+libiconv,
which is not evidence the XZ static archive actually links iconv members. No
artificial link forcing, target link proof or target executable run. All
link-related flags remain false.

Libxml2 original recipe also declares base + libiconv; pinned source
commit 83ef3a465137a5cbddd9a41a3f426ffb105d6510 tree
be449448cad73bc1abb609c1224bc0695efbc2f7, 4007 recursive metadata
entries, 20,129,768 blob bytes, no Gitlinks/symlinks. Recipe blob
c5fa6929880075e799e4c2cee5685213f32957d7 SHA256
dbd43da03db0e67a1a0a6e4d7a567af142693f305cb84a1dae09eb4cbf77a021.
Its exact configure.ac default enables iconv, disables zlib, no lzma
dependency option observed. It can be parallel after authenticated base
prefix without waiting for xz.

Both the incoming iconv guest receipt and XZ guest receipt require the exact
current kernel tmpfs/live allocation + quiescent logical scan monitor policy
and bounded observed counters, with continuous apparent-byte verification
explicitly false. No actual new source retrieval, target build, source/notice/relink closure,
release or runtime adoption is established by this extension.
