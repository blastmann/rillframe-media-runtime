# Forward same-run development-prefix handoff (prototype, not wired)

Current zlib raw output and libiconv/libcharset raw/post observations produce
archives, not headers/pkg-config install trees. They do not prove the
/opt/ffbuild inside the pinned image was replaced. The proposed disjoint
prototype exports **raw development inputs only** using fixed profile,
same-run source identity and archive SHA from actual component receipt.
Headers, archives and selected .pc are exact path/mode/size/hash; no
executables, symlinks, hardlinks, docs or generated Git metadata. Extra
development paths fail closed; profiles are proposed, not actual installed
inventories. Capture prior to iconv postprocess and compare raw archives
against the accepted same-run bytes. Postprocess observations never
authorize dependency adoption. Runtime/packaging data and notices are
separate gates, not covered by a development prefix.

Integration order (later explicit reviewed CI changes):
1. Add one bounded deterministic prefix.tar to each fixed guest output set;
   record the exact prefix bundle hash and independently parse the artifact
   in the host. First actual zlib/iconv prefix scan must confirm expected
   paths (if missed/extra, capture only typed safe failure, amend exact
   profile from actual reviewed evidence; never broaden to glob inclusion).
2. Reuse same-run artifact metadata and signed redirect intake. Consumer
   binds exact two component artifact IDs/ZIP digests, official run/head/
   ref/version/attempt and exact upstream source artifact ID/digest/manifest.
   Parse canonical prefix USTAR, compare raw archive digests against verified
   receipt and require all same-stage identity. Materialize merged base into
   owned root, then rehash exact file and directory inventory.
3. Add one trusted dependent-component host profile, not an arbitrary
   mount option: same existing pinned image/limits/boundary, explicit extra
   RO rprivate bind of this merged root to /opt/ffbuild, both host inspect
   and guest mount table confirm it masks the opaque image prefix. Guest
   rehashes prefix before/after; target DESTDIR remains separate private
   /work/install. No writable host mount. Set PKG_CONFIG_LIBDIR to
   /opt/ffbuild/lib/pkgconfig and empty PKG_CONFIG_PATH; preserve audited
   toolchain flags, inspect compiler/link/dependency evidence for any
   unexpected external path. Toolchain sysroot/image remain separate
   prerequisites. No complete source/link claim from masking alone.
4. Initial dependent group: libpng18 (zlib), libxml2 + xz/liblzma (iconv).
   Upstream FFBuild recipe revision a205323295fe2ab7b3b7c459c73cd5b025fdce48:
   scripts.d/25-libpng.sh SHA256 7535392dee42f8f6fa68031a349598681a8277c34c93f85772bee5ad44f7d5b9, source glennrp/libpng cd08bc1a156bbea2a981977936c7405d985a06f6;
   scripts.d/25-libxml2.sh dbd43da03db0e67a1a0a6e4d7a567af142693f305cb84a1dae09eb4cbf77a021, GNOME/libxml2 83ef3a465137a5cbddd9a41a3f426ffb105d6510;
   scripts.d/25-xz.sh cefeb5a7d9525b4eec59a9648cc96939fe6bfa4648135b3ab53cb85b2c685245, tukaani-project/xz 59fe283691c0d18793e3aad43cdf45ea700a3972.
   Exact trees and required build-time generated inputs must be reverified
   in a fresh same-run group, no old artifact dependency. For OpenSSL
   (also zlib-dependent), use exact peeled c8bd5a57108599ac650bbae77fcabe3109dab2e8
   and recursively assemble approved submodule sources; don't pretend the
   earlier separate projections establish assembled source.
5. Then group by dependency/order: OpenSSL plus brotli/zstd/nghttp2/nghttp3
   -> ngtcp2 -> curl/ssh/srt; libxml2/iconv + fontconfig + freetype bootstrap
   -> harfbuzz -> final freetype -> libass (fribidi/libunibreak). libogg ->
   vorbis/theora/openmpt; independent low-risk leaf components can share a
   staged group. Use per-group bounded immutable source + prefix inputs,
   exact recipe pins and separate install receipts. No duplicate generic
   build scripts accepting arbitrary caller code.
6. Final FFmpeg+mpv link must consume only validated new prefixes and
   explicit toolchain/system inputs, with actual input path/digest audit.
   Build runtime and separate source/notice/relink materials, not just
   archive projection. Existing linked runtime continues to be candidate
   only until clean-machine runtime gates and release review.

No active workflow modifications or real source/build/dispatch in this
prototype. Side-by-side source receipt/host proof only. Actual synthetic Linux
owned-directory capture/materialize/rehash tests passed; real install
profile capture and RO mount are NOT_RUN.

## First zlib-only wiring (pending actual hosted proof)
The next zlib component job uses fixed zlib_prefix profile with one additional
RO rprivate bind of an owned empty root at /opt/ffbuild, exact guest mount
ID/empty witness before and after original recipe, fixed pkg-config scope,
and two extra bounded output files: development-prefix.tar and
prefix-mask.json. Host independently parses the prefix and raw archive
identity; source-stage receipt/RO proof and exact existing output checks
remain. Historical zlib and iconv boundary profiles remain distinct. The
actual installed zlib path inventory, masked build and all downstream
link proof are still NOT_RUN until actual hosted acceptance.
