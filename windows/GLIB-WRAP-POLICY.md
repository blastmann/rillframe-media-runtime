# GLib pinned proxy-libintl source companion

The FFBuild pinned GLib recipe downloads a Meson wrap after its ordinary Git
checkout and recursive gvdb submodule. Git and gvdb are handled by the
recursive Git policy. The additional Meson archive must be treated separately.

`glib_wrap_policy.verify` checks the actual local acquisition's tracked
`subprojects/proxy-libintl.wrap` Git blob
`d716aab5a1385203004e2343c8b4b2932acc6cc5`, the original package cache
`subprojects/packagecache/proxy-libintl-0.5.tar.gz` SHA-256
`f7a1cbd7579baaf575c66f9d99fb6295e9b0684a28b095967cfda17857595303`, and
each extracted member under `subprojects/proxy-libintl-0.5`. Both pins are
from the existing explicit-origin candidates. Exactly five regular members
are admitted: COPYING, README.md, libintl.c, libintl.h and meson.build.
The original nested archive is not selected because every one of its actual
source members is independently selected and verified. No other archive, link,
temporary or generated material is admitted.

The pinned public URL's bytes were checked locally on 2026-12-27, 13,056
compressed bytes, 39,244 extracted source bytes across the five selected
files, and the exact tracked wrap blob. This does not establish a current
whole-runtime CI acquisition or license/release approval.

Producer dispatch after the recursive Git policy is available:

    import glib_wrap_policy as wrap
    selected = wrap.combine(
        policy.recursive_witness(root, name, dh, repos,
            pins["recursive_git"][name], rust=rust),
        wrap.verify(root, pins["explicit_origin_candidates"][name]))

Apply only to stage 10-glib; mount this helper read-only with the existing
public-policy modules, check it against HEAD and include it in the producer
source companion. The original package-cache TAR remains local, while the
existing filtered source TAR checks retained file identities again. No
permission or distribution gate changes.
