# Source acquisition exceptions (AMF, libiconv/gnulib)

These two pinned FFBuild download recipes remove Git metadata before the existing
public-source observer runs. The actual build inputs need not change: capture the
verified Git tracked members immediately before the existing removal, then verify
the retained acquisition paths again afterward.

## Integration in the observed package lane (implemented)

- Mounts `windows/special_source_policy.py` read-only beside the existing
  `/public_source_policy.py` and `/public-source-origin-pins.json` in
  `fresh_whole_prefix.acquisition_script`. Includes the helper in the existing
  HEAD-check and producer source companion file sets.
- Preserves the original STG and DLHASH (including the upstream bash
  here-string newline). Immediately before `eval`, in the generated script
  and only in the explicit public-package path, instruments the original STG.
  The evaluation line in the *generated* shell script becomes:

      STG="$(python3 -B /special_source_policy.py instrument "$DLNAME" "$DLHASH" "$STG")"
      eval "set -e; $STG"

  In the outer unquoted heredoc escape each dollar sign exactly once, as for
  the existing `eval` line. Unrelated stages are returned unchanged. The two
  special stages are hash-checked against the historical explicit-origin
  candidates before an exact one-occurrence insertion ahead of the original
  removal command. A per-stage canonical witness is written exclusively
  under the owned /dldir cache; the acquisition tree itself is unchanged.
- At the existing post-download `source_observation` public-policy dispatch:

      import special_source_policy as special
      if name in special.SPECIAL:
          selected = special.final_witness(root, name, dh, repos, pins,
              special.read_snapshot(Path("/dldir")/special.snapshot_name(name, dh)),
              archive_cwd=Path.cwd())
      else:
          selected = policy.witness(root, name, dh, repos, pins, rust=rust)

  The selected rows and status are compatible with the existing source
  companion filter. Keep its final original TAR-vs-selected-byte verification
  unchanged.

## Exact source pins

The acquisition command identities come from the repository's existing
`public-source-origin-pins.json` and pinned upstream FFmpeg-Builds commit
`a205323295fe2ab7b3b7c459c73cd5b025fdce48`. The libiconv outer Git commit
`71d2eed23e94264abb1fff81a2caedff0a6ce170` is read directly from that
`scripts.d/20-libiconv.sh`. The commit's observed raw object is SHA-1 checked
and binds its tree; the outer repository identity must also match the normal
post-download metadata observation. The gnulib child commit/tree is
`8682727b796eb810e023bcdbe9a92f3ae6089952` /
`a1939b311e2c67b58ec9259248ad777c3fc05ef1`, with child paths verified under
`iconv/gnulib/` and then remapped relative to the actual TAR cwd `iconv/`.
The witness rejects any unexpected inherited cwd; AMF stays at WORKDIR. AMF commit/tree is
`57ee0cfb0e1a08d9041f77435653794c1b012be0` /
`4161712c0c5059665d668ba6983e2367ec0edf1a`; only the exact recipe-removed
Thirdparty subtree is omitted intentionally.

Public Git tree API inspection on 2026-12-27 confirmed both responses are not
truncated: AMF 14,898 blobs total, 578 outside Thirdparty (15,916,208 bytes);
gnulib 12,614 blobs (57,134,001 bytes). Neither tree has Gitlinks. The actual
producer must still verify each retained blob and the original source-cache TAR;
these API counts are planning evidence, not a completed CI job.

The helper never selects Git administration, untracked files, sensitive names,
unreviewed nested archive contents, changed bytes, or unknown Gitlink members.
It preserves the existing false rights, corresponding-source and public-origin
review flags. An intentional AMF recipe-pruned path is not a missing retained
build input; any other exclusion remains incomplete. The release gates are not
weakened and no publishing, storage, encryption or build execution is involved.

LAME SVN pristine/Autotools artifacts, glib proxy-libintl wrapped sources and
Opus models/Autotools remain explicit unresolved strategies here. A generated
or downloaded file needs its own exact independently verified origin/binding;
presence in the acquisition tree does not make it admissible.
