# Public Windows source projection batch 7

Eight exact public Git export projections partitioned by original source host/risk: A (libbluray, dav1d, libplacebo, original VideoLAN GitLab); B (fontconfig, FreeType, original freedesktop GitLab); C (Game Music Emu, UAVS3D); D (OpenMPT alone). Each independent partition must fully pass before its own temporary artifact is uploaded. Other partition names are NOT_RUN in that receipt. No single partition claims complete batch or distribution. OpenMPT repository metadata reports 237245 KiB repository size, not archive size; only its separate partition may attempt the unchanged limits. No mirror or redirect fallback.

GitHub exact commit API IDs matched pinned commit/tree. GitLab exact commit API returned matching commit but not tree. Original GitLab nonrecursive root listing at exact commit was HTTP 200, single page, X-Total exact, no next page, fewer than 100 entries. Independently validated distinct ASCII root names and path/name equality, canonical Git modes/types and 40-digit object IDs; reconstruct tree payload as mode (040000 encoded as 40000) + space + filename bytes + NUL + raw 20-byte ID, sort by raw name bytes with slash suffix for tree entries, prepend Git tree header and hash SHA-1. Runtime fetch still verifies commit and computed root tree, then fsck. Observed root metadata evidence:

| source | entries | payload bytes | response bytes | response SHA-256 | computed root tree |
|---|---:|---:|---:|---|---|
| libbluray | 14 | 506 | 1639 | 9d7b2febbe314823db0e2f7722d916f6e6a452bece62ff9d9a8117c94e0d5264 | 4e12ff28860ca1dfd434988efcf80561685e85ae |
| dav1d | 18 | 650 | 2109 | 65a52f2d5084f6f71d23b964b87d2d5147af28b9f55cb44d8a060a88dd7e91fd | e2f7bb5fa360c32ed83ec9d293121413667c1be2 |
| libplacebo | 20 | 731 | 2357 | 8594c2cbdfa2dccd30ba1f22748039c379fb4feac793aebc0c14b9ea7a05d23e | 0a9306978dbf04a696c49f00a3f9982c6565a8e8 |
| fontconfig | 50 | 1865 | 5985 | 3e93b5ec49d95ffb6a823de344a3718b24f5bc1aee47486ac13dcc2cad49c633 | c96ecc5b31a86869655d2dc8c8107402951c64d2 |
| freetype | 27 | 996 | 3197 | 524b70cf9f86652d791c7a4f1a48ef5f1369c63e176e3533282523a82db9779c | d80131f287aec07c74ef02ffa284fde58625c8cd |

The proof reuses exact HTTPS fetch, no credentials, redirect disabled, Git fsck, file/tar/member checks and bounded notice inventory. No source executed, installed, built, relinked, or published. The hosted job uses stock Git only and an independent owned scratch and output directory per partition. Limits unchanged: 14-minute source proof deadline per partition, four minutes per command, 25-minute job, 384 MiB per child-written file or uncompressed tar, 60,000 members, 192 MiB total artifact per partition, 1 GiB sampled scratch/output (not hard quota), bounded metadata and logs; success-only upload, three-day retention.

Git archive can omit or transform files. Nested source, patches, generated materials and other direct inputs remain outside this batch; historical binary correspondence, source completeness, notice completeness, relink and release flags all false. No actual source acquisition before the hosted proof.
