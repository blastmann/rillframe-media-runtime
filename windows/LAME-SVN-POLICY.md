# LAME pinned SVN pristine and generated source companion

The exact public FFBuild recipe `scripts.d/50-libmp3lame.sh` (Git blob
`5b6cf7c9c5d618c19b9001a384e35de677cc5d45`) acquires LAME SVN revision
7175 at `https://svn.code.sf.net/p/lame/svn/trunk/lame@7175`, enters the
lame directory, then runs `autoreconf -i`. The original download command
SHA-256 is `0ad97d235b528b4ac125c3f8fbcc02e60b570111734e762687b4b5480e24a7fd`.
Neither command nor actual build tree is changed by the source policy;
the package lane inserts a bounded pristine witness immediately before
autoreconf at the exact checked command hash. The ordinary lane is unchanged.

The immutable previous SVN-only public proof (run 51901662027, exact head
fba7b6dd0ac3cabecc354b3ba5b97b03bec6fc6f) successfully retained one SVN
source projection. Original artifact 17893454459 ZIP digest
`8c111062c06fcfb6ed5909d06744e6346d6c9e2739012b26f7590d3a084b8a98`
and the LAME source TAR.GZ digest
`20b17c9c546fe69c03f7c33dc5c4f2e07caf871542f452204c231c874455128a`
were independently rechecked in memory; normalized TAR digest
`ae97ca43d9d832f04dc1dc61dc6454002549e5382d494542a255a62fe71087c8`.
That exact public export has 528 entries, 493 ordinary files totaling
12,576,805 bytes, and zero links. Its sorted canonical immutable inventory
is now `lame-svn-source-pins.json` SHA-256
`575395a6df9e581483e94ba16e156df9472e2314998151aaa7a3f5d2f2de2a18`.
Only per-file path, SHA, bytes and executable-bit metadata are retained
locally in this step, not a raw SVN archive.

Before autoreconf, local SVN info verifies URL, repository root, UUID
`981c7233-bbb0-e711-95a9-001517a2e1a4`, operative revision 7175 and
repository-relative path ^/trunk/lame. Local status must be clean, and
every ordinary acquired source file must exactly match the historical
pristine file inventory, SHA, size and executable bit. No new SVN install,
clone, auth cache, or network command is introduced. The small pre-witness
binds that verified pristine stage before the original autoreconf command.

After autoreconf, the witness requires the actual inherited TAR cwd to be
WORKDIR/lame, so source paths in the selected TAR remain relative to its
actual archive root. Changed ordinary non-generated tracked source fails
closed. The pristine source inventory contains already tracked generated
Autotools files (configure, Makefile.in, aux scripts, libtool macros).
The witness preserves actual same-acquisition changed or added generated
regular text bytes only for a finite set of known names derived from the
pinned configure.ac, Makefile.am and toolchain action; it records prior
pristine SHA (when tracked), actual SHA and actual bytes. Known temporary
autom4te cache and backup files and generated links are excluded; link
targets are never followed. Unknown untracked files remain unresolved and
unknown changes to tracked source are rejected.

The final witness has an explicit SVN schema/status, distinct from the Git
source policy. The consumer checks actual source-cache TAR byte/mode
equivalence, and excludes SVN admin only for the exact verified root
lame acquisition's .svn directory (no other stage's .svn is silently
accepted). No SVN admin or source outside selected paths is ever emitted.
The source package retains upstream COPYING, LICENSE and debian/copyright;
generated Autotools material's distribution review is still explicitly
pending, as are source correspondence and other release gates.

Tests use bounded simulated SVN XML and actual package TAR filtering, wrong
version/UUID/dirty pristine status, modified tracked source, unknown generated
files, unsafe binary generated output, unexpected cwd, and forged SVN metadata
witnesses. No native source build, GitHub Actions dispatch, new SVN installation,
raw upload or release is performed.
