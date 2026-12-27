# Archived workflow recipes (not active Actions)

The 17 YAML files here are byte-identical historical workflow recipes from
main 1f9f7b9da895789198f1c2487ff9c88352e986d5. They are not runnable
Actions. Existing GitHub run histories and historical workflow IDs are preserved;
no cleanup deletes past run evidence. The active workflows are only
`.github/workflows/android.yml`, `.github/workflows/windows-whole-fresh-prefix.yml`
and `.github/workflows/promote-runtime.yml`.

The original pinned Windows `build.sh` is also preserved byte-for-byte here.
The offline adapter stages that exact historical recipe, rewrites only its
recipe-copy source paths to this archive, and retains the original
`build/build.sh` and `build/windows.yml` filenames and original bytes in the
consumer package. The root local build script references the same image recipe
at its new archived location. The historical unified Android recipe is retained
in candidate build evidence; the current standalone Android workflow is also
included, with the profile gate requiring exact fresh main identity for LGPL.
