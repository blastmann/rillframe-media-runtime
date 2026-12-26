# FriBidi-only hosted diagnosis (review only)

The actual leaf-A run 51944475260 verified its source stage, consumer and three
other leaf builds. FriBidi failed in `original_recipe` with the existing fixed
`bounded_command_failed` category and Docker CLI exit 1. The sanitized log does
not establish whether Meson setup, Ninja compile/install or the pkg-config edit
failed. The original checked recipe keeps its existing body and exact source
hash; this change does not infer a root cause, alter build flags, increase
capacity, change a source pin, or retry a failed recipe.

FriBidi's existing `bash -ex` invocation now records its actual exit status via
an EXIT trap preserving the original status. If and only if the recipe command
fails, a bounded local diagnostic projects the last recognized xtrace command
into one fixed step and the unique exit marker into a bounded status. A small
set of fixed error-pattern hints is observational, not a root-cause inference.
No path, arbitrary argument, environment, raw stdout/stderr or source text is
printed. The host accepts exactly a typed diagnostic for the fixed FriBidi
component and original-recipe failure, otherwise reports no detail; malformed
or duplicate detail records do not change the original phase/reason. All
existing guest process isolation, network-none, resource and scratch limits
remain intact. The other three recipe invocations are unchanged.

The existing proof-only manual caller has a separate `fribidi_diagnostic`
boolean, false by default, mutually exclusive with the existing full `leaf_a`
opt-in. A fresh first-attempt authorized request must still acquire the exact
same-run full leaf-A source profile and verify it. The diagnostic matrix runs
only FriBidi, with no candidate archive upload or aggregate job even on success.
The full four-component candidate mode is unchanged; its aggregate still
requires four exact same-run artifacts. After any repair, a new full matrix is
required for aggregate acceptance, not reuse of historical successful jobs.

Source-only tests cover failure-marker/step/hint classification, no raw-output
leakage, malformed/duplicate/other-component rejection, mutually exclusive
caller inputs and exact diagnostic matrix/aggregate/upload exclusion. A tiny
synthetic shell fixture observed status 0 and 7 round-trip through the EXIT
trap. Real FriBidi setup/build/release remain unverified until an independently
reviewed actual hosted run. No target build or release is authorized here.
