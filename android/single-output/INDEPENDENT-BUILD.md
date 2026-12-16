# Independent Android Film dependency candidate

This manual, artifact-only workflow uses the exact base Android archive and
pinned FFmpeg and mpv revisions in the manifest. Old v1 mode remains available
unchanged at its proven commit; the new build exports an additional native-only
prepare_with_verifier function. The legacy qualified_prepare export in this
build is a fail-closed stub. No structural source/archive or private app code
enters public CI. The base Android archive is fixed to run 49083525609 at Android source commit
196f40184b2c2686a1dc66fce9a8f0d62cb6ac01 and Actions artifact 16663772776.
Both outer and inner SHA-256 must match; arbitrary run IDs are not accepted.
The Actions artifact expires 2026-12-27 08:00:02 UTC. The public android-v0.1.0
Release archive has the same outer digest; the manual workflow fails rather
than silently switching its source if Actions artifact retention ends. Local
builders can verify and unwrap the same mirrored archive with unpack-base.py.
Privately, the host JNI adapter must bind its trusted native structural parser
to the new callback via a fixed function pointer, not via UI state, JavaScript
or IPC. The same owned sealed descriptor is used for structural parsing and
strict FFmpeg decoding; budget, dimensions, sample counts, bytes and SHA are
checked before creating a token. Caller rechecks current surface/source
generation and consumes the token via the existing start; stale/expired tokens
reject. A blocking callback is not preemptible and must never run on UI.
Validate both Android host targets, negative protected/HDR/unknown routing and
ordinary fallback before switching any app artifact. This candidate does not
change ordinary playback or authorize distribution. Review corresponding
sources/notices of the base runtime's entire linked dependency chain before release.

Local build: supply staging with android-runtime.zip plus clean exact Git
checkouts named mpv and ffmpeg, then set ANDROID_HOME and run
bash android/single-output/build-independent-qualified.sh STAGING NEW_OUTPUT.
