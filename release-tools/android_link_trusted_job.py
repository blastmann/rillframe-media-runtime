"""Single-job GPL observation owner. No upload, release, signing or raw export."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_link_trusted_capture as A
sys.path.pop(0)

D, Result, T, C, E = A.D, A.Result, A.T, A.C, A.E
need = E.need
CONTEXT = """GITHUB_RUN_ID GITHUB_SHA GITHUB_REPOSITORY GITHUB_EVENT_NAME GITHUB_REF
GITHUB_WORKFLOW_REF RF_RECIPE_SHA GITHUB_RUN_ATTEMPT GITHUB_JOB GITHUB_ACTIONS
RF_EXECUTOR RUNNER_OS RF_GPL_REVIEW RILLFRAME_CANDIDATE_VERSION
RILLFRAME_ANDROID_PROFILE RILLFRAME_ANDROID_EVIDENCE_PUBLISH RILLFRAME_RELEASE_VERSION
RILLFRAME_ANDROID_TRUSTED_EVIDENCE RILLFRAME_ANDROID_TRUSTED_PREFLIGHT
RILLFRAME_ANDROID_LINK_PREFLIGHT RILLFRAME_ANDROID_LINK_EVIDENCE""".split()


def response(raw, rc, intake="", pin=None):
    need(0 < len(raw) <= 2048, "VERIFIER_PROTOCOL")
    data = E.strict_json(raw)
    keys = {"schema", "stage", "reason", "externalCustodyVerified", "releaseAuthorized", "rightsVerified"}
    if data.get("reason") == Result.OBSERVED:
        E.exact(data, keys | Result.OBSERVATION_KEYS | {"candidateArtifactSha256", "normalizedVerified",
                                                       "sourceAttributionVerified", "evidenceSha256"})
        need(rc == 0 and intake == "" and data["stage"] == "COMPLETE" and
             data["schema"] == "android-gpl-same-job-v1" and data["candidateArtifactSha256"] is None and
             data["normalizedVerified"] is data["sourceAttributionVerified"] is
             data["externalCustodyVerified"] is data["releaseAuthorized"] is data["rightsVerified"] is False,
             "VERIFIER_PROTOCOL")
        fields = {k: data[k] for k in Result.OBSERVATION_KEYS}
        need(all(E.pin(v) for v in fields.values()) and fields["observationSha256"] == pin and
             fields["reviewRulesSha256"] == A.review_rules() and
             data["evidenceSha256"] == E.digest(E.canonical(fields)), "VERIFIER_PROTOCOL")
        return data["stage"], data["reason"], dict(fields, evidenceSha256=data["evidenceSha256"])
    hashes = set(data) - keys
    need(keys <= set(data) and hashes <= {"nativeSha256", "normalizedSha256"} and
         all(E.pin(data[k]) for k in hashes) and data["schema"] == "android-gpl-same-job-v1" and
         data["stage"] in Result.STAGES and data["reason"] in Result.REASONS and
         data["externalCustodyVerified"] is data["releaseAuthorized"] is data["rightsVerified"] is False,
         "VERIFIER_PROTOCOL")
    if rc == 0:
        need(E.pin(intake) and data["stage"] == "COMPLETE" and data["reason"] == "OK" and len(hashes) == 2, "VERIFIER_PROTOCOL")
    else:
        need(rc == 125 and data["reason"] != "OK" and data["stage"] != "COMPLETE" and
             "normalizedSha256" not in hashes and
             (not hashes or data["stage"] == "NORMALIZE"), "VERIFIER_PROTOCOL")
    return data["stage"], data["reason"], {k: data[k] for k in hashes}


def verifier(root, private, pin, context, intake):
    request = T.canonical_json(dict(private=str(private), pin=pin, env=context, intake=intake))
    need(len(request) <= 16384, "VERIFIER_PROTOCOL")
    script = Path(__file__).with_name("android_link_trusted_verify.py").resolve(strict=True)
    deadline = time.monotonic() + 2400
    with tempfile.TemporaryFile() as feed, tempfile.TemporaryFile() as output, A.supervised() as scope:
        feed.write(request)
        feed.seek(0)
        scope.child = child = subprocess.Popen([sys.executable, "-IB", str(script)], cwd=root,
            env=T.trusted_env(private / "home", private / "tmp"), stdin=feed, stdout=output,
            stderr=subprocess.DEVNULL, start_new_session=True, preexec_fn=T.child_limits)
        while child.poll() is None:
            need(time.monotonic() < deadline, "VERIFIER_TIMEOUT")
            need(os.fstat(output.fileno()).st_size <= 2048, "VERIFIER_PROTOCOL")
            scope.sample()
            time.sleep(.1)
        need(child.returncode in (0, 125), "VERIFIER_FAILED")
        output.seek(0)
        return response(output.read(2049), child.returncode, intake, pin["sha256"])


def approved_result(result, context, subject, mark):
    phase, code, verified = result
    if "nativeSha256" in verified:
        mark("ADMISSION")
        need(D.receipt(D.approve(context)) == D.receipt(subject), "ADMISSION_CHANGED")
    return phase, code, verified


def source_marker(root):
    # Last visible milestones only. Do not change build.sh (source cache key),
    # run Git, read child output or report names, paths or refs.
    work, build = root / "work", root / "out/build"
    if not (build / "recipe.txt").is_file():
        return ("PREPARE" if work.is_dir() else "START"), 0
    rows = A.F.M.SC.source_lock(root / "android/sources.lock")
    for ordinal, (name, _, url) in enumerate(rows, 1):
        if (build / f"source-evidence-{name}.json").is_file():
            if ordinal == 1 and not (build / "mpv-android-applied.patch").is_file():
                return "PATCH", ordinal
            continue
        src = work / name if ordinal <= 2 else work / "mpv-android/buildscripts/deps" / name
        if not src.is_dir():
            return ("RECIPE" if ordinal == 1 else "NEXT"), ordinal
        if not url.endswith(".git"):
            return "ARCHIVE", ordinal
        if (root / "out/sources" / (name + ".tar.gz")).is_file():
            return "ARCHIVE", ordinal
        git = src / ".git"
        for leaf, phase in (("index", "CHECKOUT"), ("FETCH_HEAD", "FETCH"), ("HEAD", "INIT")):
            if (git / leaf).is_file():
                return phase, ordinal
        return "DIRECTORY", ordinal
    return ("RECEIPT" if (build / "source-evidence.json").is_file() else "FINALIZE"), len(rows)


def sources(root, base, context, report):
    try:
        source_shell(root, base, context, report)
    finally:
        try:
            report["marker"], report["ordinal"] = source_marker(root)
        except (OSError, ValueError):
            report.update(marker="UNKNOWN", ordinal=0)


def source_shell(root, base, context, report):
    with tempfile.TemporaryDirectory(dir=base) as temp:
        tmp = Path(temp)
        # Short-lived checkouts need no background Git maintenance. Apply to
        # nested Git invocations too. No changes to runner or repository config.
        env = dict(T.trusted_env(tmp, tmp), **context, GIT_TERMINAL_PROMPT="0", RUNNER_TEMP=str(base),
                   GIT_CONFIG_COUNT="3", GIT_CONFIG_KEY_0="maintenance.auto", GIT_CONFIG_VALUE_0="false",
                   GIT_CONFIG_KEY_1="maintenance.autoDetach", GIT_CONFIG_VALUE_1="false",
                   GIT_CONFIG_KEY_2="gc.autoDetach", GIT_CONFIG_VALUE_2="false")
        deadline = time.monotonic() + 3600
        with A.supervised(source_report=report) as scope:
            scope.child = proc = subprocess.Popen(["/bin/bash", "android/build.sh", "--trusted-sources-only"],
                cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True, preexec_fn=T.child_limits)
            while proc.poll() is None:
                need(time.monotonic() < deadline, "TIMEOUT")
                scope.sample()
                time.sleep(.2)
        need(proc.returncode == 0 and (root / "out/build/source-evidence.json").is_file() and
             not (root / "out/android-runtime.zip").exists(), "SOURCE_FAILED")


def checkout(root, dest, revision):
    # A fresh local copy keeps source and raw outputs outside the Actions workspace.
    for args in (["clone", "--no-hardlinks", "--no-checkout", str(root), str(dest)],
                 ["-C", str(dest), "checkout", "--detach", revision]):
        subprocess.run(["/usr/bin/git", *args], env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent",
                       "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=120)


def main(args, env):
    stage = "REQUEST"
    hashes = {}
    def mark(value):
        nonlocal stage
        stage = value
    try:
        need(args in (["authorize"], ["collect"]), "REQUEST_REFUSED")
        subject = D.request(env)
        context = {k: env[k] for k in CONTEXT}
        T.nonroot_runner()
        mark("ADMISSION")
        D.approve(context, wait=args == ["authorize"])
        if args == ["authorize"]:
            Result.emit(stage, "OK", admissionSha256=T.sha(T.canonical_json(D.receipt(subject))))
            return 0
        root = C.canonical(Path.cwd())
        base = C.canonical(env["RUNNER_TEMP"])
        need(root == Path(__file__).resolve().parents[1] and not base.is_relative_to(root), "CHECKOUT")
        intake = env.get("RF_GPL_INTAKE", "")
        need(intake in ("", "live"), "INTAKE_PIN")
        os.umask(0o077)
        with tempfile.TemporaryDirectory(prefix="rf-trusted-native-", dir=base) as raw, \
             tempfile.TemporaryDirectory(prefix="rf-trusted-checkout-", dir=base) as copy:
            private, repo = Path(raw), Path(copy)
            mark("SOURCES")
            checkout(root, repo, subject["recipeRevision"])
            report = {}
            try:
                sources(repo, base, context, report)
            except Exception:
                hashes["sourceDiagnostic"] = report
                raise
            mark("ADMISSION")
            failure = {}
            try:
                pin = A.run_after_sources(repo, dict(context, RUNNER_TEMP=str(base),
                                                     ANDROID_HOME=env["ANDROID_HOME"]), private, mark, failure)
            except Exception:
                if failure:
                    hashes["nativeDiagnostic"] = failure
                raise
            mark("VERIFY")
            # The verifier runs even if optional independent review was absent.
            index = ""
            if intake == "live":
                Result.emit("CENSUS", "OK", observationSha256=pin["sha256"])
                try:
                    index = D.intake_pin(subject)
                except (ValueError, OSError, subprocess.SubprocessError) as error:
                    index = "missing" if str(error) == "INTAKE_MISSING" else "invalid"
            phase, code, verified = approved_result(
                verifier(repo, private, pin, context, index), context, subject, mark)
            mark("CLEANUP")
        mark(phase)
        hashes.update(verified)
    except Exception as error:
        code = Result.reason(error)
    Result.emit(stage, code, **hashes)
    return 0 if stage == "COMPLETE" and code in ("OK", Result.OBSERVED) else 125


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.environ))
