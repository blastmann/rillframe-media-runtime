"""Read-only external approval for one trusted public GPL observation."""
import re
import subprocess
import time

import android_link_trusted_owner as U

need = U.need
URL = "https://github.com/blastmann/rillframe-media-runtime.git"
MAIN = "refs/heads/main"


def request(env):
    run = env.get("GITHUB_RUN_ID", "")
    need(re.fullmatch("[1-9][0-9]{0,18}", run), "RUN_ID")
    subject = dict(runId=int(run), recipeRevision=env.get("GITHUB_SHA", ""),
                   candidateVersion=env.get("RILLFRAME_CANDIDATE_VERSION", ""))
    U.request(env, subject)
    need(env.get("GITHUB_ACTIONS") == "true" and env.get("RF_EXECUTOR") == "github-hosted"
         and env.get("RUNNER_OS") == "Linux" and env.get("RF_RECIPE_SHA") == subject["recipeRevision"]
         and env.get("GITHUB_JOB") == "build", "RUNNER")
    need(tuple(map(int, subject["candidateVersion"].split("."))) > (0, 2, 0), "NEW_VERSION")
    need(env.get("RF_GPL_REVIEW") == subject["recipeRevision"] + ":" + subject["candidateVersion"],
         "REVIEW_SCOPE")
    return subject


def approval_ref(subject):
    return f"refs/heads/rf-review/gpl/{subject['candidateVersion']}/{subject['runId']}-1"


def lookup(ref):
    # No checkout credentials, GitHub token, inherited Git configuration or helper.
    return subprocess.check_output(
        ["/usr/bin/git", "-c", "credential.helper=", "ls-remote", "--refs", URL, MAIN, ref],
        env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
             "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"},
        cwd="/", stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20).decode("ascii").splitlines()


def approve(env, *, wait=False):
    subject = request(env)
    ref = approval_ref(subject)
    head = subject["recipeRevision"]
    need(subprocess.check_output(["git", "rev-parse", "HEAD"], stderr=subprocess.DEVNULL,
                                 text=True, timeout=10).strip() == head, "CHECKOUT")
    deadline = time.monotonic() + (600 if wait else 0)
    while True:
        rows = lookup(ref)
        need(head + "\t" + MAIN in rows, "MAIN_MOVED")
        if sorted(rows) == sorted([head + "\t" + MAIN, head + "\t" + ref]):
            return subject
        need(len(rows) == 1 and time.monotonic() < deadline, "RUN_UNAPPROVED")
        time.sleep(15)


def receipt(subject):
    return dict(schema="android-reviewed-gpl-run-v1", runId=subject["runId"],
                recipeRevision=subject["recipeRevision"], candidateVersion=subject["candidateVersion"],
                ref=approval_ref(subject), attempt=1, publish=False)


def intake_pin(subject):
    """Optional out-of-band review, after observation bytes actually exist.

    A separate protected ref binds the reviewer index hash for this run.
    The files themselves must already be provisioned by an approved private
    channel. This workflow does not transfer them or grant storage access.
    """
    prefix = f"refs/heads/rf-intake/gpl/{subject['candidateVersion']}/{subject['runId']}-1/"
    head = subject["recipeRevision"]
    deadline = time.monotonic() + 600
    while True:
        rows = lookup(prefix + "*")
        need(head + "\t" + MAIN in rows, "MAIN_MOVED")
        if len(rows) == 2:
            row = next(r for r in rows if r != head + "\t" + MAIN)
            stem = head + "\t" + prefix
            need(row.startswith(stem) and re.fullmatch("[0-9a-f]{64}", row[len(stem):]), "INTAKE_PIN")
            return row[len(stem):]
        need(len(rows) == 1 and time.monotonic() < deadline, "INTAKE_MISSING")
        time.sleep(15)
