"""Bounded host resource evidence for the existing offline graph/image export.

The telemetry is not an abort threshold, result or release gate. It does not
change BuildKit output strategy or attribute a runner termination to OOM/disk.
Only fixed numerical fields are emitted; raw logs, paths and env stay private.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time

INTERVAL_SECONDS = 15
MAX_HEARTBEATS = 841  # 210-minute graph timeout / interval + one
JOIN_SECONDS = 1
MAX_COUNTER = (1 << 64) - 1
MAX_TEXT = 64 * 1024
MEM_KEYS = ("MemTotal", "MemAvailable", "SwapFree")
EVENT_KEYS = ("high", "max", "oom", "oom_kill", "oom_group_kill")


def read_small(path):
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_TEXT + 1)
        if len(raw) <= MAX_TEXT:
            return raw.decode("ascii")
    except (OSError, UnicodeError):
        pass
    return ""


def number(text):
    if not re.fullmatch(r"[0-9]{1,20}", text):
        return None
    value = int(text)
    return value if value <= MAX_COUNTER else None


def fields(raw, keys, *, memory=False):
    values = {key: None for key in keys}
    seen = set()
    for line in raw.splitlines():
        match = (re.fullmatch(r"([A-Za-z_]+):\s+([0-9]{1,20}) kB", line) if memory else
                 re.fullmatch(r"([a-z_]+) ([0-9]{1,20})", line))
        if match is None or match[1] not in values:
            continue
        key = match[1]
        value = number(match[2])
        if key in seen or value is None:
            values[key] = None
        else:
            values[key] = value * 1024 if memory and value <= MAX_COUNTER // 1024 else (None if memory else value)
        seen.add(key)
    return values


def disk(path):
    try:
        s = os.statvfs(path)
        values = (s.f_bavail * s.f_frsize, s.f_favail)
        if all(type(v) is int and 0 <= v <= MAX_COUNTER for v in values):
            return {"available_bytes": values[0], "available_inodes": values[1]}
    except (AttributeError, OSError):
        pass
    return {"available_bytes": None, "available_inodes": None}


def resources(scratch):
    # These are host / root-cgroup observations, not a per-build process budget.
    # Docker root is the conventional fixed location and may not be readable or
    # may be on a different mount from the actual daemon's storage.
    root = Path("/sys/fs/cgroup")
    return {"root_fs": disk(Path("/")), "scratch_fs": disk(scratch),
            "conventional_docker_fs": disk(Path("/var/lib/docker")),
            "host_memory_bytes": fields(read_small(Path("/proc/meminfo")), MEM_KEYS, memory=True),
            "root_cgroup_memory_current_bytes": number(read_small(root / "memory.current").strip()),
            "root_cgroup_memory_max_bytes": number(read_small(root / "memory.max").strip()),
            "root_cgroup_memory_events": fields(read_small(root / "memory.events"), EVENT_KEYS)}


def monitor(scratch, invoke):
    """Preserve the original checked command, timeout, stdio and exception.

    A daemon heartbeat emits the last known capacity even if the hosted runner
    terminates the main process without running finally. No extra process or
    Docker action is started, and no signal handler is replaced.
    """
    started = time.monotonic()
    finished = threading.Event()

    def emit(state, code=None):
        try:
            value = {"state": state, "elapsed_seconds": int(time.monotonic() - started),
                     "exit_code": code, **resources(scratch)}
            print("RF_WHOLE_GRAPH_RESOURCE " + json.dumps(value, sort_keys=True, separators=(",", ":")),
                  file=sys.stderr, flush=True)
        except Exception:
            # Best effort only: logging/sampling failures must not replace the
            # graph result, and raw exception details must not reach public CI.
            pass

    terminal = ["interrupted", None]

    def heartbeat():
        emit("start")
        for _ in range(MAX_HEARTBEATS):
            if finished.wait(INTERVAL_SECONDS):
                break
            emit("running")
        finished.wait()
        emit(*terminal)

    worker = threading.Thread(target=heartbeat, daemon=True, name="whole-graph-resource-observer")
    worker_started = False
    try:
        worker.start()
        worker_started = True
    except RuntimeError:
        pass  # host thread creation is not a build gate
    state = "interrupted"
    code = None
    try:
        result = invoke()
        state, code = "success", 0
        return result
    except subprocess.CalledProcessError as exc:
        state = "command_error"
        code = exc.returncode if type(exc.returncode) is int and -255 <= exc.returncode <= 255 else None
        raise
    except subprocess.TimeoutExpired:
        state = "timeout"
        raise
    finally:
        terminal[:] = [state, code]
        finished.set()
        if worker_started:
            # All sampling including the final sample is off the build path.
            # A hung kernel/filesystem or stderr cannot extend the command's
            # completion by more than this small bound. Omission is safer than
            # claiming a terminal resource sample which wasn't observed.
            worker.join(timeout=JOIN_SECONDS)
