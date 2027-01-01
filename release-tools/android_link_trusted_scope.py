"""Linux child supervision for a single-purpose trusted owner, not containment."""
from contextlib import contextmanager
import ctypes
import hashlib
import os
from pathlib import Path
import signal
import time

import android_link_trusted_process as T


def census():
    # /proc/<pid>/task/<tid>/children is optional on Linux. Enumerate the
    # bounded same-UID table once, then confirm each parent before pidfd_open.
    uid = os.getuid()
    table = {}
    count = 0
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        count += 1
        T.need(count <= T.MAX_PROC_ROWS, "PROC_COUNT")
        try:
            if entry.stat().st_uid == uid:
                row = T.proc_record(int(entry.name), uid)
                table.setdefault(row["ppid"], set()).add(row["pid"])
        except (FileNotFoundError, ProcessLookupError):
            continue
    return table


def children(pid):
    return census().get(pid, set())


class Scope:
    def __init__(self):
        self.uid, _ = T.nonroot_runner()
        self.root = os.getpid()
        self.live = {}
        self.history = hashlib.sha256()
        self.samples = self.peak = 0
        self.child = None
        self.journal = None

    def sample(self, check=True):
        stack, current = [self.root], set()
        table = census()
        while stack:
            parent = stack.pop()
            pids = table.get(parent, set())
            for pid in sorted(pids):
                fd = None
                try:
                    row = T.proc_record(pid, self.uid)
                    if row["ppid"] != parent:
                        continue
                    key = (pid, row["start"])
                    if key in current:
                        continue
                    if key not in self.live:
                        fd = os.pidfd_open(pid)
                        if T.proc_record(pid, self.uid) != row:
                            continue
                        self.live[key] = (fd, row)
                        fd = None
                    current.add(key)
                    stack.append(pid)
                    T.need(not check or len(current) <= T.LIMITS["NPROC"], "CHILD_COUNT")
                    raw = T.canonical_json(dict(sample=self.samples, **row))
                    if self.journal is not None and check:
                        T.need(self.journal.tell() + len(raw) <= 64 * 1024**2, "PROCESS_LOG_BOUND")
                        self.journal.write(raw)
                        self.history.update(raw)
                    if check:
                        T.need(row["ppid"] != self.root or pid == self.child.pid, "ORPHAN")
                        T.need(row["sid"] == self.live[key][1]["sid"] and
                               row["pgrp"] == self.live[key][1]["pgrp"], "GROUP_CHANGED")
                        if pid == self.child.pid:
                            T.need(row["sid"] == row["pgrp"] == pid, "ROOT_GROUP")
                        # Linked processes may have a tighter file size limit.
                        status = T.status_fields(Path("/proc") / str(pid) / "status")
                        T.need(status["NoNewPrivs"].strip() == "1" and
                               int(status["CapEff"].strip(), 16) == 0, "CHILD_PRIVILEGE")
                        limits = T.proc_read(Path("/proc") / str(pid) / "limits")
                        for name, label in T.PROC_LIMIT_NAMES.items():
                            pair = next(line[len(label):].split()[:2] for line in limits.splitlines()
                                        if line.startswith(label + " "))
                            T.need(len(pair) == 2 and all(v.isdecimal() and int(v) <= T.LIMITS[name]
                                                         for v in pair), "CHILD_LIMIT")
                except (FileNotFoundError, ProcessLookupError):
                    continue
                finally:
                    if fd is not None:
                        os.close(fd)
        for key in set(self.live) - current:
            fd, _ = self.live[key]
            try:
                signal.pidfd_send_signal(fd, 0)
            except ProcessLookupError:
                os.close(fd)
                del self.live[key]
        self.samples += 1
        self.peak = max(self.peak, len(self.live))
        return len(self.live)

    def cleanup(self):
        # Subreaper adoption covers orphaned children, including a separate
        # session. Only signal held pidfds from our own ancestry walk.
        end = time.monotonic() + 5
        while time.monotonic() < end:
            self.sample(check=False)
            for fd, _ in self.live.values():
                try:
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if self.child is not None:
                self.child.poll()
            for pid in children(self.root):
                if self.child is None or pid != self.child.pid:
                    try:
                        os.waitpid(pid, os.WNOHANG)
                    except ChildProcessError:
                        pass
            if not self.live and not children(self.root) and (self.child is None or self.child.poll() is not None):
                return
            time.sleep(.02)
        raise T.Refused("OWNED_CLEANUP")


@contextmanager
def supervised():
    # PR_GET_CHILD_SUBREAPER / PR_SET_CHILD_SUBREAPER. Do not take over
    # supervision in a shared interpreter with other children or threads.
    scope = Scope()
    T.need(len(list(Path("/proc/self/task").iterdir())) == 1 and not children(scope.root),
           "DEDICATED_OWNER")
    libc, old = ctypes.CDLL(None, use_errno=True), ctypes.c_int()
    T.need(libc.prctl(37, ctypes.byref(old), 0, 0, 0) == 0 and
           libc.prctl(36, 1, 0, 0, 0) == 0, "SUBREAPER")
    try:
        yield scope
        T.need(scope.child is not None and scope.child.poll() is not None and
               scope.sample() == 0 and not children(scope.root), "SURVIVOR")
    except BaseException:
        scope.cleanup()
        raise
    finally:
        for fd, _ in scope.live.values():
            os.close(fd)
        T.need(libc.prctl(36, old.value, 0, 0, 0) == 0, "RESTORE_SUBREAPER")
