"""Linux child supervision for a single-purpose trusted owner, not containment."""
from contextlib import ExitStack, contextmanager
import ctypes
import hashlib
import os
import re
from pathlib import Path
import signal
import select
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
                table.setdefault(row["ppid"], {})[row["pid"]] = row
        except (FileNotFoundError, ProcessLookupError):
            continue
    return table


def children(pid):
    return set(census().get(pid, {}))


def exited_pidfd(fd):
    """No PID lookup or signal: only an already-held pidfd proves exit."""
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    rows = poll.poll(0)
    return (len(rows) == 1 and rows[0][0] == fd and
            bool(rows[0][1] & select.POLLIN) and
            not bool(rows[0][1] & ~(select.POLLIN | select.POLLHUP)))


# Linux v6.18 fs/proc/array.c task_state_array (finite TASK_REPORT states).
PROC_STAT_STATES = frozenset("RSDTtXZPI")


def exited_terminal_row(raw, expected, fd):
    """Only a real detached terminal row matching the earlier owned identity.

    Linux do_task_stat samples task state before lock_task_sighand: if
    reap removes the task's sighand, parent/group/session remain default
    0/-1/-1 even if the earlier state was R. A recognized state supplies
    syntax only, never liveness evidence. Exact PID/start and held readable
    pidfd independently establish which owned task exited.
    """
    left, sep, right = raw.rpartition(")")
    if not sep or "(" not in left:
        return False
    pid_text, _ = left.split("(", 1)
    fields = right.split()
    return (pid_text.strip() == str(expected["pid"]) and len(fields) == 50 and
            fields[0] in PROC_STAT_STATES and fields[1:4] == ["0", "-1", "-1"] and
            all(re.fullmatch(r"-?[0-9]+", value) for value in fields[1:]) and
            fields[19] == str(expected["start"]) and expected["start"] > 0 and
            exited_pidfd(fd))


def owner_refused(site, owner_class, held_fd=None, *, pidfd_role="NONE", sampled_inode="UNOBSERVED"):
    # Poll only an exact earlier census identity's already-held pidfd. No
    # extra PID lookup, signal, owner credit, or permission to skip the row.
    held_exit = "UNOBSERVED"
    if pidfd_role == "PRIOR_HELD":
        try:
            if held_fd is None:
                held_exit = "UNKNOWN"
            else:
                poll = select.poll()
                poll.register(held_fd, select.POLLIN)
                rows = poll.poll(0)
                if not rows:
                    held_exit = "NOT_READABLE"
                elif (len(rows) == 1 and rows[0][0] == held_fd and
                      rows[0][1] & select.POLLIN and
                      not rows[0][1] & ~(select.POLLIN | select.POLLHUP)):
                    held_exit = "READABLE"
                else:
                    held_exit = "UNKNOWN"
        except (OSError, ValueError, RuntimeError):
            held_exit = "UNKNOWN"
    return T.ProcOwnerRefused(site, owner_class, pidfd_role, held_exit, sampled_inode)


def first_seen_visible(root, pinned, uid):
    """Finite post-refusal path sample only; never proves PID/start or exit.

    The earlier census had no retained pidfd or directory inode. The
    lexical path may have vanished or now denote a different task. Do not
    open it, read its proc contents, bind a pidfd, or skip the refusal.
    """
    unknown = dict(presence="UNKNOWN", inode="UNOBSERVED", owner="UNOBSERVED")
    try:
        visible = root.stat()
        same = (visible.st_dev, visible.st_ino) == (pinned.st_dev, pinned.st_ino)
        owner = "EXPECTED" if visible.st_uid == uid else T.owner_class(visible.st_uid)
        return dict(presence="PRESENT", inode="SAME" if same else "DIFFERENT", owner=owner)
    except (FileNotFoundError, ProcessLookupError):
        return dict(unknown, presence="MISSING")
    except (OSError, ValueError, RuntimeError, AttributeError, TypeError):
        return unknown


def native_proc_record(pid, uid, expected, held_fd=None, *, pidfd_role="UNSPECIFIED"):
    """Read through a held proc directory; do not widen the normal parser.

    The census provides the previously valid exact PID/start. A temporary
    pidfd is bound before reading the pinned proc file where not already held.
    Return None only for the observed detached terminal shape. A missing task
    follows the existing FileNotFoundError/ProcessLookupError route instead.
    """
    T.need(expected["pid"] == pid and pid > 0, "PROC_PID")
    root = Path("/proc") / str(pid)
    with ExitStack() as stack:
        procfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, procfd)
        pinned = os.fstat(procfd)
        if pinned.st_uid != uid:
            refusal = owner_refused("PINNED_FSTAT", T.owner_class(pinned.st_uid), held_fd,
                                  pidfd_role=pidfd_role if held_fd is not None else "NONE")
            if held_fd is None:
                refusal.diagnostic["firstSeenVisible"] = first_seen_visible(root, pinned, uid)
            raise refusal
        if held_fd is None:
            held_fd = os.pidfd_open(pid)
            stack.callback(os.close, held_fd)
            pidfd_role = "NEWLY_BOUND"
        visible = root.stat()
        if visible.st_uid != uid:
            same = (visible.st_dev, visible.st_ino) == (pinned.st_dev, pinned.st_ino)
            raise owner_refused("VISIBLE_STAT", T.owner_class(visible.st_uid), held_fd,
                                pidfd_role=pidfd_role, sampled_inode="SAME" if same else "DIFFERENT")
        T.need((visible.st_dev, visible.st_ino) == (pinned.st_dev, pinned.st_ino), "PROC_PID")
        statfd = os.open("stat", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=procfd)
        with os.fdopen(statfd, "rb") as stream:
            raw = stream.read(16385)
        T.need(len(raw) <= 16384, "PROC_BOUND")
        raw = raw.decode("ascii")
        try:
            row = T.parse_proc_stat(raw)
        except T.Refused as error:
            if str(error) == "PROC_STAT" and exited_terminal_row(raw, expected, held_fd):
                return None
            raise
        T.need(row["pid"] == pid, "PROC_PID")
        return row


def sampled_limits(raw, fd, *, allow_exited_empty=False):
    """Nonempty partial/malformed rows always refuse, even if task exited."""
    if raw == "" and allow_exited_empty and exited_pidfd(fd):
        return False
    lines = raw.splitlines()
    for name, label in T.PROC_LIMIT_NAMES.items():
        rows = [line[len(label):].split()[:2] for line in lines
                if line.startswith(label + " ")]
        T.need(len(rows) == 1, "PROC_LIMIT_ROWS")
        pair = rows[0]
        T.need(len(pair) == 2 and all(v.isdecimal() and int(v) <= T.LIMITS[name]
                                     for v in pair), "CHILD_LIMIT")
    return True


class Scope:
    def __init__(self, source_report=None, *, allow_exited_empty_limits=False,
                 allow_exited_terminal_rows=False):
        self.uid, _ = T.nonroot_runner()
        self.root = os.getpid()
        self.live = {}
        self.history = hashlib.sha256()
        self.samples = self.peak = 0
        self.child = None
        self.journal = None
        self.cleanup_verified = False
        self.sample_phase = "NOT_RUN"
        self.exited_empty_limits = 0
        self.allow_exited_empty_limits = allow_exited_empty_limits
        self.exited_terminal_rows = 0
        T.need(not allow_exited_terminal_rows or source_report is None, "PROC_STAT")
        self.allow_exited_terminal_rows = allow_exited_terminal_rows
        self.source_report = source_report
        if source_report is not None:
            source_report.update(adoptedOrdinal=0, reaped=0, cleanupVerified=False)

    def primary(self):
        if self.source_report is None or self.child is None:
            return
        rc = self.child.poll()
        self.source_report.update(rootState="ALIVE" if rc is None else "EXITED",
            primary="PENDING" if rc is None else "OK" if rc == 0 else "SIGNAL" if rc < 0 else
                    {125: "REFUSED", 126: "EXEC", 127: "MISSING", 128: "FATAL_128"}.get(rc, "NONZERO"))

    def source_adoption(self, key, row, tracked):
        # Only the source shell may leave already-exited, same-group children.
        # Never wait for a live adoption to become acceptable.
        report = self.source_report
        self.primary()
        fd, original = self.live[key]
        same = row["sid"] == row["pgrp"] == self.child.pid
        status = os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        report.update(adoptedOrdinal=report["adoptedOrdinal"] + 1,
                      rootAtAdoption=report["rootState"], sampleOrdinal=min(self.samples + 1, 18001),
                      pidfdRole="TRACKED_DESCENDANT" if tracked else "FIRST_DIRECT",
                      session="SAME" if row["sid"] == self.child.pid else "OTHER",
                      group="SAME" if row["pgrp"] == self.child.pid else "OTHER",
                      adoptedState="LIVE" if status is None else "SIGNALLED" if status.si_code != os.CLD_EXITED
                                   else "NONZERO" if status.si_status else "EXITED")
        T.need(same and original["sid"] == original["pgrp"] == self.child.pid and
               status is not None and status.si_pid == row["pid"] and status.si_uid == self.uid and
               status.si_code == os.CLD_EXITED and
               (status.si_status == 0 or self.child.returncode not in (None, 0)), "ORPHAN")
        T.need(report["reaped"] < T.LIMITS["NPROC"], "CHILD_COUNT")
        T.need(os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG) == status, "OWNED_CLEANUP")
        report["reaped"] += 1
        del self.live[key]
        os.close(fd)

    def sample(self, check=True):
        stack, current = [self.root], set()
        if check: self.sample_phase = "PROC_CENSUS"
        table = census()
        while stack:
            parent = stack.pop()
            pids = table.get(parent, {})
            for pid in sorted(pids):
                fd = None
                try:
                    if check: self.sample_phase = "PROC_ROW"
                    # Native observation only, and never a direct child (primary
                    # or adopted orphan). Replays/source and cleanup stay strict.
                    native_terminal = check and self.allow_exited_terminal_rows and parent != self.root
                    if native_terminal:
                        prior = pids[pid]
                        prior_fd, _ = self.live.get((pid, prior["start"]), (None, None))
                        row = native_proc_record(pid, self.uid, prior, prior_fd,
                            pidfd_role="PRIOR_HELD" if prior_fd is not None else "NONE")
                        if row is None:
                            self.exited_terminal_rows += 1
                            continue
                    else:
                        row = T.proc_record(pid, self.uid)
                    if row["ppid"] != parent:
                        continue
                    key = (pid, row["start"])
                    if key in current:
                        continue
                    tracked = key in self.live
                    if not tracked:
                        if check: self.sample_phase = "PIDFD_BIND"
                        fd = os.pidfd_open(pid)
                        bound = (native_proc_record(pid, self.uid, row, fd, pidfd_role="NEWLY_BOUND") if native_terminal
                                 else T.proc_record(pid, self.uid))
                        if native_terminal and bound is None:
                            self.exited_terminal_rows += 1
                        if bound != row:
                            continue
                        self.live[key] = (fd, row)
                        fd = None
                    current.add(key)
                    T.need(not check or len(current) <= T.LIMITS["NPROC"], "CHILD_COUNT")
                    if check and self.source_report is not None and parent == self.root and pid != self.child.pid:
                        self.source_adoption(key, row, tracked)
                        continue
                    stack.append(pid)
                    raw = T.canonical_json(dict(sample=self.samples, **row))
                    if self.journal is not None and check:
                        self.sample_phase = "JOURNAL"
                        T.need(self.journal.tell() + len(raw) <= 64 * 1024**2, "PROCESS_LOG_BOUND")
                        self.journal.write(raw)
                        self.history.update(raw)
                    if check:
                        self.sample_phase = "GROUP"
                        T.need(row["ppid"] != self.root or pid == self.child.pid, "ORPHAN")
                        T.need(row["sid"] == self.live[key][1]["sid"] and
                               row["pgrp"] == self.live[key][1]["pgrp"], "GROUP_CHANGED")
                        if pid == self.child.pid:
                            T.need(row["sid"] == row["pgrp"] == pid, "ROOT_GROUP")
                        # Linked processes may have a tighter file size limit.
                        self.sample_phase = "STATUS"
                        status = T.status_fields(Path("/proc") / str(pid) / "status")
                        T.need(status["NoNewPrivs"].strip() == "1" and
                               int(status["CapEff"].strip(), 16) == 0, "CHILD_PRIVILEGE")
                        self.sample_phase = "LIMITS"
                        limits = T.proc_read(Path("/proc") / str(pid) / "limits")
                        # The exact process identity was bound to this pidfd
                        # before reading status/limits and passed group checks.
                        if not sampled_limits(limits, self.live[key][0],
                                              allow_exited_empty=self.allow_exited_empty_limits):
                            self.exited_empty_limits += 1
                except T.ProcOwnerRefused as error:
                    # Direct row stat has no held directory identity. Annotate only
                    # the already-known same census PID/start; strict refusal stays.
                    if check and error.diagnostic["site"] == "DIRECT_STAT":
                        prior_fd, _ = self.live.get((pid, pids[pid]["start"]), (None, None))
                        role = "NEWLY_BOUND" if fd is not None else "PRIOR_HELD" if prior_fd is not None else "NONE"
                        error.diagnostic = owner_refused("DIRECT_STAT", error.diagnostic["ownerClass"],
                            prior_fd, pidfd_role=role).diagnostic
                    raise
                except (FileNotFoundError, ProcessLookupError):
                    continue
                finally:
                    if fd is not None:
                        os.close(fd)
        if check: self.sample_phase = "PIDFD_RETIRE"
        for key in set(self.live) - current:
            fd, _ = self.live[key]
            try:
                signal.pidfd_send_signal(fd, 0)
            except ProcessLookupError:
                os.close(fd)
                del self.live[key]
        self.samples += 1
        self.peak = max(self.peak, len(self.live))
        if check: self.sample_phase = "COMPLETE"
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
def supervised(*, source_report=None, allow_exited_empty_limits=False,
               allow_exited_terminal_rows=False):
    # PR_GET_CHILD_SUBREAPER / PR_SET_CHILD_SUBREAPER. Do not take over
    # supervision in a shared interpreter with other children or threads.
    scope = Scope(source_report, allow_exited_empty_limits=allow_exited_empty_limits,
                  allow_exited_terminal_rows=allow_exited_terminal_rows)
    T.need(len(list(Path("/proc/self/task").iterdir())) == 1 and not children(scope.root),
           "DEDICATED_OWNER")
    libc, old = ctypes.CDLL(None, use_errno=True), ctypes.c_int()
    T.need(libc.prctl(37, ctypes.byref(old), 0, 0, 0) == 0 and
           libc.prctl(36, 1, 0, 0, 0) == 0, "SUBREAPER")
    try:
        yield scope
        T.need(scope.child is not None and scope.child.poll() is not None and
               scope.sample() == 0 and not children(scope.root), "SURVIVOR")
        scope.primary()
        scope.cleanup_verified = True
        if source_report is not None:
            source_report["cleanupVerified"] = True
    except BaseException:
        scope.primary()
        scope.cleanup()
        scope.cleanup_verified = True
        if source_report is not None:
            source_report["cleanupVerified"] = True
        raise
    finally:
        for fd, _ in scope.live.values():
            os.close(fd)
        T.need(libc.prctl(36, old.value, 0, 0, 0) == 0, "RESTORE_SUBREAPER")
