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


def census(*, observed_row=None):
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
                if observed_row is not None:
                    observed_row(row)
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


# Optional native-only lease budget, not a process admission limit change.
# A failed early pin is discarded and the original strict sample still runs.
MAX_FIRST_SEEN_PINS = 32
FIRST_SEEN_BUDGET = .05
FIRST_SEEN_REAP = object()


def live_pidfd(fd):
    try:
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        return poll.poll(0) == []
    except (OSError, ValueError, RuntimeError):
        return False


class FirstSeenNative:
    def __init__(self, uid, row, procfd, pidfd, inode, parent_key, parent_fd, primary_key, primary_fd):
        self.uid, self.row, self.procfd, self.pidfd, self.inode = uid, dict(row), procfd, pidfd, inode
        self.parent_key, self.parent_fd = parent_key, parent_fd
        self.primary_key, self.primary_fd = primary_key, primary_fd

    def take_pidfd(self):
        T.need(self.pidfd is not None, "PROC_PAIR")
        fd, self.pidfd = self.pidfd, None
        return fd

    def close(self):
        try:
            if self.procfd is not None:
                fd, self.procfd = self.procfd, None
                os.close(fd)
        finally:
            if self.pidfd is not None:
                fd, self.pidfd = self.pidfd, None
                os.close(fd)


def pinned_stat_row(procfd):
    statfd = os.open("stat", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=procfd)
    try:
        stream = os.fdopen(statfd, "rb")
        statfd = None
        with stream:
            raw = stream.read(16385)
        T.need(len(raw) <= 16384, "PROC_BOUND")
        return T.parse_proc_stat(raw.decode("ascii"))
    finally:
        if statfd is not None:
            os.close(statfd)


def pin_first_seen_native(uid, row, parent_key, parent_fd, primary_key, primary_fd, deadline):
    """Try to bind one already-selected same-group child earlier in census.

    The parent and primary must be existing exact held live pidfds. No new
    PID lookup for an unrelated row; no skip credit if any binding fails.
    Read only through this selected child's same-owner proc directory.
    """
    procfd = pidfd = None
    try:
        def budget():
            T.need(time.monotonic() < deadline, "PROC_BOUND")
        def parents_live():
            budget()
            T.need(live_pidfd(parent_fd) and live_pidfd(primary_fd), "PROC_PAIR")
        T.need(type(uid) is int and uid > 0 and isinstance(row, dict) and
               type(row["pid"]) is int and row["pid"] > 0 and
               type(row["start"]) is int and row["start"] > 0 and
               row["pid"] not in (parent_key[0], primary_key[0]) and row["ppid"] == parent_key[0] and
               row["pgrp"] == row["sid"] == primary_key[0], "PROC_PAIR")
        parents_live()
        root = Path("/proc") / str(row["pid"])
        budget()
        procfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        pinned = os.fstat(procfd)
        inode = (pinned.st_dev, pinned.st_ino)
        def exact_visible():
            budget()
            x, visible = os.fstat(procfd), root.stat()
            T.need(x.st_uid == visible.st_uid == uid and
                   (x.st_dev, x.st_ino) == (visible.st_dev, visible.st_ino) == inode, "PROC_PAIR")
        T.need(pinned.st_uid == uid, "PROC_OWNER")
        exact_visible()
        T.need(pinned_stat_row(procfd) == row, "PROC_PAIR")
        exact_visible()
        parents_live()
        budget()
        pidfd = os.pidfd_open(row["pid"])
        exact_visible()
        T.need(pinned_stat_row(procfd) == row, "PROC_PAIR")
        exact_visible()
        T.need(live_pidfd(pidfd), "PROC_PAIR")
        parents_live()
        budget()
        lease = FirstSeenNative(uid, row, procfd, pidfd, inode, parent_key, parent_fd, primary_key, primary_fd)
        procfd = pidfd = None
        return lease
    except (OSError, T.Refused, ValueError, RuntimeError, AttributeError, TypeError, KeyError, IndexError):
        # No owner mismatch becomes a skip. The normal strict sampling path
        # observes this original census row again if the early pin fails.
        return None
    finally:
        try:
            if procfd is not None:
                os.close(procfd)
        finally:
            if pidfd is not None:
                os.close(pidfd)


def proven_first_seen_reap(root, pinned, lease, uid):
    """Only a fully bound original child can be retired without admission.

    The hosted qualification observed ROOT/SAME/MISSING after natural reap.
    Here that shape alone is insufficient: require the exact earlier held
    same-owner directory/pidfd identity and independently readable exit.
    """
    try:
        if (lease.uid != uid or pinned.st_uid != 0 or
                (pinned.st_dev, pinned.st_ino) != lease.inode or not exited_pidfd(lease.pidfd)):
            return False
        try:
            root.stat()
        except (FileNotFoundError, ProcessLookupError):
            again = os.fstat(lease.procfd)
            return (again.st_uid == 0 and (again.st_dev, again.st_ino) == lease.inode and
                    exited_pidfd(lease.pidfd))
        return False
    except (OSError, T.Refused, ValueError, RuntimeError, AttributeError, TypeError):
        # Failure of additional proof cannot become the surrounding sample's
        # ordinary missing-row route or obscure the original owner refusal.
        return False


def native_proc_record(pid, uid, expected, held_fd=None, *, pidfd_role="UNSPECIFIED", first_seen=None, permit_pinned_reap=False):
    """Read through a held proc directory; do not widen the normal parser.

    The census provides the previously valid exact PID/start. A temporary
    pidfd is bound before reading the pinned proc file where not already held.
    Return None only for the observed detached terminal shape. A missing task
    follows the existing FileNotFoundError/ProcessLookupError route instead.
    """
    T.need(expected["pid"] == pid and pid > 0, "PROC_PID")
    root = Path("/proc") / str(pid)
    with ExitStack() as stack:
        if first_seen is None:
            procfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            stack.callback(os.close, procfd)
        else:
            T.need(type(first_seen) is FirstSeenNative and first_seen.uid == uid and
                   first_seen.row == expected and first_seen.pidfd == held_fd and held_fd is not None and
                   pidfd_role == "PRIOR_HELD", "PROC_PAIR")
            procfd = first_seen.procfd
        pinned = os.fstat(procfd)
        if first_seen is not None:
            T.need((pinned.st_dev, pinned.st_ino) == first_seen.inode, "PROC_PID")
        if pinned.st_uid != uid:
            if (first_seen is not None and permit_pinned_reap is True and
                    proven_first_seen_reap(root, pinned, first_seen, uid)):
                return FIRST_SEEN_REAP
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
        if first_seen is not None:
            T.need(row == expected, "PROC_PID")
            again = os.fstat(procfd)
            T.need((again.st_dev, again.st_ino) == first_seen.inode, "PROC_PID")
            if again.st_uid != uid:
                if permit_pinned_reap is True and proven_first_seen_reap(root, again, first_seen, uid):
                    return FIRST_SEEN_REAP
                raise owner_refused("PINNED_FSTAT", T.owner_class(again.st_uid), held_fd,
                                    pidfd_role=pidfd_role)
            visible_again = root.stat()
            same = (visible_again.st_dev, visible_again.st_ino) == first_seen.inode
            if visible_again.st_uid != uid:
                raise owner_refused("VISIBLE_STAT", T.owner_class(visible_again.st_uid), held_fd,
                                    pidfd_role=pidfd_role, sampled_inode="SAME" if same else "DIFFERENT")
            T.need(same, "PROC_PID")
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
        self.exited_pinned_reaps = 0 # diagnostic-only; never a stat-sample or admission count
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

    def first_seen_callback(self, early, stack):
        # Only exact identities already tracked before this native census can
        # parent an early pin. Duplicate/recycled/unknown parent rows stay strict.
        primary = self.child.pid
        known = {}
        for key, (fd, row) in self.live.items():
            if key[0] in known:
                known[key[0]] = None
            elif (row["pid"], row["start"]) == key and row["pgrp"] == row["sid"] == primary:
                known[key[0]] = (key, fd, row)
            else:
                known[key[0]] = None
        primary_row = known.get(primary)
        if primary_row is None or primary_row[2]["ppid"] != self.root:
            return None
        primary_key, primary_fd, _ = primary_row
        deadline = time.monotonic() + FIRST_SEEN_BUDGET
        def observed(row):
            if len(early) >= MAX_FIRST_SEEN_PINS or time.monotonic() >= deadline:
                return
            key = (row["pid"], row["start"])
            parent = known.get(row["ppid"])
            if (parent is None or row["ppid"] == self.root or key in self.live or key in early or
                    row["pgrp"] != primary or row["sid"] != primary):
                return
            parent_key, parent_fd, _ = parent
            lease = pin_first_seen_native(self.uid, row, parent_key, parent_fd, primary_key, primary_fd, deadline)
            if lease is not None:
                stack.callback(lease.close)
                early[key] = lease
        return observed

    def active_early_lease(self, early, prior, current):
        lease = early.get((prior["pid"], prior["start"]))
        if lease is None or lease.row != prior or lease.pidfd is None:
            return None
        # Traversal must actually have confirmed the same parent and primary
        # in this census before the earlier lease can be used.
        for key, fd in ((lease.parent_key, lease.parent_fd), (lease.primary_key, lease.primary_fd)):
            known = self.live.get(key)
            if key not in current or known is None or known[0] != fd or not live_pidfd(fd):
                return None
        return lease

    def sample(self, check=True):
        if check and self.allow_exited_terminal_rows and getattr(self, "child", None) is not None and self.live:
            with ExitStack() as early_stack:
                return self._sample(check, early_stack)
        return self._sample(check)

    def _sample(self, check, early_stack=None):
        stack, current = [self.root], set()
        if check: self.sample_phase = "PROC_CENSUS"
        early = {}
        observed_row = self.first_seen_callback(early, early_stack) if early_stack is not None else None
        table = census(observed_row=observed_row) if observed_row is not None else census()
        while stack:
            parent = stack.pop()
            pids = table.get(parent, {})
            for pid in sorted(pids):
                fd = None
                lease = None
                try:
                    if check: self.sample_phase = "PROC_ROW"
                    # Native observation only, and never a direct child (primary
                    # or adopted orphan). Replays/source and cleanup stay strict.
                    native_terminal = check and self.allow_exited_terminal_rows and parent != self.root
                    if native_terminal:
                        prior = pids[pid]
                        prior_fd, _ = self.live.get((pid, prior["start"]), (None, None))
                        if prior_fd is None:
                            lease = self.active_early_lease(early, prior, current)
                        if lease is None:
                            row = native_proc_record(pid, self.uid, prior, prior_fd,
                                pidfd_role="PRIOR_HELD" if prior_fd is not None else "NONE")
                        else:
                            row = native_proc_record(pid, self.uid, prior, lease.pidfd, pidfd_role="PRIOR_HELD",
                                first_seen=lease, permit_pinned_reap=not table.get(pid))
                        if row is FIRST_SEEN_REAP:
                            self.exited_pinned_reaps += 1
                            continue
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
                        if lease is not None:
                            T.need(row == lease.row, "PROC_PAIR")
                            fd = lease.take_pidfd()
                            bound = row
                        else:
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
