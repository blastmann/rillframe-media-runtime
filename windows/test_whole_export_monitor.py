import contextlib
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import whole_export_monitor as monitor


class ExportMonitorTests(unittest.TestCase):
    def test_memory_and_events_are_bounded_and_fixed(self):
        raw = "MemTotal: 123 kB\nMemAvailable: 456 kB\nSwapFree: 99999999999999999999 kB\nPrivate: 123 kB\n"
        self.assertEqual(monitor.fields(raw, monitor.MEM_KEYS, memory=True),
                         {"MemTotal": 123 * 1024, "MemAvailable": 456 * 1024, "SwapFree": None})
        raw = "oom 1\noom 2\noom_kill 3\nmax 18446744073709551616\nprivate 9\n"
        self.assertEqual(monitor.fields(raw, monitor.EVENT_KEYS),
                         {"high": None, "max": None, "oom": None, "oom_kill": 3, "oom_group_kill": None})
        self.assertIsNone(monitor.number("max"))
        self.assertIsNone(monitor.number("../../not-a-number"))

    def test_unavailable_paths_are_null(self):
        with patch.object(monitor.os, "statvfs", create=True, side_effect=PermissionError):
            self.assertEqual(monitor.disk(Path("private")), {"available_bytes": None, "available_inodes": None})
        with patch.object(Path, "open", side_effect=PermissionError):
            data = monitor.resources(Path("private"))
        self.assertEqual(data["host_memory_bytes"], {k: None for k in monitor.MEM_KEYS})
        self.assertIsNone(data["root_cgroup_memory_current_bytes"])

    def capture(self, fn):
        out = io.StringIO()
        result = None
        failure = None
        with patch.object(monitor, "resources", return_value={"fixed_counter": 7}), contextlib.redirect_stderr(out):
            try:
                result = monitor.monitor(Path("never logged"), fn)
            except BaseException as exc:
                failure = exc
        prefix = "RF_WHOLE_GRAPH_RESOURCE "
        lines = out.getvalue().splitlines()
        self.assertTrue(all(line.startswith(prefix) for line in lines))
        self.assertNotIn("never logged", out.getvalue())
        return result, failure, [json.loads(line[len(prefix):]) for line in lines]

    def test_original_success_and_failure_are_preserved(self):
        sentinel = object()
        result, failure, rows = self.capture(lambda: sentinel)
        self.assertIs(result, sentinel)
        self.assertIsNone(failure)
        self.assertEqual([r["state"] for r in rows], ["start", "success"])
        self.assertEqual(rows[-1]["exit_code"], 0)
        for exception, state, code in ((subprocess.CalledProcessError(143, ["private command"]), "command_error", 143),
                                       (subprocess.TimeoutExpired(["private command"], 9), "timeout", None),
                                       (KeyboardInterrupt(), "interrupted", None)):
            def fail():
                raise exception
            result, failure, rows = self.capture(fail)
            self.assertIsNone(result)
            self.assertIs(failure, exception)
            self.assertEqual([r["state"] for r in rows], ["start", state])
            self.assertEqual(rows[-1]["exit_code"], code)

    def test_sampling_or_logging_failure_does_not_replace_command_result(self):
        sentinel = object()
        failure = subprocess.CalledProcessError(143, ["private command"])
        def fail():
            raise failure
        for hook in (patch.object(monitor, "resources", side_effect=OSError("private path")),
                     patch.object(monitor, "print", create=True, side_effect=BrokenPipeError("private path"))):
            with hook:
                self.assertIs(monitor.monitor(Path("private"), lambda: sentinel), sentinel)
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    monitor.monitor(Path("private"), fail)
                self.assertIs(caught.exception, failure)
        with patch.object(monitor.threading.Thread, "start", side_effect=RuntimeError):
            self.assertIs(monitor.monitor(Path("private"), lambda: sentinel), sentinel)

    def test_blocked_sampling_does_not_block_command_completion(self):
        entered = monitor.threading.Event()
        release = monitor.threading.Event()
        def sample(path):
            entered.set()
            release.wait(5)
            return {}
        with patch.object(monitor, "resources", side_effect=sample), patch.object(monitor, "JOIN_SECONDS", 0.01), \
             contextlib.redirect_stderr(io.StringIO()):
            try:
                self.assertTrue(monitor.monitor(Path("private"), lambda: entered.wait(5)))
                self.assertTrue(any(t.name == "whole-graph-resource-observer" for t in monitor.threading.enumerate()))
            finally:
                release.set()
                for worker in monitor.threading.enumerate():
                    if worker.name == "whole-graph-resource-observer":
                        worker.join(timeout=5)
        self.assertFalse(any(t.name == "whole-graph-resource-observer" for t in monitor.threading.enumerate()))

    def test_heartbeat_is_bounded_and_joined(self):
        waiting = monitor.threading.Event()
        calls = [0]
        def sample(path):
            calls[0] += 1
            if calls[0] >= 4:
                waiting.set()
            return {"fixed_counter": calls[0]}
        out = io.StringIO()
        with patch.object(monitor, "MAX_HEARTBEATS", 3), patch.object(monitor, "INTERVAL_SECONDS", 0), \
             patch.object(monitor, "resources", side_effect=sample), contextlib.redirect_stderr(out):
            self.assertTrue(monitor.monitor(Path("private"), lambda: waiting.wait(5)))
        rows = [json.loads(line.split(" ", 1)[1]) for line in out.getvalue().splitlines()]
        self.assertEqual([r["state"] for r in rows], ["start", "running", "running", "running", "success"])
        self.assertEqual(calls[0], 5)
        self.assertFalse(any(t.name == "whole-graph-resource-observer" for t in monitor.threading.enumerate()))


if __name__ == "__main__":
    unittest.main()
