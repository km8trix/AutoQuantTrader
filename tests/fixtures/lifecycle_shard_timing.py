"""Low-overhead, test-only timings for parent lifecycle observations."""

from __future__ import annotations

import gc
import json
from threading import get_ident
from time import monotonic_ns, thread_time_ns

from apps.trader import continuous_process_lifecycle as module


class LifecycleTiming:
    def __init__(self):
        self.current = None
        self.completed = 0
        self.owner = None
        self.slowest_cpu = []
        self.slowest_wall = []
        self.active_phase = None
        self.wall_origin = monotonic_ns()

    def install(self, patch):
        observe = module.SqlContinuousParentProbe.observe
        capture = module._ReadOnlyDatabase.capture
        read = module._read
        optional = module._optional_read
        private = module._private_read

        def call(phase, original, *args, **kwargs):
            row = self.current
            if row is None or self.owner != get_ident() or self.active_phase is not None:
                return original(*args, **kwargs)
            self.active_phase = phase
            wall, cpu = monotonic_ns(), thread_time_ns()
            try:
                return original(*args, **kwargs)
            finally:
                row[phase + "_wall_ns"] += monotonic_ns() - wall
                row[phase + "_cpu_ns"] += thread_time_ns() - cpu
                if phase == "sql":
                    row["sql_calls"] += 1
                self.active_phase = None

        def observed(instance, **kwargs):
            self.owner = get_ident()
            row = {
                "ordinal": self.completed + 1,
                "prelaunch": kwargs["child_pid"] is None,
                "child_exited": kwargs["child_exited"],
                "sql_calls": 0,
                "sql_wall_ns": 0,
                "sql_cpu_ns": 0,
                "files_wall_ns": 0,
                "files_cpu_ns": 0,
                "gc_cpu_ns": 0,
                "gc_count": 0,
            }
            self.current = row
            self.active_phase = None
            wall, cpu = monotonic_ns(), thread_time_ns()
            row["entered_offset_ns"] = wall - self.wall_origin
            try:
                return observe(instance, **kwargs)
            finally:
                row["wall_ns"] = monotonic_ns() - wall
                row["cpu_ns"] = thread_time_ns() - cpu
                self.completed += 1
                for key, bucket in (("cpu_ns", self.slowest_cpu), ("wall_ns", self.slowest_wall)):
                    bucket.append(row)
                    bucket.sort(key=lambda sample: sample[key], reverse=True)
                    del bucket[3:]
                self.current = None
                self.owner = None

        patch.setattr(module.SqlContinuousParentProbe, "observe", observed)
        patch.setattr(
            module._ReadOnlyDatabase, "capture", lambda *a, **kw: call("sql", capture, *a, **kw)
        )
        patch.setattr(module, "_read", lambda *a, **kw: call("files", read, *a, **kw))
        patch.setattr(module, "_optional_read", lambda *a, **kw: call("files", optional, *a, **kw))
        patch.setattr(module, "_private_read", lambda *a, **kw: call("files", private, *a, **kw))

    def gc_monitor(self):
        started = None

        def monitor(phase, _info):
            nonlocal started
            if self.owner != get_ident() or self.current is None:
                return
            if phase == "start":
                started = thread_time_ns()
            elif phase == "stop" and started is not None:
                self.current["gc_cpu_ns"] += thread_time_ns() - started
                self.current["gc_count"] += 1
                started = None

        gc.callbacks.append(monitor)
        return lambda: gc.callbacks.remove(monitor)

    def emit(self, path, iteration, outcome):
        # Called on the owner thread after supervisor cleanup, not from callbacks.
        active = self.current
        active_summary = (
            None
            if active is None
            else {
                "ordinal": active["ordinal"],
                "phase": self.active_phase or "observe",
                "elapsed_ns": max(
                    0, monotonic_ns() - self.wall_origin - active["entered_offset_ns"]
                ),
            }
        )
        names = {
            "completed",
            "probe_stalled",
            "probe_failed",
            "child_observation_failed",
            "deadline",
        }
        report = {
            "iteration": iteration,
            "outcome": outcome if outcome in names else "other",
            "completed": self.completed,
            "active": active_summary,
            "slowest_cpu": self.slowest_cpu,
            "slowest_wall": self.slowest_wall,
        }
        payload = json.dumps(report, sort_keys=True)
        if len(payload) > 8192:
            raise AssertionError("unexpected size of lifecycle timing report")
        with open(path, "a", encoding="utf-8") as file:
            file.write(payload + "\n")
