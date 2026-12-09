"""Bounded names and times only, for the isolated watchdog diagnostic."""

from threading import get_ident
from time import monotonic_ns, thread_time_ns
from types import SimpleNamespace

from apps.trader import continuous_process_lifecycle as lifecycle_module
from packages.application import continuous_process as process_module


class StartupCapture:
    def __init__(self):
        self.records = []
        self.origin = monotonic_ns()
        self.owner = None

    def mark(self, name, *, probe=True):
        self.records.append(
            {
                "stage": name,
                "wall_ns": monotonic_ns() - self.origin,
                "probe_cpu_ns": thread_time_ns() if probe else None,
            }
        )

    def install(self, patch):
        prepare = lifecycle_module.SqlContinuousParentProbe.prepare
        observe = lifecycle_module.SqlContinuousParentProbe.observe
        capture = lifecycle_module._ReadOnlyDatabase.capture
        timing = self
        first_entered = False

        def prepare_timed(instance, startup):
            timing.owner = get_ident()
            timing.mark("prepare_enter")
            result = prepare(instance, startup)
            timing.mark("prepare_return")
            return result

        def observe_timed(instance, **kwargs):
            nonlocal first_entered
            if first_entered:
                return observe(instance, **kwargs)
            first_entered = True
            timing.mark("observe_enter")
            result = observe(instance, **kwargs)
            timing.mark("observe_return")
            return result

        def capture_timed(instance):
            # No SQL parameters, returned rows, exception content, or paths.
            if timing.owner != get_ident() or not first_entered:
                return capture(instance)
            if any(x["stage"] == "sql_enter" for x in timing.records):
                return capture(instance)
            timing.mark("sql_enter")
            result = capture(instance)
            timing.mark("sql_return")
            return result

        queue = process_module.queue

        class StartupQueue(queue.Queue):
            first_offer = True
            first_consume = True

            def put_nowait(self, item):
                if self.first_offer:
                    self.first_offer = False
                    timing.mark("first_publish_begin")
                return super().put_nowait(item)

            def get(self, block=True, timeout=None):
                item = super().get(block=block, timeout=timeout)
                # The owner calls blocking get to admit the first sample;
                # the producer's get_nowait merely drains an old item.
                if block and self.first_consume:
                    self.first_consume = False
                    timing.mark("first_consume", probe=False)
                return item

        patch.setattr(
            process_module,
            "queue",
            SimpleNamespace(Queue=StartupQueue, Empty=queue.Empty, Full=queue.Full),
        )
        patch.setattr(lifecycle_module.SqlContinuousParentProbe, "prepare", prepare_timed)
        patch.setattr(lifecycle_module.SqlContinuousParentProbe, "observe", observe_timed)
        patch.setattr(lifecycle_module._ReadOnlyDatabase, "capture", capture_timed)
