"""Fixed supervised child restores real halted signed history from SQLite.

The parent observes the actual child lease/control lifecycle through read-only
SQLite probes. Canonical history and integrity remain the child's responsibility.
"""

import json
import os
from pathlib import Path
from time import thread_time_ns

from apps.trader.continuous_process_lifecycle import SqlContinuousParentProbe
from packages.application import continuous_process as process_module
from packages.application.continuous_process import ContinuousProcessSupervisor
from packages.application.personal_runtime import LocalInstanceGuard
from tests.fixtures.continuous_process_observation import ChildObservationDiagnostic
from tests.fixtures.lifecycle_failure_output import (
    create_parent_diagnostics,
    emit_parent_failure_line,
    wrap_already_constructed,
)
from tests.fixtures.parent_first_observe_profile import (
    create_bounded_first_observe_profile,
    require_first_observe_output,
    wrap_first_observe_profile,
)
from tests.integration import test_continuous_simulation_factory as factory_fixture

configured = factory_fixture.configured


def test_fixed_worker_runs_real_halted_restore_and_restarts_with_identical_financial_history(
    configured,
    monkeypatch,
):
    profile_output = observe_profile = None
    try:
        profile_output = os.environ.get("AQT_PARENT_FIRST_OBSERVE_PROFILE_PATH")
        observe_profile = None
        if profile_output is not None:
            profile_output = require_first_observe_output(profile_output)
            observe_profile = create_bounded_first_observe_profile(enabled=True)
        fixture, config = configured
        pair = fixture[0]
        factory_fixture.install_initial_signed_assignment(fixture)
        original = pair.account.restore(pair.base.scope)
        counts = pair.counts()
        factory_fixture.release(fixture)
        request = factory_fixture.request_for(fixture, config)
        private = Path(config.database_path).parent / "supervised"
        private.mkdir(mode=0o700)
        supervisor = ContinuousProcessSupervisor(artifact_directory=private)
        with LocalInstanceGuard(private / "instance.lock") as lock:
            results = []
            parent_diagnostics = create_parent_diagnostics(native_timing=True)
            for iteration in range(1, 3):
                diagnostic = ChildObservationDiagnostic(
                    process_module._observe_child,
                    deadline_code=process_module._observe_linux_child.__code__,
                    thread_clock_ns=thread_time_ns,
                )
                timing_output = os.environ.get("AQT_LIFECYCLE_SHARD_TIMING")
                timing = remove_gc_monitor = None
                with monkeypatch.context() as observation_patch:
                    if timing_output:
                        from tests.fixtures.lifecycle_shard_timing import LifecycleTiming

                        timing = LifecycleTiming()
                        timing.install(observation_patch)
                        remove_gc_monitor = timing.gc_monitor()
                    observation_patch.setattr(process_module, "_observe_child", diagnostic.observe)
                    try:
                        outcome = supervisor.run(
                            request,
                            lock_descriptor=lock.fileno(),
                            stop_requested=lambda: False,
                            lifecycle=(
                                wrap_already_constructed(
                                    SqlContinuousParentProbe(request),
                                    diagnostics=parent_diagnostics,
                                    iteration=iteration,
                                )
                                if observe_profile is None
                                else wrap_first_observe_profile(
                                    wrap_already_constructed(
                                        SqlContinuousParentProbe(request),
                                        diagnostics=parent_diagnostics,
                                        iteration=iteration,
                                    ),
                                    profile=observe_profile,
                                    iteration=iteration,
                                )
                            ),
                        )
                    finally:
                        if remove_gc_monitor is not None:
                            remove_gc_monitor()
                if timing is not None:
                    timing.emit(timing_output, iteration, outcome.reason)
                try:
                    assert outcome.status == "completed", outcome.reason
                except AssertionError as primary:
                    # The original supervisor and its finally cleanup have returned;
                    # only bounded static metadata is added to a failed assertion.
                    print(
                        "AQT_CHILD_OBSERVATION_DIAGNOSTIC "
                        + json.dumps(diagnostic.summary(iteration=iteration), sort_keys=True)
                    )
                    try:  # noqa: SIM105 - isolate metadata without a new context manager
                        emit_parent_failure_line(parent_diagnostics, iteration=iteration)
                    except BaseException:
                        pass
                    if observe_profile is not None:
                        observe_profile.write_after_cleanup(profile_output, primary=primary)
                        observe_profile.emit_availability(primary=primary)
                    raise
                assert outcome.receipt is not None
                payload = outcome.receipt.path.read_bytes()
                assert len(payload) == outcome.receipt.byte_count
                results.append(json.loads(payload))
                if observe_profile is not None and iteration == 2:
                    observe_profile.write_after_cleanup(profile_output)
        assert results[0] == results[1]
        assert results[0]["checkpoint_sha256"] == original.checkpoint.semantic_sha256
        assert results[0]["commit_sha256"] == original.receipt.commit.semantic_sha256
        assert results[0]["status"] == "restored"
        assert pair.counts() == counts
    finally:
        profile_output = observe_profile = None
