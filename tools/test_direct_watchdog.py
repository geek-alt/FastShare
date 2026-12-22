#!/usr/bin/env python3
"""Offline tests for tools/direct_watchdog.py.

Run:
    python -B -m unittest tools/test_direct_watchdog.py -v
    python -B tools/test_direct_watchdog.py -v

All inputs are fake in-memory observations, fake leases and fake cleanup
callbacks.  No hardware, radio, network, VPN, permission or OS action is
performed.  Concurrency tests use real monotonic time with small timeouts.
"""
from __future__ import annotations

import ast
import copy
import itertools
import json
import sys
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import direct_watchdog as dw  # noqa: E402

TOOL_PATH = HERE / "direct_watchdog.py"
ROLE_A = dw.ROLE_ANDROID_GO
ROLE_W = dw.ROLE_WINDOWS_GO
DEFAULT_COUNTER = 987_654_321
DEFAULT_SESSIONS = [
    {"id": "tcp:control:a2w", "state": "established"},
    {"id": "tcp:control:w2a", "state": "established"},
]
_LEASE_SEQ = itertools.count(1)


# ---------------------------------------------------------------------------
# Fake inputs and helpers
# ---------------------------------------------------------------------------


class FakeClock:
    def __init__(self, start=100.0):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += float(seconds)
        return self.now


def make_lease(
    role=ROLE_A,
    *,
    not_after=None,
    clock=time.monotonic,
    issuer="supervisor:test",
    approval_reference="approval:test-001",
    stage=None,
    scope=dw.LEASE_SCOPE,
    lease_id=None,
):
    if lease_id is None:
        lease_id = "lease-test-%d" % next(_LEASE_SEQ)
    if not_after is None:
        not_after = clock() + 60.0
    return dw.issue_role_lease(
        role=role,
        issuer=issuer,
        approval_reference=approval_reference,
        not_after=not_after,
        clock=clock,
        stage=stage,
        scope=scope,
        lease_id=lease_id,
    )


def fast_policy(**overrides):
    params = dict(
        observation_ttl_s=0.8,
        poll_interval_s=0.02,
        preflight_timeout_s=1.5,
        session_limit_s=4.0,
        collector_timeout_s=0.5,
        cleanup_timeout_s=1.0,
        cleanup_step_timeout_s=0.5,
        restoration_timeout_s=1.5,
        max_thermal_level=0,
    )
    params.update(overrides)
    return dw.WatchdogPolicy(**params)


def make_observation(authorization_id=None, *, counter=DEFAULT_COUNTER, sessions=None, age_ms=250):
    obs = {
        "fresh": True,
        "age_ms": age_ms,
        "monitoring": {
            "passive": True,
            "android": {"ready": True, "fresh": True, "passive": True, "mode": "passive"},
            "windows": {"ready": True, "fresh": True, "passive": True, "mode": "passive"},
        },
        "sta": {
            "android": {
                "status": "observed", "ap_id": "redacted-home-ap", "channel": 100,
                "band": "5ghz", "association_age_s": 86400,
            },
            "windows": {
                "status": "observed", "ap_id": "redacted-home-ap", "channel": 100,
                "band": "5ghz", "association_age_s": 43200,
            },
        },
        "vpn": {"status": "observed", "default_route_via_vpn": True, "android_app_policy": "established"},
        "routes": {
            "status": "observed",
            "android": {
                "internet_default_route_present": True,
                "default_route_id": "route:android:wlan0",
                "gateway_id": "gateway:home",
            },
            "windows": {
                "internet_default_route_present": True,
                "default_route_id": "route:windows:wifi",
                "gateway_id": "gateway:home",
            },
        },
        "tcp_sessions": {
            "status": "observed",
            "persistent": True,
            "sessions": copy.deepcopy(DEFAULT_SESSIONS if sessions is None else sessions),
        },
        "internet": {"status": "passed", "dns": "passed", "external_tcp": "passed"},
        "mobile": {"status": "observed", "samples": 3, "counter_bytes": counter},
        "thermal": {"status": "observed", "level": 0},
        "foreground": {"status": "observed", "android": "foreground", "windows": "foreground"},
        "android_permissions": {"local_network": "granted", "nearby_wifi_devices": "granted"},
    }
    if authorization_id is not None:
        obs["authorization_id"] = authorization_id
    return obs


def make_restoration_observation(*, counter=DEFAULT_COUNTER, include_authorization=None):
    obs = make_observation(None, counter=counter)
    if include_authorization is not None:
        obs["authorization_id"] = include_authorization
    obs["direct_residuals"] = {"android": [], "windows": []}
    obs["trial_pairings_present"] = []
    return obs


class ScriptedCollector:
    """Deterministic fake collector; never touches real devices."""

    def __init__(self, lease_id, *, preflight=None, during=None, restoration=None):
        self.lease_id = lease_id
        self.preflight = preflight if preflight is not None else make_observation(lease_id)
        self.during = list(during) if during is not None else [make_observation(lease_id)]
        self.restoration = restoration if restoration is not None else make_restoration_observation()
        self.on_during = None
        self.during_sleep = 0.0
        self.lock = threading.Lock()
        self.calls = []
        self.during_calls = 0
        self.restoration_calls = 0

    def __call__(self, phase):
        with self.lock:
            self.calls.append(phase)
            if phase == "preflight":
                return copy.deepcopy(self.preflight)
            if phase == "during":
                index = self.during_calls
                self.during_calls += 1
                call_number = self.during_calls
                observation = copy.deepcopy(self.during[min(index, len(self.during) - 1)])
                sleep_for = self.during_sleep
                callback = self.on_during
            elif phase == "restoration":
                self.restoration_calls += 1
                return copy.deepcopy(self.restoration)
            else:
                raise AssertionError("unexpected phase %r" % (phase,))
        if sleep_for:
            time.sleep(sleep_for)
        if callback is not None:
            callback(call_number, self)
        return observation


class CleanupRecorder:
    """Builds CleanupStep callbacks that record calls and simulate outcomes."""

    def __init__(self, specs=None):
        if specs is None:
            specs = [("trial:group", "resource", "released"), ("trial:pairing", "pairing", "released")]
        self.specs = list(specs)
        self.calls = []
        self._lock = threading.Lock()

    def steps(self):
        return [
            dw.CleanupStep(name=name, kind=kind, callback=self._callback(name, behavior))
            for name, kind, behavior in self.specs
        ]

    def _callback(self, name, behavior):
        def callback():
            with self._lock:
                self.calls.append(name)
            if isinstance(behavior, threading.Event):
                behavior.wait()
                return "failed"
            if isinstance(behavior, BaseException):
                raise behavior
            if callable(behavior):
                return behavior()
            return behavior
        return callback


def finish_after(watchdog, call_number):
    def callback(number, collector):
        if number >= call_number:
            watchdog.finish()
    return callback


def deadline_names(report_or_list):
    items = report_or_list["deadlines"]["expired"] if isinstance(report_or_list, dict) else report_or_list
    return [item["deadline"] for item in items]


def checks_by_name(checks):
    return {item["check"]: item for item in checks}


class WatchdogTestBase(unittest.TestCase):
    def make_watchdog(self, *, role=ROLE_A, lease=None, collector=None, cleanup_specs=None, policy=None, cancel_event=None):
        if lease is None:
            lease = make_lease(role)
        if collector is None:
            collector = ScriptedCollector(lease.lease_id)
        recorder = CleanupRecorder(cleanup_specs)
        watchdog = dw.DirectWatchdog(
            role=role,
            lease=lease,
            collect=collector,
            cleanup_steps=recorder.steps(),
            policy=policy or fast_policy(),
            cancel_event=cancel_event,
        )
        return watchdog, lease, collector, recorder

    def start_and_wait(self, watchdog, timeout=6.0):
        started = watchdog.start()
        report = watchdog.wait(timeout)
        if report is None:
            self.fail("watchdog did not reach a terminal state: %r" % (watchdog.report(),))
        watchdog.join(1.0)
        return started, report

    def assert_threads_quiet(self, timeout=2.5):
        end = time.monotonic() + timeout
        alive = []
        while time.monotonic() < end:
            alive = [
                thread.name for thread in threading.enumerate()
                if thread.name.startswith("direct-watchdog-") and thread.is_alive()
            ]
            if not alive:
                return
            time.sleep(0.01)
        self.fail("watchdog threads still alive: %r" % alive)


# ---------------------------------------------------------------------------
# Lease: single use, scoping, immutability, Stage C exclusion
# ---------------------------------------------------------------------------


class TestRoleLease(WatchdogTestBase):
    def test_lease_scoped_to_role_and_stage(self):
        lease_a = make_lease(ROLE_A, lease_id="lease-scope-a")
        self.assertEqual(lease_a.role, ROLE_A)
        self.assertEqual(lease_a.stage, "B1")
        self.assertEqual(lease_a.scope, dw.LEASE_SCOPE)
        self.assertEqual(lease_a.issuer, "supervisor:test")
        self.assertEqual(lease_a.approval_reference, "approval:test-001")
        self.assertIs(lease_a.stage_c_eligible, False)
        self.assertIs(lease_a.consumed, False)
        self.assertIs(lease_a.revoked, False)
        self.assertGreater(lease_a.not_after, lease_a.issued_at)
        lease_w = make_lease(ROLE_W, lease_id="lease-scope-w")
        self.assertEqual(lease_w.stage, "B2")
        self.assertEqual(lease_w.scope, dw.LEASE_SCOPE)
        lease_explicit = make_lease(ROLE_A, stage="B1")
        self.assertEqual(lease_explicit.stage, "B1")
        self.assertIs(lease_explicit.stage_c_eligible, False)

    def test_stage_c_and_payload_capacity_scopes_are_never_eligible(self):
        for stage in ("C", "c", "stage_c", "STAGE-C", "stage c"):
            with self.subTest(stage=stage):
                with self.assertRaises(dw.StageCNotEligible):
                    make_lease(ROLE_A, stage=stage)
        for scope in ("stage_c", "capacity_campaign", "payload_transfer", "throughput_only", "STAGE C"):
            with self.subTest(scope=scope):
                with self.assertRaises(dw.StageCNotEligible):
                    make_lease(ROLE_W, scope=scope)
        with self.assertRaises(dw.LeaseError) as caught:
            make_lease(ROLE_A, scope="other_diagnostic")
        self.assertEqual(caught.exception.code, "lease_scope_not_allowed")
        with self.assertRaises(dw.LeaseError) as caught:
            make_lease(ROLE_A, stage="B2")
        self.assertEqual(caught.exception.code, "lease_stage_role_mismatch")
        self.assertNotIsInstance(caught.exception, dw.StageCNotEligible)
        with self.assertRaises(dw.LeaseError) as caught:
            make_lease(ROLE_W, stage="B1")
        self.assertEqual(caught.exception.code, "lease_stage_role_mismatch")

    def test_unknown_or_stage_c_roles_are_rejected(self):
        for role in ("stage_c", "C", "android_client", "windows_client", "go", ""):
            with self.subTest(role=role):
                with self.assertRaises(dw.LeaseError) as caught:
                    make_lease(role)
                self.assertEqual(caught.exception.code, "lease_role_not_allowed")

    def test_issue_requires_explicit_supervisor_fields(self):
        now = 100.0
        clock = FakeClock(now)
        with self.assertRaises(dw.LeaseError) as caught:
            make_lease(ROLE_A, issuer="", clock=clock)
        self.assertEqual(caught.exception.code, "lease_issuer_required")
        with self.assertRaises(dw.LeaseError) as caught:
            make_lease(ROLE_A, approval_reference="   ", clock=clock)
        self.assertEqual(caught.exception.code, "lease_approval_reference_required")
        for bad in (float("nan"), float("inf"), -float("inf"), True, "110"):
            with self.subTest(not_after=bad):
                with self.assertRaises(dw.LeaseError):
                    make_lease(ROLE_A, not_after=bad, clock=clock)
        with self.assertRaises(dw.LeaseError) as caught:
            dw.issue_role_lease(
                role=ROLE_A, issuer="supervisor:test", approval_reference="approval:test-001",
                not_after=None, clock=clock,
            )
        self.assertEqual(caught.exception.code, "lease_not_after_invalid")
        with self.assertRaises(dw.LeaseError) as caught:
            make_lease(ROLE_A, not_after=now, clock=clock)
        self.assertEqual(caught.exception.code, "lease_not_after_must_be_in_future")
        with self.assertRaises(dw.LeaseError) as caught:
            make_lease(ROLE_A, not_after=now - 1.0, clock=clock)
        self.assertEqual(caught.exception.code, "lease_not_after_must_be_in_future")
        with self.assertRaises(dw.LeaseError) as caught:
            dw.issue_role_lease(
                role=ROLE_A, issuer="supervisor:test", approval_reference="approval:test-001",
                not_after=110.0, clock="not-callable",
            )
        self.assertEqual(caught.exception.code, "lease_clock_invalid")
        with self.assertRaises(dw.LeaseError) as caught:
            make_lease(ROLE_A, lease_id="")
        self.assertEqual(caught.exception.code, "lease_id_invalid")
        first = make_lease(ROLE_A, lease_id="lease-dup-1")
        self.assertEqual(first.lease_id, "lease-dup-1")
        with self.assertRaises(dw.LeaseError) as caught:
            make_lease(ROLE_W, lease_id="lease-dup-1")
        self.assertEqual(caught.exception.code, "lease_id_already_issued")
        with self.assertRaises(TypeError):
            dw.issue_role_lease(ROLE_A, "issuer", "approval", now + 10.0)

    def test_lease_cannot_be_constructed_directly_or_copied(self):
        with self.assertRaises(dw.LeaseError) as caught:
            dw.RoleLease()
        self.assertEqual(caught.exception.code, "lease_must_be_issued_by_supervisor")
        with self.assertRaises(dw.LeaseError):
            dw.RoleLease("forged-token", lease_id="forged", role=ROLE_A)
        with self.assertRaises(dw.LeaseError):
            dw.RoleLease(lease_id="forged", role=ROLE_A)
        lease = make_lease()
        with self.assertRaises(dw.LeaseError) as caught:
            copy.copy(lease)
        self.assertEqual(caught.exception.code, "lease_not_copyable")
        with self.assertRaises(dw.LeaseError) as caught:
            copy.deepcopy(lease)
        self.assertEqual(caught.exception.code, "lease_not_copyable")
        self.assertIs(lease.stage_c_eligible, False)

    def test_lease_is_immutable(self):
        lease = make_lease()
        original = (lease.role, lease.stage, lease.scope, lease.not_after, lease.issuer)
        for name, value in (
            ("not_after", lease.not_after + 100.0),
            ("role", ROLE_W),
            ("scope", "stage_c"),
            ("issuer", "forged"),
            ("_not_after", lease.not_after + 100.0),
            ("_role", ROLE_W),
            ("_revoked", True),
        ):
            with self.subTest(attr=name):
                with self.assertRaises(dw.LeaseError) as caught:
                    setattr(lease, name, value)
                self.assertEqual(caught.exception.code, "lease_is_immutable")
        with self.assertRaises(dw.LeaseError):
            del lease.not_after
        self.assertEqual((lease.role, lease.stage, lease.scope, lease.not_after, lease.issuer), original)

    def test_consumed_lease_is_single_use(self):
        first_lease = make_lease(ROLE_A)
        first_collector = ScriptedCollector(first_lease.lease_id)
        first = dw.DirectWatchdog(
            role=ROLE_A, lease=first_lease, collect=first_collector,
            cleanup_steps=CleanupRecorder().steps(), policy=fast_policy(),
        )
        first_collector.on_during = finish_after(first, 1)
        self.assertTrue(first.start())
        self.assertTrue(first_lease.consumed)

        second_collector = ScriptedCollector(first_lease.lease_id)
        second_recorder = CleanupRecorder()
        second = dw.DirectWatchdog(
            role=ROLE_A, lease=first_lease, collect=second_collector,
            cleanup_steps=second_recorder.steps(), policy=fast_policy(),
        )
        self.assertFalse(second.start())
        second_report = second.wait(1.0)
        self.assertEqual(second_report["state"], "blocked")
        self.assertEqual(second_report["reason"], "lease_already_consumed")
        self.assertEqual(second_collector.calls, [])
        self.assertEqual(second_recorder.calls, [])
        first_report = first.wait(5.0)
        self.assertEqual(first_report["state"], "completed")
        self.assertEqual(first_report["lease"]["consumed"], True)

    def test_wrong_role_lease_is_rejected_without_consuming_it(self):
        lease_w = make_lease(ROLE_W)
        collector = ScriptedCollector(lease_w.lease_id)
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease_w, collect=collector,
            cleanup_steps=CleanupRecorder().steps(), policy=fast_policy(),
        )
        self.assertFalse(watchdog.start())
        report = watchdog.wait(1.0)
        self.assertEqual(report["state"], "blocked")
        self.assertEqual(report["reason"], "lease_role_mismatch")
        self.assertEqual(collector.calls, [])
        self.assertIs(lease_w.consumed, False)
        # The same lease is still usable by its intended role.
        watchdog_w, _, collector_w, _ = WatchdogTestBase.make_watchdog(self, role=ROLE_W, lease=lease_w)
        collector_w.on_during = finish_after(watchdog_w, 1)
        self.assertTrue(watchdog_w.start())
        report_w = watchdog_w.wait(5.0)
        self.assertEqual(report_w["state"], "completed")
        self.assertEqual(report_w["stage"], "B2")

    def test_expired_lease_is_rejected_at_start(self):
        clock = FakeClock(100.0)
        lease = make_lease(ROLE_A, not_after=110.0, clock=clock)
        clock.advance(11.0)
        self.assertTrue(lease.is_expired(clock()))
        collector = ScriptedCollector(lease.lease_id)
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collector, clock=clock,
            cleanup_steps=CleanupRecorder().steps(), policy=fast_policy(),
        )
        self.assertFalse(watchdog.start())
        report = watchdog.wait(1.0)
        self.assertEqual(report["state"], "blocked")
        self.assertEqual(report["reason"], "lease_expired")
        self.assertIs(report["lease"]["consumed"], False)
        self.assertEqual(collector.calls, [])

    def test_revoked_lease_is_rejected_at_start(self):
        lease = make_lease()
        self.assertTrue(lease.revoke("withdrawn"))
        self.assertFalse(lease.revoke("again"))
        self.assertEqual(lease.revoked_reason, "withdrawn")
        collector = ScriptedCollector(lease.lease_id)
        recorder = CleanupRecorder()
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collector,
            cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        self.assertFalse(watchdog.start())
        report = watchdog.wait(1.0)
        self.assertEqual(report["state"], "blocked")
        self.assertEqual(report["reason"], "lease_revoked")
        self.assertIs(report["lease"]["revoked"], True)
        self.assertEqual(collector.calls, [])
        self.assertEqual(recorder.calls, [])
        with self.assertRaises(ValueError):
            lease.revoke("")

    def test_revocation_mid_run_aborts_and_triggers_cleanup_and_restoration(self):
        lease = make_lease()
        watchdog, _, collector, recorder = WatchdogTestBase.make_watchdog(self, lease=lease)
        self.assertTrue(watchdog.start())
        self.assertTrue(watchdog.wait_for_state(dw.WatchdogState.RUNNING, 2.0))
        end = time.monotonic() + 2.0
        while watchdog.accepted_observations < 1 and time.monotonic() < end:
            time.sleep(0.005)
        self.assertGreaterEqual(watchdog.accepted_observations, 1)
        self.assertTrue(lease.revoke("supervisor withdrew"))
        report = watchdog.wait(5.0)
        self.assertIsNotNone(report)
        watchdog.join(1.0)
        self.assertEqual(report["state"], "aborted")
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "authorization_revoked")
        self.assertEqual(report["abort_reason"], "authorization_revoked")
        self.assertIs(report["lease"]["revoked"], True)
        self.assertEqual(report["lease"]["revoked_reason"], "supervisor withdrew")
        self.assertEqual(report["lease_revoke_reason"], "supervisor withdrew")
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assertEqual(collector.restoration_calls, 1)
        self.assert_threads_quiet()

    def test_lease_expiry_mid_run_aborts_via_deadline_thread(self):
        lease = make_lease(not_after=time.monotonic() + 0.6)
        watchdog, _, collector, recorder = WatchdogTestBase.make_watchdog(self, lease=lease)
        self.assertTrue(watchdog.start())
        self.assertTrue(watchdog.wait_for_state(dw.WatchdogState.RUNNING, 2.0))
        report = watchdog.wait(5.0)
        self.assertIsNotNone(report)
        watchdog.join(1.0)
        self.assertEqual(report["state"], "aborted")
        self.assertEqual(report["reason"], "lease_expired")
        self.assertIn("lease_expired", deadline_names(report))
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assert_threads_quiet()

    def test_lease_expiry_unblocks_hanging_during_collector(self):
        lease = make_lease(not_after=time.monotonic() + 0.4)
        entered = threading.Event()
        hang = threading.Event()
        recorder = CleanupRecorder()

        def collect(phase):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                entered.set()
                hang.wait()
                return make_observation(lease.lease_id)
            return make_restoration_observation()

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(),
            policy=fast_policy(observation_ttl_s=5.0, collector_timeout_s=5.0, session_limit_s=5.0),
        )
        try:
            self.assertTrue(watchdog.start())
            self.assertTrue(watchdog.wait_for_state(dw.WatchdogState.RUNNING, 2.0))
            self.assertTrue(entered.wait(2.0))
            report = watchdog.wait(5.0)
            self.assertIsNotNone(report)
            self.assertFalse(hang.is_set())
            self.assertEqual(report["state"], "aborted")
            self.assertEqual(report["reason"], "lease_expired")
            self.assertIn("lease_expired", deadline_names(report))
            self.assertIs(report["cleanup"]["verified"], True)
            self.assertIs(report["restoration"]["verified"], True)
            self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        finally:
            hang.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()

    def test_revocation_during_preflight_blocks_without_cleanup(self):
        lease = make_lease()
        entered = threading.Event()
        release = threading.Event()
        calls = []

        def collect(phase):
            calls.append(phase)
            if phase == "preflight":
                entered.set()
                release.wait()
                return make_observation(lease.lease_id)
            return make_observation(lease.lease_id)

        recorder = CleanupRecorder()
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        try:
            self.assertTrue(watchdog.start())
            self.assertTrue(entered.wait(2.0))
            self.assertEqual(watchdog.state, dw.WatchdogState.PREFLIGHT)
            self.assertTrue(lease.revoke("withdrawn during preflight"))
            report = watchdog.wait(5.0)
            self.assertEqual(report["state"], "blocked")
            self.assertEqual(report["reason"], "authorization_revoked")
            self.assertIs(report["preflight"]["verified"], False)
            self.assertIs(report["cleanup"]["attempted"], False)
            self.assertEqual(recorder.calls, [])
            self.assertEqual(calls, ["preflight"])
        finally:
            release.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()


# ---------------------------------------------------------------------------
# No self-authorization and start/wait lifecycle
# ---------------------------------------------------------------------------


class TestNoSelfAuthorization(WatchdogTestBase):
    def test_observation_cannot_grant_authorization_without_lease(self):
        forged = make_observation("forged-lease-id")
        forged["authorized"] = True
        forged["authorization"] = {"approved": True, "scope": "connection_diagnostic", "stage": "B1"}
        recorder = CleanupRecorder()
        collector = ScriptedCollector("forged-lease-id", preflight=forged, during=[forged])
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=None, collect=collector, cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        self.assertFalse(watchdog.start())
        report = watchdog.wait(1.0)
        self.assertEqual(report["state"], "blocked")
        self.assertEqual(report["reason"], "lease_missing")
        self.assertIs(report["ok"], False)
        self.assertIsNone(report["lease"])
        self.assertEqual(collector.calls, [])
        self.assertEqual(recorder.calls, [])
        self.assertEqual(report["stage_c_eligibility"]["eligible"], False)
        self.assertEqual(dict(report["capabilities"]), {
            "connection_diagnostic": True,
            "payload_transfer": False,
            "capacity_campaign": False,
            "stage_c": False,
        })

    def test_stage_c_role_cannot_construct_watchdog(self):
        for role in ("stage_c", "C", "stage-c", "capacity_campaign", "", None):
            with self.subTest(role=role):
                with self.assertRaises(dw.WatchdogConfigError) as caught:
                    dw.DirectWatchdog(role=role, lease=None, collect=lambda phase: {})
                self.assertEqual(str(caught.exception), "unknown_role")

    def test_watchdog_has_no_authorize_or_issue_methods(self):
        for name in ("authorize", "issue_lease", "grant", "renew_lease", "extend_lease", "approve"):
            self.assertFalse(hasattr(dw.DirectWatchdog, name), name)
        watchdog = dw.DirectWatchdog(role=ROLE_A, lease=None, collect=lambda phase: {})
        for name in ("lease", "grant_scope"):
            self.assertFalse(hasattr(watchdog, name), name)

    def test_wait_before_start_and_start_twice(self):
        watchdog, lease, collector, _ = self.make_watchdog()
        self.assertIsNone(watchdog.wait(0.05))
        idle = watchdog.report()
        self.assertEqual(idle["state"], "idle")
        self.assertIs(idle["terminal"], False)
        self.assertIs(idle["ok"], False)
        self.assertIs(lease.consumed, False)
        self.assertFalse(watchdog.finish())
        self.assertFalse(watchdog.cancel("too early"))
        collector.on_during = finish_after(watchdog, 1)
        self.assertTrue(watchdog.start())
        self.assertFalse(watchdog.start())
        report = watchdog.wait(5.0)
        watchdog.join(1.0)
        self.assertEqual(report["state"], "completed")
        self.assertTrue(lease.consumed)
        # Starting after terminal is rejected and does not alter the terminal state.
        self.assertFalse(watchdog.start())
        self.assertEqual(watchdog.state, dw.WatchdogState.COMPLETED)
        self.assertEqual(watchdog.report()["state"], "completed")
        self.assertEqual(collector.restoration_calls, 1)
        self.assert_threads_quiet()


# ---------------------------------------------------------------------------
# Preflight checks and preflight failure modes
# ---------------------------------------------------------------------------


class TestPreflightFailures(WatchdogTestBase):
    def run_preflight_failure(self, mutate, expected_reason, expected_check, *, role=ROLE_A):
        lease = make_lease(role)
        obs = make_observation(lease.lease_id)
        mutate(obs)
        collector = ScriptedCollector(lease.lease_id, preflight=obs)
        recorder = CleanupRecorder()
        watchdog = dw.DirectWatchdog(
            role=role, lease=lease, collect=collector, cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        collector.on_during = finish_after(watchdog, 1)
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "blocked")
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "preflight_check_failed:" + expected_reason)
        self.assertEqual(report["abort_reason"], "preflight_check_failed:" + expected_reason)
        self.assertIs(report["preflight"]["verified"], False)
        self.assertIs(report["session"]["started"], False)
        self.assertEqual(report["session"]["observations_accepted"], 0)
        self.assertIs(report["cleanup"]["attempted"], False)
        self.assertEqual(report["cleanup"]["steps"], [])
        self.assertIs(report["restoration"]["attempted"], False)
        self.assertEqual(collector.calls, ["preflight"])
        self.assertEqual(recorder.calls, [])
        self.assertIs(lease.consumed, True)
        check = checks_by_name(report["preflight"]["checks"])[expected_check]
        self.assertEqual(check["reason"], expected_reason)
        self.assertNotEqual(check["status"], "pass")

    def test_preflight_check_failures_block_before_session_and_skip_cleanup(self):
        def drop(mapping, key):
            mapping.pop(key, None)

        cases = [
            ("fresh_false", "observation_not_fresh", "observation_fresh", lambda o: o.__setitem__("fresh", False)),
            ("fresh_missing", "observation_not_fresh", "observation_fresh", lambda o: drop(o, "fresh")),
            ("age_negative", "observation_age_invalid", "observation_fresh", lambda o: o.__setitem__("age_ms", -1)),
            ("age_bool", "observation_age_invalid", "observation_fresh", lambda o: o.__setitem__("age_ms", True)),
            ("age_string", "observation_age_invalid", "observation_fresh", lambda o: o.__setitem__("age_ms", "250")),
            ("age_stale", "observation_stale", "observation_fresh", lambda o: o.__setitem__("age_ms", 15001)),
            ("authorization_missing", "authorization_id_missing", "authorization", lambda o: drop(o, "authorization_id")),
            ("authorization_empty", "authorization_id_missing", "authorization", lambda o: o.__setitem__("authorization_id", "")),
            ("authorization_mismatch", "authorization_mismatch", "authorization", lambda o: o.__setitem__("authorization_id", "lease-other")),
            ("monitoring_missing", "monitoring_unknown", "monitoring", lambda o: drop(o, "monitoring")),
            ("monitoring_not_passive", "monitoring_not_passive", "monitoring", lambda o: o["monitoring"].__setitem__("passive", False)),
            ("monitoring_android_mode", "monitoring_not_passive:android", "monitoring", lambda o: o["monitoring"]["android"].__setitem__("mode", "active")),
            ("monitoring_android_ready", "monitoring_not_ready:android", "monitoring", lambda o: o["monitoring"]["android"].__setitem__("ready", False)),
            ("monitoring_windows_fresh", "monitoring_not_fresh:windows", "monitoring", lambda o: o["monitoring"]["windows"].__setitem__("fresh", False)),
            ("monitoring_windows_missing", "monitoring_unknown:windows", "monitoring", lambda o: o["monitoring"].pop("windows", None)),
            ("sta_missing", "sta_unknown", "sta", lambda o: drop(o, "sta")),
            ("sta_android_unknown", "sta_unknown:android", "sta", lambda o: o["sta"]["android"].__setitem__("status", "unknown")),
            ("sta_windows_unknown", "sta_unknown:windows", "sta", lambda o: o["sta"]["windows"].__setitem__("status", "unknown")),
            ("sta_windows_denied", "sta_unknown:windows", "sta", lambda o: o["sta"]["windows"].__setitem__("status", "denied")),
            ("sta_android_missing_entry", "sta_unknown:android", "sta", lambda o: o["sta"].pop("android", None)),
            ("sta_android_ap_empty", "sta_incomplete:android", "sta", lambda o: o["sta"]["android"].__setitem__("ap_id", "")),
            ("sta_windows_channel_missing", "sta_incomplete:windows", "sta", lambda o: o["sta"]["windows"].pop("channel", None)),
            ("sta_windows_channel_string", "sta_incomplete:windows", "sta", lambda o: o["sta"]["windows"].__setitem__("channel", "100")),
            ("sta_windows_band_missing", "sta_incomplete:windows", "sta", lambda o: o["sta"]["windows"].pop("band", None)),
            ("sta_android_age_negative", "sta_incomplete:android", "sta", lambda o: o["sta"]["android"].__setitem__("association_age_s", -1)),
            ("vpn_missing", "vpn_unknown", "vpn", lambda o: drop(o, "vpn")),
            ("vpn_status_unknown", "vpn_unknown", "vpn", lambda o: o["vpn"].__setitem__("status", "unknown")),
            ("vpn_default_route_false", "vpn_default_route_not_preserved", "vpn", lambda o: o["vpn"].__setitem__("default_route_via_vpn", False)),
            ("vpn_app_policy_missing", "vpn_android_app_policy_not_established", "vpn", lambda o: o["vpn"].__setitem__("android_app_policy", "missing")),
            ("routes_missing", "routes_unknown", "routes", lambda o: drop(o, "routes")),
            ("routes_status_unknown", "routes_unknown", "routes", lambda o: o["routes"].__setitem__("status", "unknown")),
            ("routes_android_missing_entry", "routes_incomplete:android", "routes", lambda o: o["routes"].pop("android", None)),
            ("routes_android_absent", "routes_default_route_absent:android", "routes", lambda o: o["routes"]["android"].__setitem__("internet_default_route_present", False)),
            ("routes_windows_flag_unknown", "routes_incomplete:windows", "routes", lambda o: o["routes"]["windows"].__setitem__("internet_default_route_present", None)),
            ("routes_windows_route_empty", "routes_incomplete:windows", "routes", lambda o: o["routes"]["windows"].__setitem__("default_route_id", "")),
            ("routes_android_gateway_missing", "routes_incomplete:android", "routes", lambda o: o["routes"]["android"].pop("gateway_id", None)),
            ("tcp_missing", "tcp_sessions_unknown", "tcp_sessions", lambda o: drop(o, "tcp_sessions")),
            ("tcp_status_unknown", "tcp_sessions_unknown", "tcp_sessions", lambda o: o["tcp_sessions"].__setitem__("status", "unknown")),
            ("tcp_not_persistent", "tcp_sessions_not_persistent", "tcp_sessions", lambda o: o["tcp_sessions"].__setitem__("persistent", False)),
            ("tcp_sessions_missing_key", "tcp_sessions_invalid", "tcp_sessions", lambda o: o["tcp_sessions"].pop("sessions", None)),
            ("tcp_sessions_empty", "tcp_sessions_empty", "tcp_sessions", lambda o: o["tcp_sessions"].__setitem__("sessions", [])),
            ("tcp_session_not_object", "tcp_sessions_invalid", "tcp_sessions", lambda o: o["tcp_sessions"].__setitem__("sessions", ["x"])),
            ("tcp_session_id_missing", "tcp_sessions_invalid", "tcp_sessions", lambda o: o["tcp_sessions"]["sessions"][0].pop("id")),
            ("tcp_session_duplicate", "tcp_sessions_invalid", "tcp_sessions", lambda o: o["tcp_sessions"]["sessions"].append({"id": "tcp:control:a2w", "state": "established"})),
            ("tcp_session_closed", "tcp_sessions_not_established:tcp:control:a2w", "tcp_sessions", lambda o: o["tcp_sessions"]["sessions"][0].__setitem__("state", "closed")),
            ("tcp_session_state_missing", "tcp_sessions_invalid", "tcp_sessions", lambda o: o["tcp_sessions"]["sessions"][1].pop("state")),
            ("internet_missing", "internet_unknown", "internet", lambda o: drop(o, "internet")),
            ("internet_failed", "internet_failed", "internet", lambda o: o["internet"].__setitem__("status", "failed")),
            ("internet_dns_unknown", "internet_unknown", "internet", lambda o: o["internet"].__setitem__("dns", "unknown")),
            ("internet_tcp_failed", "internet_failed", "internet", lambda o: o["internet"].__setitem__("external_tcp", "failed")),
            ("mobile_missing", "mobile_unknown", "mobile", lambda o: drop(o, "mobile")),
            ("mobile_status_unknown", "mobile_unknown", "mobile", lambda o: o["mobile"].__setitem__("status", "unknown")),
            ("mobile_samples_one", "mobile_insufficient_samples", "mobile", lambda o: o["mobile"].__setitem__("samples", 1)),
            ("mobile_samples_string", "mobile_unknown", "mobile", lambda o: o["mobile"].__setitem__("samples", "3")),
            ("mobile_counter_missing", "mobile_counter_invalid", "mobile", lambda o: o["mobile"].pop("counter_bytes", None)),
            ("mobile_counter_negative", "mobile_counter_invalid", "mobile", lambda o: o["mobile"].__setitem__("counter_bytes", -1)),
            ("mobile_counter_bool", "mobile_counter_invalid", "mobile", lambda o: o["mobile"].__setitem__("counter_bytes", True)),
            ("mobile_only_delta", "mobile_counter_invalid", "mobile", lambda o: o.__setitem__("mobile", {"status": "observed", "samples": 3, "delta_bytes": 0})),
            ("thermal_missing", "thermal_unknown", "thermal", lambda o: drop(o, "thermal")),
            ("thermal_status_unknown", "thermal_unknown", "thermal", lambda o: o["thermal"].__setitem__("status", "unknown")),
            ("thermal_level_one", "thermal_limit_exceeded", "thermal", lambda o: o["thermal"].__setitem__("level", 1)),
            ("thermal_level_negative", "thermal_limit_exceeded", "thermal", lambda o: o["thermal"].__setitem__("level", -1)),
            ("thermal_level_bool", "thermal_unknown", "thermal", lambda o: o["thermal"].__setitem__("level", False)),
            ("foreground_missing", "foreground_unknown", "foreground", lambda o: drop(o, "foreground")),
            ("foreground_status_unknown", "foreground_unknown", "foreground", lambda o: o["foreground"].__setitem__("status", "unknown")),
            ("foreground_android_background", "foreground_not_foreground:android", "foreground", lambda o: o["foreground"].__setitem__("android", "background")),
            ("foreground_windows_locked", "foreground_not_foreground:windows", "foreground", lambda o: o["foreground"].__setitem__("windows", "locked")),
            ("foreground_windows_missing", "foreground_unknown", "foreground", lambda o: o["foreground"].pop("windows", None)),
            ("permissions_missing", "android_permissions_unknown", "android_permissions", lambda o: drop(o, "android_permissions")),
            ("permission_local_denied", "android_permission_not_granted:local_network", "android_permissions", lambda o: o["android_permissions"].__setitem__("local_network", "denied")),
            ("permission_local_bool", "android_permission_not_granted:local_network", "android_permissions", lambda o: o["android_permissions"].__setitem__("local_network", True)),
            ("permission_local_bypass_value", "android_permission_not_granted:local_network", "android_permissions", lambda o: o["android_permissions"].__setitem__("local_network", "granted_by_bypass")),
            ("permission_local_unknown", "android_permissions_unknown", "android_permissions", lambda o: o["android_permissions"].__setitem__("local_network", "unknown")),
            ("permission_nearby_denied", "android_permission_not_granted:nearby_wifi_devices", "android_permissions", lambda o: o["android_permissions"].__setitem__("nearby_wifi_devices", "denied")),
            ("permission_nearby_missing", "android_permissions_unknown", "android_permissions", lambda o: o["android_permissions"].pop("nearby_wifi_devices", None)),
            ("permission_nearby_provisional", "android_permission_not_granted:nearby_wifi_devices", "android_permissions", lambda o: o["android_permissions"].__setitem__("nearby_wifi_devices", "provisional")),
            ("permission_bypass_flag", "android_permission_bypass_rejected", "android_permissions", lambda o: o["android_permissions"].__setitem__("bypass", True)),
            ("permission_auto_grant_flag", "android_permission_bypass_rejected", "android_permissions", lambda o: o["android_permissions"].__setitem__("auto_grant", True)),
            ("permission_assumed_flag", "android_permission_bypass_rejected", "android_permissions", lambda o: o["android_permissions"].__setitem__("assumed", "yes")),
        ]
        for name, expected_reason, expected_check, mutate in cases:
            with self.subTest(case=name):
                self.run_preflight_failure(mutate, expected_reason, expected_check)
                self.assert_threads_quiet(1.0)

    def test_preflight_baseline_includes_both_endpoints_and_explicit_state(self):
        watchdog, lease, collector, recorder = self.make_watchdog()
        collector.on_during = finish_after(watchdog, 1)
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "completed")
        baseline = report["session"]["baseline"]
        self.assertEqual(baseline["authorization_id"], lease.lease_id)
        self.assertEqual(set(baseline["sta"]), {"android", "windows"})
        self.assertEqual(baseline["sta"]["android"], {"ap_id": "redacted-home-ap", "channel": 100, "band": "5ghz"})
        self.assertEqual(baseline["sta"]["windows"], {"ap_id": "redacted-home-ap", "channel": 100, "band": "5ghz"})
        self.assertEqual(baseline["mobile_counter_bytes"], DEFAULT_COUNTER)
        self.assertEqual(baseline["tcp_sessions"], {"tcp:control:a2w": "established", "tcp:control:w2a": "established"})
        self.assertEqual(baseline["routes"]["android"]["default_route_id"], "route:android:wlan0")
        self.assertEqual(baseline["routes"]["windows"]["gateway_id"], "gateway:home")
        self.assertEqual(baseline["android_permissions"], {"local_network": "granted", "nearby_wifi_devices": "granted"})
        self.assertIs(report["preflight"]["verified"], True)
        names = [item["check"] for item in report["preflight"]["checks"]]
        self.assertEqual(
            names,
            [
                "observation_fresh", "monitoring", "authorization", "sta", "vpn", "routes",
                "tcp_sessions", "internet", "mobile", "thermal", "foreground", "android_permissions",
            ],
        )
        self.assertTrue(all(item["status"] == "pass" for item in report["preflight"]["checks"]))
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])

    def test_preflight_non_mapping_observation_fails_closed(self):
        for value in (None, [], "ok", 42):
            with self.subTest(value=value):
                lease = make_lease()
                recorder = CleanupRecorder()

                def collector(phase, _v=value, _lease=lease):
                    if phase == "preflight":
                        return _v
                    return make_observation(_lease.lease_id)

                watchdog = dw.DirectWatchdog(
                    role=ROLE_A, lease=lease, collect=collector,
                    cleanup_steps=recorder.steps(), policy=fast_policy(),
                )
                _, report = self.start_and_wait(watchdog)
                self.assertEqual(report["state"], "blocked")
                self.assertEqual(report["reason"], "preflight_check_failed:observation_invalid")
                self.assertEqual(checks_by_name(report["preflight"]["checks"])["observation"]["reason"], "observation_invalid")
                self.assertEqual(recorder.calls, [])
                self.assert_threads_quiet(1.0)

    def test_preflight_collector_exception_blocks(self):
        lease = make_lease()
        recorder = CleanupRecorder()
        calls = []

        def collect(phase):
            calls.append(phase)
            raise RuntimeError("collector exploded")

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "blocked")
        self.assertEqual(report["reason"], "collector_error:RuntimeError")
        self.assertIs(report["cleanup"]["attempted"], False)
        self.assertEqual(calls, ["preflight"])
        self.assertEqual(recorder.calls, [])
        self.assert_threads_quiet()

    def test_preflight_collector_stall_hits_collector_timeout_without_cleanup(self):
        lease = make_lease()
        hang = threading.Event()
        entered = threading.Event()
        recorder = CleanupRecorder()
        calls = []

        def collect(phase):
            calls.append(phase)
            if phase == "preflight":
                entered.set()
                hang.wait()
                return make_observation(lease.lease_id)
            return make_observation(lease.lease_id)

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(),
            policy=fast_policy(collector_timeout_s=0.12, preflight_timeout_s=5.0),
        )
        try:
            self.assertTrue(watchdog.start())
            report = watchdog.wait(5.0)
            self.assertIsNotNone(report)
            self.assertEqual(report["state"], "blocked")
            self.assertEqual(report["reason"], "collector_timeout")
            self.assertIs(report["cleanup"]["attempted"], False)
            self.assertEqual(recorder.calls, [])
            self.assertEqual(calls, ["preflight"])
            self.assertTrue(entered.is_set())
            self.assertLess(report["timing"]["elapsed_s"], 1.5)
        finally:
            hang.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()

    def test_preflight_deadline_expiry_thread_blocks_slow_collector(self):
        lease = make_lease()
        recorder = CleanupRecorder()

        def collect(phase):
            if phase == "preflight":
                time.sleep(0.25)
            return make_observation(lease.lease_id)

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(),
            policy=fast_policy(preflight_timeout_s=0.12, collector_timeout_s=2.0),
        )
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "blocked")
        self.assertEqual(report["reason"], "preflight_timeout")
        self.assertIn("preflight_timeout", deadline_names(report))
        self.assertIs(report["cleanup"]["attempted"], False)
        self.assertEqual(recorder.calls, [])
        self.assert_threads_quiet()

    def test_cancel_event_set_before_start_blocks_before_collection(self):
        lease = make_lease()
        cancel_event = threading.Event()
        cancel_event.set()
        recorder = CleanupRecorder()
        collector = ScriptedCollector(lease.lease_id)
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collector, cleanup_steps=recorder.steps(),
            policy=fast_policy(), cancel_event=cancel_event,
        )
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "blocked")
        self.assertEqual(report["reason"], "cancelled:cancel_event")
        self.assertEqual(report["cancel"], {"requested": True, "reason": "cancel_event", "at": report["cancel"]["at"]})
        self.assertEqual(collector.calls, [])
        self.assertEqual(recorder.calls, [])
        self.assertIs(report["lease"]["consumed"], True)
        self.assert_threads_quiet()

    def test_cancel_while_preflight_collector_hangs_blocks_without_cleanup(self):
        lease = make_lease()
        entered = threading.Event()
        release = threading.Event()
        recorder = CleanupRecorder()

        def collect(phase):
            if phase == "preflight":
                entered.set()
                release.wait()
            return make_observation(lease.lease_id)

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        try:
            self.assertTrue(watchdog.start())
            self.assertTrue(entered.wait(2.0))
            self.assertEqual(watchdog.state, dw.WatchdogState.PREFLIGHT)
            self.assertTrue(watchdog.cancel("operator cancelled preflight"))
            report = watchdog.wait(5.0)
            self.assertEqual(report["state"], "blocked")
            self.assertEqual(report["reason"], "cancelled:operator cancelled preflight")
            self.assertIs(report["cleanup"]["attempted"], False)
            self.assertEqual(recorder.calls, [])
        finally:
            release.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()


# ---------------------------------------------------------------------------
# During-session checks and aborts
# ---------------------------------------------------------------------------


class TestDuringFailures(WatchdogTestBase):
    def run_during_failure(self, mutate, expected_reason, expected_check, *, role=ROLE_A):
        lease = make_lease(role)
        bad = make_observation(lease.lease_id)
        mutate(bad)
        collector = ScriptedCollector(
            lease.lease_id,
            during=[bad, make_observation(lease.lease_id)],
        )
        recorder = CleanupRecorder()
        watchdog = dw.DirectWatchdog(
            role=role, lease=lease, collect=collector, cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "aborted")
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "during_check_failed:" + expected_reason)
        self.assertEqual(report["abort_reason"], "during_check_failed:" + expected_reason)
        self.assertIsNone(report["finish_reason"])
        self.assertEqual(report["session"]["observations_accepted"], 0)
        self.assertIs(report["preflight"]["verified"], True)
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assertEqual(collector.during_calls, 1)
        self.assertEqual(collector.restoration_calls, 1)
        check = checks_by_name(report["session"]["last_checks"])[expected_check]
        self.assertEqual(check["reason"], expected_reason)
        self.assertNotEqual(check["status"], "pass")
        return report

    def test_during_check_failures_abort_immediately_with_cleanup_and_restoration(self):
        def drop(mapping, key):
            mapping.pop(key, None)

        cases = [
            ("authorization_missing", "authorization_id_missing", "authorization", lambda o: drop(o, "authorization_id")),
            ("authorization_mismatch", "authorization_mismatch", "authorization", lambda o: o.__setitem__("authorization_id", "lease-other")),
            ("fresh_false", "observation_not_fresh", "observation_fresh", lambda o: o.__setitem__("fresh", False)),
            ("age_stale", "observation_stale", "observation_fresh", lambda o: o.__setitem__("age_ms", 15001)),
            ("age_negative", "observation_age_invalid", "observation_fresh", lambda o: o.__setitem__("age_ms", -1)),
            ("monitoring_missing", "monitoring_unknown", "monitoring", lambda o: drop(o, "monitoring")),
            ("monitoring_not_passive", "monitoring_not_passive", "monitoring", lambda o: o["monitoring"].__setitem__("passive", False)),
            ("monitoring_android_mode", "monitoring_not_passive:android", "monitoring", lambda o: o["monitoring"]["android"].__setitem__("mode", "active")),
            ("monitoring_android_ready", "monitoring_not_ready:android", "monitoring", lambda o: o["monitoring"]["android"].__setitem__("ready", False)),
            ("monitoring_windows_fresh", "monitoring_not_fresh:windows", "monitoring", lambda o: o["monitoring"]["windows"].__setitem__("fresh", False)),
            ("sta_missing", "sta_unknown", "sta", lambda o: drop(o, "sta")),
            ("sta_android_unknown", "sta_unknown:android", "sta", lambda o: o["sta"]["android"].__setitem__("status", "unknown")),
            ("sta_windows_unknown", "sta_unknown:windows", "sta", lambda o: o["sta"]["windows"].__setitem__("status", "unknown")),
            ("sta_android_ap_changed", "sta_changed:android:ap_id", "sta", lambda o: o["sta"]["android"].__setitem__("ap_id", "other-ap")),
            ("sta_windows_channel_changed", "sta_changed:windows:channel", "sta", lambda o: o["sta"]["windows"].__setitem__("channel", 36)),
            ("sta_android_band_changed", "sta_changed:android:band", "sta", lambda o: o["sta"]["android"].__setitem__("band", "2.4ghz")),
            ("sta_windows_missing_entry", "sta_unknown:windows", "sta", lambda o: o["sta"].pop("windows", None)),
            ("sta_windows_age_missing", "sta_incomplete:windows", "sta", lambda o: o["sta"]["windows"].pop("association_age_s")),
            ("vpn_missing", "vpn_unknown", "vpn", lambda o: drop(o, "vpn")),
            ("vpn_status_unknown", "vpn_unknown", "vpn", lambda o: o["vpn"].__setitem__("status", "unknown")),
            ("vpn_default_route_lost", "vpn_default_route_not_preserved", "vpn", lambda o: o["vpn"].__setitem__("default_route_via_vpn", False)),
            ("vpn_app_policy_lost", "vpn_android_app_policy_not_established", "vpn", lambda o: o["vpn"].__setitem__("android_app_policy", "revoked")),
            ("routes_missing", "routes_unknown", "routes", lambda o: drop(o, "routes")),
            ("routes_status_unknown", "routes_unknown", "routes", lambda o: o["routes"].__setitem__("status", "unknown")),
            ("routes_android_missing", "routes_incomplete:android", "routes", lambda o: o["routes"].pop("android", None)),
            ("routes_android_absent", "routes_default_route_absent:android", "routes", lambda o: o["routes"]["android"].__setitem__("internet_default_route_present", False)),
            ("routes_windows_route_changed", "routes_changed:windows:default_route_id", "routes", lambda o: o["routes"]["windows"].__setitem__("default_route_id", "route:windows:other")),
            ("routes_android_gateway_changed", "routes_changed:android:gateway_id", "routes", lambda o: o["routes"]["android"].__setitem__("gateway_id", "gateway:other")),
            ("routes_windows_gateway_empty", "routes_incomplete:windows", "routes", lambda o: o["routes"]["windows"].__setitem__("gateway_id", "")),
            ("tcp_missing", "tcp_sessions_unknown", "tcp_sessions", lambda o: drop(o, "tcp_sessions")),
            ("tcp_status_unknown", "tcp_sessions_unknown", "tcp_sessions", lambda o: o["tcp_sessions"].__setitem__("status", "unknown")),
            ("tcp_not_persistent", "tcp_sessions_not_persistent", "tcp_sessions", lambda o: o["tcp_sessions"].__setitem__("persistent", False)),
            ("tcp_sessions_empty", "tcp_sessions_empty", "tcp_sessions", lambda o: o["tcp_sessions"].__setitem__("sessions", [])),
            ("tcp_session_missing", "tcp_sessions_missing:tcp:control:w2a", "tcp_sessions", lambda o: o["tcp_sessions"]["sessions"].pop(1)),
            ("tcp_session_closed", "tcp_sessions_not_established:tcp:control:a2w", "tcp_sessions", lambda o: o["tcp_sessions"]["sessions"][0].__setitem__("state", "closed")),
            ("tcp_session_duplicate", "tcp_sessions_invalid", "tcp_sessions", lambda o: o["tcp_sessions"]["sessions"].append({"id": "tcp:control:a2w", "state": "established"})),
            ("internet_missing", "internet_unknown", "internet", lambda o: drop(o, "internet")),
            ("internet_failed", "internet_failed", "internet", lambda o: o["internet"].__setitem__("status", "failed")),
            ("internet_dns_unknown", "internet_unknown", "internet", lambda o: o["internet"].__setitem__("dns", "unknown")),
            ("internet_tcp_failed", "internet_failed", "internet", lambda o: o["internet"].__setitem__("external_tcp", "failed")),
            ("mobile_missing", "mobile_unknown", "mobile", lambda o: drop(o, "mobile")),
            ("mobile_status_unknown", "mobile_unknown", "mobile", lambda o: o["mobile"].__setitem__("status", "unknown")),
            ("mobile_growth_by_one", "mobile_growth_detected", "mobile", lambda o: o["mobile"].__setitem__("counter_bytes", DEFAULT_COUNTER + 1)),
            ("mobile_counter_dropped", "mobile_growth_detected", "mobile", lambda o: o["mobile"].__setitem__("counter_bytes", DEFAULT_COUNTER - 1000)),
            ("mobile_samples_one", "mobile_insufficient_samples", "mobile", lambda o: o["mobile"].__setitem__("samples", 1)),
            ("mobile_counter_missing", "mobile_counter_invalid", "mobile", lambda o: o["mobile"].pop("counter_bytes")),
            ("mobile_counter_bool", "mobile_counter_invalid", "mobile", lambda o: o["mobile"].__setitem__("counter_bytes", True)),
            ("mobile_delta_zero_without_counter", "mobile_counter_invalid", "mobile", lambda o: o.__setitem__("mobile", {"status": "observed", "samples": 3, "delta_bytes": 0})),
            ("thermal_missing", "thermal_unknown", "thermal", lambda o: drop(o, "thermal")),
            ("thermal_status_unknown", "thermal_unknown", "thermal", lambda o: o["thermal"].__setitem__("status", "unknown")),
            ("thermal_level_one", "thermal_limit_exceeded", "thermal", lambda o: o["thermal"].__setitem__("level", 1)),
            ("thermal_level_negative", "thermal_limit_exceeded", "thermal", lambda o: o["thermal"].__setitem__("level", -1)),
            ("foreground_missing", "foreground_unknown", "foreground", lambda o: drop(o, "foreground")),
            ("foreground_status_unknown", "foreground_unknown", "foreground", lambda o: o["foreground"].__setitem__("status", "unknown")),
            ("foreground_android_background", "foreground_not_foreground:android", "foreground", lambda o: o["foreground"].__setitem__("android", "background")),
            ("foreground_windows_locked", "foreground_not_foreground:windows", "foreground", lambda o: o["foreground"].__setitem__("windows", "locked")),
            ("foreground_android_missing", "foreground_unknown", "foreground", lambda o: o["foreground"].pop("android")),
            ("permissions_missing", "android_permissions_unknown", "android_permissions", lambda o: drop(o, "android_permissions")),
            ("permission_local_denied", "android_permission_not_granted:local_network", "android_permissions", lambda o: o["android_permissions"].__setitem__("local_network", "denied")),
            ("permission_nearby_denied", "android_permission_not_granted:nearby_wifi_devices", "android_permissions", lambda o: o["android_permissions"].__setitem__("nearby_wifi_devices", "denied")),
            ("permission_nearby_unknown", "android_permissions_unknown", "android_permissions", lambda o: o["android_permissions"].__setitem__("nearby_wifi_devices", "unknown")),
            ("permission_nearby_provisional", "android_permission_not_granted:nearby_wifi_devices", "android_permissions", lambda o: o["android_permissions"].__setitem__("nearby_wifi_devices", "provisional")),
            ("permission_nearby_missing", "android_permissions_unknown", "android_permissions", lambda o: o["android_permissions"].pop("nearby_wifi_devices")),
            ("permission_bypass_flag", "android_permission_bypass_rejected", "android_permissions", lambda o: o["android_permissions"].__setitem__("bypass_permissions", True)),
            ("permission_assumed_flag", "android_permission_bypass_rejected", "android_permissions", lambda o: o["android_permissions"].__setitem__("assumed", True)),
        ]
        for name, expected_reason, expected_check, mutate in cases:
            with self.subTest(case=name):
                self.run_during_failure(mutate, expected_reason, expected_check)
                self.assert_threads_quiet(1.0)

    def test_during_authorization_mismatch_for_windows_go_role(self):
        report = self.run_during_failure(
            lambda o: o.__setitem__("authorization_id", "lease-from-another-stage"),
            "authorization_mismatch",
            "authorization",
            role=ROLE_W,
        )
        self.assertEqual(report["stage"], "B2")
        self.assertEqual(report["role"], ROLE_W)

    def test_during_not_mapping_and_collector_exception_fail_closed(self):
        for mode in ("non_mapping", "exception"):
            with self.subTest(mode=mode):
                lease = make_lease()
                recorder = CleanupRecorder()
                calls = []

                def collect(phase, _mode=mode, _lease=lease):
                    calls.append(phase)
                    if phase == "during":
                        if _mode == "exception":
                            raise RuntimeError("boom")
                        return None
                    if phase == "preflight":
                        return make_observation(_lease.lease_id)
                    return make_restoration_observation()

                watchdog = dw.DirectWatchdog(
                    role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(), policy=fast_policy(),
                )
                _, report = self.start_and_wait(watchdog)
                self.assertEqual(report["state"], "aborted")
                self.assertIs(report["ok"], False)
                if mode == "non_mapping":
                    self.assertEqual(report["reason"], "during_check_failed:observation_invalid")
                    self.assertEqual(checks_by_name(report["session"]["last_checks"])["observation"]["reason"], "observation_invalid")
                else:
                    self.assertEqual(report["reason"], "collector_error:RuntimeError")
                self.assertIs(report["cleanup"]["verified"], True)
                self.assertIs(report["restoration"]["verified"], True)
                self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
                self.assertEqual(calls, ["preflight", "during", "restoration"])
                self.assert_threads_quiet()

    def test_extra_tcp_session_does_not_break_baseline_persistence(self):
        lease = make_lease()
        during = make_observation(lease.lease_id)
        during["tcp_sessions"]["sessions"].append({"id": "tcp:extra:new", "state": "established"})
        collector = ScriptedCollector(lease.lease_id, during=[during])
        watchdog, _, collector, _ = self.make_watchdog(lease=lease, collector=collector)
        collector.on_during = finish_after(watchdog, 2)
        _, report = self.start_and_wait(watchdog)
        self.assertEqual(report["state"], "completed")
        self.assertEqual(report["session"]["observations_accepted"], 2)
        self.assert_threads_quiet()

    def test_continuous_polling_accepts_multiple_observations_and_completes(self):
        watchdog, lease, collector, recorder = self.make_watchdog()
        collector.on_during = finish_after(watchdog, 4)
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "completed")
        self.assertIs(report["ok"], True)
        self.assertIsNone(report["reason"])
        self.assertIsNone(report["abort_reason"])
        self.assertEqual(report["finish_reason"], "finished_by_caller")
        self.assertEqual(report["stage"], "B1")
        self.assertEqual(report["role"], ROLE_A)
        self.assertEqual(report["scope"], dw.LEASE_SCOPE)
        self.assertEqual(report["stage_c_eligibility"], {"eligible": False, "reason": "connection_diagnostic_only"})
        self.assertIs(report["hardware_access"], False)
        self.assertIs(report["network_access"], False)
        self.assertIs(report["live_platform_connection"], False)
        self.assertEqual(report["session"]["observations_accepted"], 4)
        self.assertIs(report["preflight"]["verified"], True)
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertEqual([step["status"] for step in report["cleanup"]["steps"]], ["released", "released"])
        self.assertIs(report["restoration"]["verified"], True)
        self.assertIs(report["restoration"]["attempted"], True)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assertEqual(collector.calls[0], "preflight")
        self.assertEqual(collector.calls[-1], "restoration")
        self.assertEqual(collector.calls.count("restoration"), 1)
        self.assertGreaterEqual(collector.during_calls, 4)
        self.assertTrue(all(check["status"] == "pass" for check in report["session"]["last_checks"]))
        during_check_names = [item["check"] for item in report["session"]["last_checks"]]
        self.assertIn("authorization", during_check_names)
        restoration_check_names = [item["check"] for item in report["restoration"]["checks"]]
        self.assertNotIn("authorization", restoration_check_names)
        self.assertIn("direct_residuals", restoration_check_names)
        self.assertIn("trial_pairings", restoration_check_names)
        # Cleanup is verified before restoration starts.
        events = report["events"]
        last_cleanup_index = max(
            index for index, event in enumerate(events)
            if event["event"] in ("cleanup_step", "cleanup_verified")
        )
        restoration_index = next(index for index, event in enumerate(events) if event["event"] == "restoration_started")
        self.assertLess(last_cleanup_index, restoration_index)
        # Report is plain JSON.
        encoded = json.dumps(report, sort_keys=True)
        self.assertEqual(json.loads(encoded)["state"], "completed")
        self.assert_threads_quiet()

    def test_multiple_observations_refreshed_by_slow_but_responsive_collector(self):
        watchdog, lease, collector, recorder = self.make_watchdog(policy=fast_policy(
            observation_ttl_s=0.4, poll_interval_s=0.01, collector_timeout_s=0.5,
        ))
        collector.during_sleep = 0.02
        collector.on_during = finish_after(watchdog, 3)
        _, report = self.start_and_wait(watchdog)
        self.assertEqual(report["state"], "completed")
        self.assertEqual(report["session"]["observations_accepted"], 3)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assert_threads_quiet()

    def test_finish_while_first_observation_in_flight_waits_for_acceptance(self):
        watchdog, lease, collector, _ = self.make_watchdog()
        collector.during_sleep = 0.05
        self.assertTrue(watchdog.start())
        self.assertTrue(watchdog.wait_for_state(dw.WatchdogState.RUNNING, 2.0))
        self.assertTrue(watchdog.finish())
        self.assertFalse(watchdog.finish())
        report = watchdog.wait(5.0)
        watchdog.join(1.0)
        self.assertEqual(report["state"], "completed")
        self.assertGreaterEqual(report["session"]["observations_accepted"], 1)
        self.assertEqual(report["finish_reason"], "finished_by_caller")
        self.assert_threads_quiet()

    def test_session_limit_expiry_aborts_even_with_good_observations(self):
        watchdog, lease, collector, recorder = self.make_watchdog(policy=fast_policy(
            session_limit_s=0.22, observation_ttl_s=0.6, poll_interval_s=0.02, collector_timeout_s=0.3,
        ))
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "aborted")
        self.assertEqual(report["reason"], "session_limit_expired")
        self.assertIn("session_limit_expired", deadline_names(report))
        self.assertGreaterEqual(report["session"]["observations_accepted"], 1)
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assert_threads_quiet()

    def test_hanging_during_collector_aborts_on_collector_timeout(self):
        lease = make_lease()
        hang = threading.Event()
        entered = threading.Event()
        recorder = CleanupRecorder()

        def collect(phase):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                entered.set()
                hang.wait()
                return make_observation(lease.lease_id)
            return make_restoration_observation()

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(),
            policy=fast_policy(observation_ttl_s=2.0, collector_timeout_s=0.12, poll_interval_s=0.02),
        )
        try:
            self.assertTrue(watchdog.start())
            report = watchdog.wait(5.0)
            self.assertIsNotNone(report)
            self.assertEqual(report["state"], "aborted")
            self.assertEqual(report["reason"], "collector_timeout")
            self.assertIs(report["cleanup"]["verified"], True)
            self.assertIs(report["restoration"]["verified"], True)
            self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
            self.assertTrue(entered.is_set())
        finally:
            hang.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()

    def test_hanging_during_collector_aborts_at_observation_ttl_by_deadline_thread(self):
        lease = make_lease()
        hang = threading.Event()
        entered = threading.Event()
        recorder = CleanupRecorder()

        def collect(phase):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                entered.set()
                hang.wait()
                return make_observation(lease.lease_id)
            return make_restoration_observation()

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(),
            policy=fast_policy(observation_ttl_s=0.16, poll_interval_s=0.02, collector_timeout_s=5.0, session_limit_s=5.0),
        )
        try:
            self.assertTrue(watchdog.start())
            self.assertFalse(watchdog.wait_for_state(dw.WatchdogState.COMPLETED, 0.05))
            report = watchdog.wait(5.0)
            self.assertIsNotNone(report)
            # The worker is still blocked, yet the deadline thread expired the
            # observation TTL and the watchdog reached a terminal state.
            self.assertFalse(hang.is_set())
            self.assertTrue(entered.is_set())
            self.assertEqual(report["state"], "aborted")
            self.assertEqual(report["reason"], "observation_expired")
            self.assertIn("observation_expired", deadline_names(report))
            self.assertEqual(deadline_names(watchdog.expired_deadlines), ["observation_expired"])
            self.assertIs(report["cleanup"]["verified"], True)
            self.assertIs(report["restoration"]["verified"], True)
            self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
            self.assertGreaterEqual(report["timing"]["elapsed_s"], 0.12)
            self.assertLess(report["timing"]["elapsed_s"], 2.0)
        finally:
            hang.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()

    def test_cancel_from_collector_callback_aborts_session(self):
        watchdog, lease, collector, recorder = self.make_watchdog()
        collector.on_during = lambda number, col: watchdog.cancel("operator cancel") if number >= 2 else None
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "aborted")
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "cancelled:operator cancel")
        self.assertEqual(report["cancel"]["reason"], "operator cancel")
        self.assertIs(report["cancel"]["requested"], True)
        self.assertEqual(report["session"]["observations_accepted"], 1)
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertEqual(collector.during_calls, 2)
        self.assertEqual(collector.restoration_calls, 1)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assert_threads_quiet()

    def test_cancel_from_another_thread_unblocks_hanging_during_collector(self):
        lease = make_lease()
        entered = threading.Event()
        hang = threading.Event()
        recorder = CleanupRecorder()

        def collect(phase):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                entered.set()
                hang.wait()
                return make_observation(lease.lease_id)
            return make_restoration_observation()

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(),
            policy=fast_policy(observation_ttl_s=5.0, collector_timeout_s=5.0, session_limit_s=5.0),
        )
        try:
            self.assertTrue(watchdog.start())
            self.assertTrue(watchdog.wait_for_state(dw.WatchdogState.RUNNING, 2.0))
            self.assertTrue(entered.wait(2.0))
            started_cancel = time.monotonic()
            self.assertTrue(watchdog.cancel("operator cancel"))
            self.assertFalse(watchdog.cancel("duplicate cancel"))
            report = watchdog.wait(5.0)
            self.assertIsNotNone(report)
            self.assertEqual(report["state"], "aborted")
            self.assertEqual(report["reason"], "cancelled:operator cancel")
            self.assertIs(report["cleanup"]["verified"], True)
            self.assertIs(report["restoration"]["verified"], True)
            self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
            self.assertLess(time.monotonic() - started_cancel, 2.0)
        finally:
            hang.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()

    def test_cancel_event_mid_run_aborts_with_cancel_event_reason(self):
        lease = make_lease()
        cancel_event = threading.Event()
        collector = ScriptedCollector(lease.lease_id)

        def on_during(number, col):
            if number >= 2:
                cancel_event.set()

        collector.on_during = on_during
        recorder = CleanupRecorder()
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collector, cleanup_steps=recorder.steps(),
            policy=fast_policy(), cancel_event=cancel_event,
        )
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "aborted")
        self.assertEqual(report["reason"], "cancelled:cancel_event")
        self.assertEqual(report["cancel"]["reason"], "cancel_event")
        self.assertIn(report["session"]["observations_accepted"], (1, 2))
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assert_threads_quiet()

    def test_cancel_during_cleanup_and_restoration_is_recorded_but_does_not_skip_shutdown(self):
        # Orderly finish, then cancel during the cleanup callback: cleanup and
        # restoration must still complete and the orderly outcome is retained.
        lease = make_lease()
        holder = {}

        def cleanup_callback():
            holder["watchdog"].cancel("late cancel during cleanup")
            holder["cancel_return"] = holder["watchdog"].cancel("second late cancel")
            return "released"

        steps = [dw.CleanupStep(name="trial:group", kind="resource", callback=cleanup_callback)]
        collector = ScriptedCollector(lease.lease_id)
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collector, cleanup_steps=steps, policy=fast_policy(),
        )
        holder["watchdog"] = watchdog
        collector.on_during = finish_after(watchdog, 1)
        _, report = self.start_and_wait(watchdog)
        self.assertEqual(report["state"], "completed")
        self.assertIs(report["ok"], True)
        self.assertIs(report["cancel"]["requested"], True)
        self.assertEqual(report["cancel"]["reason"], "late cancel during cleanup")
        self.assertIsNone(report["abort_reason"])
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertEqual(collector.restoration_calls, 1)
        self.assertFalse(holder["cancel_return"])
        self.assert_threads_quiet()


    def test_failure_on_later_observation_aborts_after_earlier_accepted_observations(self):
        for field in ("authorization", "sta", "vpn", "routes", "tcp_sessions", "internet", "mobile", "thermal", "foreground", "android_permissions"):
            with self.subTest(field=field):
                lease = make_lease()
                good = make_observation(lease.lease_id)
                bad = make_observation(lease.lease_id)
                if field == "authorization":
                    bad["authorization_id"] = "lease-other"
                    expected = "during_check_failed:authorization_mismatch"
                elif field == "sta":
                    bad["sta"]["windows"]["ap_id"] = "roamed-ap"
                    expected = "during_check_failed:sta_changed:windows:ap_id"
                elif field == "vpn":
                    bad["vpn"]["default_route_via_vpn"] = False
                    expected = "during_check_failed:vpn_default_route_not_preserved"
                elif field == "routes":
                    bad["routes"]["android"]["gateway_id"] = "gateway:other"
                    expected = "during_check_failed:routes_changed:android:gateway_id"
                elif field == "tcp_sessions":
                    bad["tcp_sessions"]["sessions"][0]["state"] = "closed"
                    expected = "during_check_failed:tcp_sessions_not_established:tcp:control:a2w"
                elif field == "internet":
                    bad["internet"]["dns"] = "failed"
                    expected = "during_check_failed:internet_failed"
                elif field == "mobile":
                    bad["mobile"]["counter_bytes"] = DEFAULT_COUNTER + 1
                    expected = "during_check_failed:mobile_growth_detected"
                elif field == "thermal":
                    bad["thermal"]["level"] = 1
                    expected = "during_check_failed:thermal_limit_exceeded"
                elif field == "foreground":
                    bad["foreground"]["android"] = "background"
                    expected = "during_check_failed:foreground_not_foreground:android"
                else:
                    bad["android_permissions"]["nearby_wifi_devices"] = "denied"
                    expected = "during_check_failed:android_permission_not_granted:nearby_wifi_devices"
                collector = ScriptedCollector(lease.lease_id, during=[good, bad, make_observation(lease.lease_id)])
                recorder = CleanupRecorder()
                watchdog = dw.DirectWatchdog(
                    role=ROLE_A, lease=lease, collect=collector, cleanup_steps=recorder.steps(), policy=fast_policy(),
                )
                _, report = self.start_and_wait(watchdog)
                self.assertEqual(report["state"], "aborted")
                self.assertEqual(report["reason"], expected)
                self.assertEqual(report["session"]["observations_accepted"], 1)
                self.assertEqual(collector.during_calls, 2)
                self.assertIs(report["cleanup"]["verified"], True)
                self.assertIs(report["restoration"]["verified"], True)
                self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
                self.assert_threads_quiet(1.0)


# ---------------------------------------------------------------------------
# Cleanup: registration, results, faults, deadlines, ordering
# ---------------------------------------------------------------------------


class TestCleanup(WatchdogTestBase):
    def test_cleanup_success_result_forms(self):
        specs = [
            ("trial:r-bool", "resource", True),
            ("trial:r-str", "resource", "released"),
            ("trial:p-absent", "pairing", "absent"),
            ("trial:r-result-ok", "resource", dw.CleanupResult("released", "done")),
            ("trial:p-result-absent", "pairing", dw.CleanupResult("absent", "gone")),
        ]
        watchdog, lease, collector, recorder = self.make_watchdog(cleanup_specs=specs)
        collector.on_during = finish_after(watchdog, 1)
        _, report = self.start_and_wait(watchdog)
        self.assertEqual(report["state"], "completed")
        self.assertIs(report["ok"], True)
        self.assertIs(report["cleanup"]["verified"], True)
        steps = report["cleanup"]["steps"]
        self.assertEqual([step["name"] for step in steps], [name for name, _, _ in specs])
        self.assertEqual([step["kind"] for step in steps], ["resource", "resource", "pairing", "resource", "pairing"])
        self.assertEqual([step["status"] for step in steps], ["released", "released", "absent", "released", "absent"])
        self.assertEqual([step["detail"] for step in steps], ["", "", "", "done", "gone"])
        self.assertEqual(recorder.calls, [name for name, _, _ in specs])
        self.assertIs(report["restoration"]["verified"], True)
        self.assert_threads_quiet()

    def test_restoration_observation_may_include_authorization_but_does_not_need_it(self):
        lease = make_lease()
        restoration = make_restoration_observation(include_authorization=lease.lease_id)
        collector = ScriptedCollector(lease.lease_id, restoration=restoration)
        watchdog, lease, collector, _ = self.make_watchdog(lease=lease, collector=collector)
        collector.on_during = finish_after(watchdog, 1)
        _, report = self.start_and_wait(watchdog)
        self.assertEqual(report["state"], "completed")
        self.assertIs(report["restoration"]["verified"], True)
        self.assert_threads_quiet()

    def test_cleanup_failure_result_forms(self):
        cases = [
            ("false", False, "failed", "callback_reported_failure"),
            ("none", None, "failed", "callback_reported_failure"),
            ("failed_str", "failed", "failed", "callback_reported_failure"),
            ("garbage_str", "maybe", "failed", "unknown_result"),
            ("int", 7, "failed", "unknown_result"),
            ("cleanup_result_failed", dw.CleanupResult("failed", "busy"), "failed", "busy"),
            ("exception_runtime", RuntimeError("boom"), "failed", "exception:RuntimeError"),
            ("exception_value", ValueError("bad"), "failed", "exception:ValueError"),
        ]
        for name, behavior, expected_status, expected_detail in cases:
            with self.subTest(case=name):
                specs = [("trial:thing", "resource", behavior)]
                watchdog, lease, collector, recorder = self.make_watchdog(cleanup_specs=specs)
                collector.on_during = finish_after(watchdog, 1)
                _, report = self.start_and_wait(watchdog)
                self.assertEqual(report["state"], "cleanup_failed")
                self.assertIs(report["ok"], False)
                self.assertEqual(report["reason"], "cleanup_failed")
                self.assertIsNone(report["abort_reason"])
                self.assertEqual(report["finish_reason"], "finished_by_caller")
                self.assertIs(report["cleanup"]["attempted"], True)
                self.assertIs(report["cleanup"]["verified"], False)
                step = report["cleanup"]["steps"][0]
                self.assertEqual((step["status"], step["detail"]), (expected_status, expected_detail))
                self.assertIs(report["restoration"]["attempted"], False)
                self.assertIs(report["restoration"]["verified"], False)
                self.assertEqual(report["restoration"]["failure_reason"], None)
                self.assertEqual(collector.restoration_calls, 0)
                self.assertEqual(recorder.calls, ["trial:thing"])
                self.assert_threads_quiet()

    def test_cleanup_failure_during_abort_preserves_abort_reason(self):
        lease = make_lease()
        bad = make_observation(lease.lease_id)
        bad["vpn"]["default_route_via_vpn"] = False
        collector = ScriptedCollector(lease.lease_id, during=[bad])
        recorder = CleanupRecorder([("trial:group", "resource", False), ("trial:pairing", "pairing", "released")])
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collector, cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        _, report = self.start_and_wait(watchdog)
        self.assertEqual(report["state"], "cleanup_failed")
        self.assertEqual(report["reason"], "cleanup_failed")
        self.assertEqual(report["abort_reason"], "during_check_failed:vpn_default_route_not_preserved")
        self.assertIs(report["cleanup"]["verified"], False)
        self.assertEqual([step["status"] for step in report["cleanup"]["steps"]], ["failed", "released"])
        self.assertIs(report["restoration"]["attempted"], False)
        self.assertEqual(collector.restoration_calls, 0)
        # A later cleanup step still runs after an earlier step fails.
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assert_threads_quiet()

    def test_stalled_cleanup_callback_times_out_and_next_step_runs(self):
        hang = threading.Event()
        specs = [("trial:hang", "resource", hang), ("trial:after", "pairing", "released")]
        watchdog, lease, collector, recorder = self.make_watchdog(
            cleanup_specs=specs,
            policy=fast_policy(cleanup_step_timeout_s=0.1, cleanup_timeout_s=1.0),
        )
        collector.on_during = finish_after(watchdog, 1)
        try:
            started, report = self.start_and_wait(watchdog)
            self.assertTrue(started)
            self.assertEqual(report["state"], "cleanup_failed")
            self.assertEqual(report["reason"], "cleanup_failed")
            self.assertIs(report["cleanup"]["verified"], False)
            steps = report["cleanup"]["steps"]
            self.assertEqual(steps[0]["status"], "timeout")
            self.assertEqual(steps[0]["detail"], "cleanup_callback_timeout")
            self.assertEqual((steps[1]["status"], steps[1]["detail"]), ("released", ""))
            self.assertEqual(recorder.calls, ["trial:hang", "trial:after"])
            self.assertIs(report["restoration"]["attempted"], False)
            self.assertEqual(collector.restoration_calls, 0)
            self.assertFalse(hang.is_set())
            self.assertLess(report["timing"]["elapsed_s"], 1.0)
        finally:
            hang.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()

    def test_cleanup_global_deadline_marks_step_timeout_and_remaining_not_attempted(self):
        # Each step hangs.  Step 1 ends at its 0.10 s timeout, step 2 ends at
        # its 0.10 s timeout (~0.20 s), step 3 starts before the 0.25 s cleanup
        # deadline and is cut off by it, and step 4 is never attempted.
        hangs = [threading.Event() for _ in range(4)]
        specs = [("trial:hang-%d" % index, "resource", event) for index, event in enumerate(hangs)]
        watchdog, lease, collector, recorder = self.make_watchdog(
            cleanup_specs=specs,
            policy=fast_policy(cleanup_step_timeout_s=0.1, cleanup_timeout_s=0.25),
        )
        collector.on_during = finish_after(watchdog, 1)
        try:
            started, report = self.start_and_wait(watchdog)
            self.assertTrue(started)
            self.assertEqual(report["state"], "cleanup_failed")
            self.assertIs(report["cleanup"]["verified"], False)
            steps = report["cleanup"]["steps"]
            self.assertEqual(
                [step["status"] for step in steps],
                ["timeout", "timeout", "timeout", "not_attempted"],
            )
            self.assertEqual(steps[0]["detail"], "cleanup_callback_timeout")
            self.assertEqual(steps[1]["detail"], "cleanup_callback_timeout")
            self.assertEqual(steps[2]["detail"], "cleanup_deadline_expired")
            self.assertEqual(steps[3]["detail"], "cleanup_deadline_expired")
            self.assertIn("cleanup_timeout", deadline_names(report))
            self.assertEqual(recorder.calls, ["trial:hang-0", "trial:hang-1", "trial:hang-2"])
            self.assertIs(report["restoration"]["attempted"], False)
            self.assertEqual(collector.restoration_calls, 0)
            self.assertFalse(any(event.is_set() for event in hangs))
        finally:
            for event in hangs:
                event.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()

    def test_empty_cleanup_registry_is_verified_vacuously(self):
        watchdog, lease, collector, recorder = self.make_watchdog(cleanup_specs=[])
        collector.on_during = finish_after(watchdog, 1)
        _, report = self.start_and_wait(watchdog)
        self.assertEqual(report["state"], "completed")
        self.assertIs(report["cleanup"]["attempted"], True)
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertEqual(report["cleanup"]["steps"], [])
        self.assertIs(report["restoration"]["verified"], True)
        self.assert_threads_quiet()

    def test_cleanup_step_registration_is_strict(self):
        callback = lambda: "released"
        with self.assertRaises(dw.WatchdogConfigError):
            dw.CleanupStep(name="", kind="resource", callback=callback)
        with self.assertRaises(dw.WatchdogConfigError):
            dw.CleanupStep(name="trial:x", kind="profile", callback=callback)
        with self.assertRaises(dw.WatchdogConfigError):
            dw.CleanupStep(name="trial:x", kind="resource", callback=None)
        with self.assertRaises(dw.WatchdogConfigError) as caught:
            dw.CleanupStep(name="existing:home-ap-profile", kind="pairing", callback=callback, trial_created=False)
        self.assertEqual(str(caught.exception), "only_trial_created_resources_may_be_released")
        with self.assertRaises(dw.WatchdogConfigError):
            dw.CleanupResult("vanished")
        with self.assertRaises(dw.WatchdogConfigError):
            dw.CleanupResult("released", detail=123)
        step = dw.CleanupStep(name="trial:x", kind="pairing", callback=callback)
        with self.assertRaises(dw.WatchdogConfigError):
            dw.DirectWatchdog(role=ROLE_A, lease=None, collect=callback, cleanup_steps=[step, step])
        with self.assertRaises(dw.WatchdogConfigError):
            dw.DirectWatchdog(role=ROLE_A, lease=None, collect=callback, cleanup_steps=[{"name": "trial:x"}])

    def test_watchdog_configuration_validation(self):
        collect = lambda phase: make_observation()
        good_lease = make_lease()
        with self.assertRaises(dw.WatchdogConfigError):
            dw.DirectWatchdog(role="stage_c", lease=good_lease, collect=collect)
        with self.assertRaises(dw.WatchdogConfigError):
            dw.DirectWatchdog(role=ROLE_A, lease=good_lease, collect=None)
        with self.assertRaises(dw.WatchdogConfigError):
            dw.DirectWatchdog(role=ROLE_A, lease=good_lease, collect=collect, clock="tick")
        with self.assertRaises(dw.WatchdogConfigError):
            dw.DirectWatchdog(role=ROLE_A, lease="lease", collect=collect)
        with self.assertRaises(dw.WatchdogConfigError):
            dw.DirectWatchdog(role=ROLE_A, lease=good_lease, collect=collect, cancel_event=object())
        with self.assertRaises(dw.WatchdogConfigError):
            dw.DirectWatchdog(role=ROLE_A, lease=good_lease, collect=collect, policy={"observation_ttl_s": 1})
        bad_policies = [
            dict(observation_ttl_s=0),
            dict(observation_ttl_s=-1),
            dict(observation_ttl_s=True),
            dict(observation_ttl_s=float("nan")),
            dict(observation_ttl_s=float("inf")),
            dict(poll_interval_s=1.0, observation_ttl_s=1.0),
            dict(poll_interval_s=2.0, observation_ttl_s=1.0),
            dict(collector_timeout_s=0),
            dict(preflight_timeout_s=-0.1),
            dict(session_limit_s="10"),
            dict(cleanup_timeout_s=float("inf")),
            dict(cleanup_step_timeout_s=False),
            dict(restoration_timeout_s=0),
            dict(max_thermal_level=-1),
            dict(max_thermal_level=1.5),
            dict(max_thermal_level=True),
        ]
        for overrides in bad_policies:
            with self.subTest(overrides=overrides):
                with self.assertRaises(dw.WatchdogConfigError):
                    dw.WatchdogPolicy(**overrides)


# ---------------------------------------------------------------------------
# Restoration phase and failures
# ---------------------------------------------------------------------------


class TestRestorationFailures(WatchdogTestBase):
    def run_restoration_failure(self, mutate, expected_reason, expected_check):
        lease = make_lease()
        restoration = make_restoration_observation()
        mutate(restoration)
        collector = ScriptedCollector(lease.lease_id, restoration=restoration)
        recorder = CleanupRecorder()
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collector, cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        collector.on_during = finish_after(watchdog, 1)
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "restoration_failed")
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "restoration_check_failed:" + expected_reason)
        self.assertIsNone(report["abort_reason"])
        self.assertEqual(report["finish_reason"], "finished_by_caller")
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assertIs(report["restoration"]["attempted"], True)
        self.assertIs(report["restoration"]["verified"], False)
        self.assertEqual(report["restoration"]["failure_reason"], "restoration_check_failed:" + expected_reason)
        self.assertEqual(collector.restoration_calls, 1)
        check = checks_by_name(report["restoration"]["checks"])[expected_check]
        self.assertEqual(check["reason"], expected_reason)
        self.assertNotEqual(check["status"], "pass")
        return report

    def test_restoration_check_failures_are_verified_separately(self):
        def drop(mapping, key):
            mapping.pop(key, None)

        cases = [
            ("fresh_false", "observation_not_fresh", "observation_fresh", lambda o: o.__setitem__("fresh", False)),
            ("age_stale", "observation_stale", "observation_fresh", lambda o: o.__setitem__("age_ms", 15001)),
            ("age_bool", "observation_age_invalid", "observation_fresh", lambda o: o.__setitem__("age_ms", False)),
            ("monitoring_missing", "monitoring_unknown", "monitoring", lambda o: drop(o, "monitoring")),
            ("monitoring_windows_not_ready", "monitoring_not_ready:windows", "monitoring", lambda o: o["monitoring"]["windows"].__setitem__("ready", False)),
            ("monitoring_android_mode", "monitoring_not_passive:android", "monitoring", lambda o: o["monitoring"]["android"].__setitem__("mode", "active")),
            ("sta_missing", "sta_unknown", "sta", lambda o: drop(o, "sta")),
            ("sta_android_unknown", "sta_unknown:android", "sta", lambda o: o["sta"]["android"].__setitem__("status", "unknown")),
            ("sta_windows_unknown", "sta_unknown:windows", "sta", lambda o: o["sta"]["windows"].__setitem__("status", "unknown")),
            ("sta_android_ap_changed", "sta_changed:android:ap_id", "sta", lambda o: o["sta"]["android"].__setitem__("ap_id", "other-ap")),
            ("sta_windows_channel_changed", "sta_changed:windows:channel", "sta", lambda o: o["sta"]["windows"].__setitem__("channel", 36)),
            ("sta_android_band_changed", "sta_changed:android:band", "sta", lambda o: o["sta"]["android"].__setitem__("band", "2.4ghz")),
            ("sta_windows_age_missing", "sta_incomplete:windows", "sta", lambda o: o["sta"]["windows"].pop("association_age_s")),
            ("vpn_missing", "vpn_unknown", "vpn", lambda o: drop(o, "vpn")),
            ("vpn_status_unknown", "vpn_unknown", "vpn", lambda o: o["vpn"].__setitem__("status", "unknown")),
            ("vpn_default_lost", "vpn_default_route_not_preserved", "vpn", lambda o: o["vpn"].__setitem__("default_route_via_vpn", False)),
            ("vpn_app_policy_lost", "vpn_android_app_policy_not_established", "vpn", lambda o: o["vpn"].__setitem__("android_app_policy", "missing")),
            ("routes_status_unknown", "routes_unknown", "routes", lambda o: o["routes"].__setitem__("status", "unknown")),
            ("routes_android_absent", "routes_default_route_absent:android", "routes", lambda o: o["routes"]["android"].__setitem__("internet_default_route_present", False)),
            ("routes_windows_changed", "routes_changed:windows:default_route_id", "routes", lambda o: o["routes"]["windows"].__setitem__("default_route_id", "route:windows:other")),
            ("routes_android_gateway_changed", "routes_changed:android:gateway_id", "routes", lambda o: o["routes"]["android"].__setitem__("gateway_id", "gateway:other")),
            ("routes_android_missing", "routes_incomplete:android", "routes", lambda o: o["routes"].pop("android")),
            ("tcp_status_unknown", "tcp_sessions_unknown", "tcp_sessions", lambda o: o["tcp_sessions"].__setitem__("status", "unknown")),
            ("tcp_not_persistent", "tcp_sessions_not_persistent", "tcp_sessions", lambda o: o["tcp_sessions"].__setitem__("persistent", False)),
            ("tcp_sessions_empty", "tcp_sessions_empty", "tcp_sessions", lambda o: o["tcp_sessions"].__setitem__("sessions", [])),
            ("tcp_session_missing", "tcp_sessions_missing:tcp:control:a2w", "tcp_sessions", lambda o: o["tcp_sessions"]["sessions"].pop(0)),
            ("tcp_session_closed", "tcp_sessions_not_established:tcp:control:w2a", "tcp_sessions", lambda o: o["tcp_sessions"]["sessions"][1].__setitem__("state", "closed")),
            ("tcp_session_duplicate", "tcp_sessions_invalid", "tcp_sessions", lambda o: o["tcp_sessions"]["sessions"].append({"id": "tcp:control:a2w", "state": "established"})),
            ("internet_failed", "internet_failed", "internet", lambda o: o["internet"].__setitem__("status", "failed")),
            ("internet_dns_unknown", "internet_unknown", "internet", lambda o: o["internet"].__setitem__("dns", "unknown")),
            ("internet_tcp_failed", "internet_failed", "internet", lambda o: o["internet"].__setitem__("external_tcp", "failed")),
            ("mobile_missing", "mobile_unknown", "mobile", lambda o: drop(o, "mobile")),
            ("mobile_growth_by_one", "mobile_growth_detected", "mobile", lambda o: o["mobile"].__setitem__("counter_bytes", DEFAULT_COUNTER + 1)),
            ("mobile_counter_dropped", "mobile_growth_detected", "mobile", lambda o: o["mobile"].__setitem__("counter_bytes", DEFAULT_COUNTER - 1)),
            ("mobile_samples_one", "mobile_insufficient_samples", "mobile", lambda o: o["mobile"].__setitem__("samples", 1)),
            ("mobile_counter_missing", "mobile_counter_invalid", "mobile", lambda o: o["mobile"].pop("counter_bytes")),
            ("mobile_counter_bool", "mobile_counter_invalid", "mobile", lambda o: o["mobile"].__setitem__("counter_bytes", False)),
            ("thermal_missing", "thermal_unknown", "thermal", lambda o: drop(o, "thermal")),
            ("thermal_level_one", "thermal_limit_exceeded", "thermal", lambda o: o["thermal"].__setitem__("level", 1)),
            ("thermal_level_negative", "thermal_limit_exceeded", "thermal", lambda o: o["thermal"].__setitem__("level", -1)),
            ("foreground_android_background", "foreground_not_foreground:android", "foreground", lambda o: o["foreground"].__setitem__("android", "background")),
            ("foreground_windows_missing", "foreground_unknown", "foreground", lambda o: o["foreground"].pop("windows")),
            ("foreground_status_unknown", "foreground_unknown", "foreground", lambda o: o["foreground"].__setitem__("status", "unknown")),
            ("permissions_missing", "android_permissions_unknown", "android_permissions", lambda o: drop(o, "android_permissions")),
            ("permission_local_denied", "android_permission_not_granted:local_network", "android_permissions", lambda o: o["android_permissions"].__setitem__("local_network", "denied")),
            ("permission_nearby_unknown", "android_permissions_unknown", "android_permissions", lambda o: o["android_permissions"].__setitem__("nearby_wifi_devices", "unknown")),
            ("permission_nearby_missing", "android_permissions_unknown", "android_permissions", lambda o: o["android_permissions"].pop("nearby_wifi_devices")),
            ("permission_bypass_flag", "android_permission_bypass_rejected", "android_permissions", lambda o: o["android_permissions"].__setitem__("bypass", True)),
            ("permission_bypass_value", "android_permission_not_granted:local_network", "android_permissions", lambda o: o["android_permissions"].__setitem__("local_network", "granted_by_bypass")),
            ("residual_android", "trial_direct_residual:android", "direct_residuals", lambda o: o["direct_residuals"].__setitem__("android", ["group:b1-trial"])),
            ("residual_windows", "trial_direct_residual:windows", "direct_residuals", lambda o: o["direct_residuals"].__setitem__("windows", ["iface:windows:p2p-client"])),
            ("residual_android_not_list", "direct_residuals_unknown", "direct_residuals", lambda o: o["direct_residuals"].__setitem__("android", None)),
            ("residual_windows_missing", "direct_residuals_unknown", "direct_residuals", lambda o: o["direct_residuals"].pop("windows")),
            ("residuals_missing", "direct_residuals_unknown", "direct_residuals", lambda o: o.pop("direct_residuals")),
            ("residuals_not_mapping", "direct_residuals_unknown", "direct_residuals", lambda o: o.__setitem__("direct_residuals", [])),
            ("trial_pairing_residual", "trial_pairing_residual", "trial_pairings", lambda o: o.__setitem__("trial_pairings_present", ["trial:b1:pairing"])),
            ("trial_pairings_missing", "trial_pairings_unknown", "trial_pairings", lambda o: o.pop("trial_pairings_present")),
            ("trial_pairings_string", "trial_pairings_unknown", "trial_pairings", lambda o: o.__setitem__("trial_pairings_present", "none")),
            ("trial_pairings_bad_item", "trial_pairings_unknown", "trial_pairings", lambda o: o.__setitem__("trial_pairings_present", [""])),
        ]
        for name, expected_reason, expected_check, mutate in cases:
            with self.subTest(case=name):
                self.run_restoration_failure(mutate, expected_reason, expected_check)
                self.assert_threads_quiet(1.0)

    def test_restoration_strict_baseline_both_endpoints(self):
        # Both endpoints are explicitly compared against the preflight baseline.
        report = self.run_restoration_failure(
            lambda o: o["sta"]["windows"].__setitem__("ap_id", "roamed-ap"),
            "sta_changed:windows:ap_id",
            "sta",
        )
        self.assertIs(report["cleanup"]["verified"], True)

    def test_restoration_not_mapping_and_collector_exception_fail(self):
        for mode in ("non_mapping", "exception"):
            with self.subTest(mode=mode):
                lease = make_lease()
                recorder = CleanupRecorder()
                state = {"finished": False, "watchdog": None}

                def collect(phase, _mode=mode, _lease=lease):
                    if phase == "during" and not state["finished"]:
                        state["finished"] = True
                        state["watchdog"].finish()
                    if phase == "restoration":
                        if _mode == "exception":
                            raise RuntimeError("restoration boom")
                        return None
                    return make_observation(_lease.lease_id)

                watchdog = dw.DirectWatchdog(
                    role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(), policy=fast_policy(),
                )
                state["watchdog"] = watchdog
                _, report = self.start_and_wait(watchdog)
                self.assertEqual(report["state"], "restoration_failed")
                self.assertIs(report["ok"], False)
                if mode == "non_mapping":
                    self.assertEqual(report["reason"], "restoration_check_failed:observation_invalid")
                    self.assertEqual(checks_by_name(report["restoration"]["checks"])["observation"]["reason"], "observation_invalid")
                else:
                    self.assertEqual(report["reason"], "restoration_collector_error:RuntimeError")
                    self.assertEqual(report["restoration"]["failure_reason"], "restoration_collector_error:RuntimeError")
                self.assertIsNone(report["abort_reason"])
                self.assertIs(report["cleanup"]["verified"], True)
                self.assertIs(report["restoration"]["verified"], False)
                self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
                self.assert_threads_quiet()

    def test_restoration_collector_timeout_fails_restoration(self):
        lease = make_lease()
        hang = threading.Event()
        entered = threading.Event()
        recorder = CleanupRecorder()

        def collect(phase):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                return make_observation(lease.lease_id)
            entered.set()
            hang.wait()
            return make_restoration_observation()

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(),
            policy=fast_policy(collector_timeout_s=0.12, restoration_timeout_s=3.0),
        )
        # Finish after the first during observation.
        original_collect = watchdog._collect
        finished = {"done": False}

        def wrapped(phase):
            if phase == "during" and not finished["done"]:
                finished["done"] = True
                watchdog.finish()
            return original_collect(phase)

        watchdog._collect = wrapped
        try:
            self.assertTrue(watchdog.start())
            report = watchdog.wait(5.0)
            self.assertIsNotNone(report)
            self.assertEqual(report["state"], "restoration_failed")
            self.assertEqual(report["reason"], "restoration_collector_timeout")
            self.assertEqual(report["restoration"]["failure_reason"], "restoration_collector_timeout")
            self.assertIs(report["cleanup"]["verified"], True)
            self.assertIs(report["restoration"]["verified"], False)
            self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
            self.assertTrue(entered.is_set())
        finally:
            hang.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()

    def test_hanging_restoration_collector_expires_on_restoration_deadline(self):
        lease = make_lease()
        hang = threading.Event()
        entered = threading.Event()
        recorder = CleanupRecorder()

        def collect(phase):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                return make_observation(lease.lease_id)
            entered.set()
            hang.wait()
            return make_restoration_observation()

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(),
            policy=fast_policy(collector_timeout_s=5.0, restoration_timeout_s=0.16),
        )
        original_collect = watchdog._collect
        finished = {"done": False}

        def wrapped(phase):
            if phase == "during" and not finished["done"]:
                finished["done"] = True
                watchdog.finish()
            return original_collect(phase)

        watchdog._collect = wrapped
        try:
            self.assertTrue(watchdog.start())
            report = watchdog.wait(5.0)
            self.assertIsNotNone(report)
            self.assertFalse(hang.is_set())
            self.assertTrue(entered.is_set())
            self.assertEqual(report["state"], "restoration_failed")
            self.assertEqual(report["reason"], "restoration_timeout")
            self.assertEqual(report["restoration"]["failure_reason"], "restoration_timeout")
            self.assertIn("restoration_timeout", deadline_names(report))
            self.assertEqual(deadline_names(watchdog.expired_deadlines), ["restoration_timeout"])
            self.assertIs(report["cleanup"]["verified"], True)
            self.assertIs(report["restoration"]["verified"], False)
            self.assertGreaterEqual(report["timing"]["elapsed_s"], 0.12)
            self.assertLess(report["timing"]["elapsed_s"], 2.0)
        finally:
            hang.set()
            watchdog.join(1.0)
        self.assert_threads_quiet()

    def test_slow_restoration_collector_hits_restoration_deadline(self):
        lease = make_lease()
        recorder = CleanupRecorder()

        def collect(phase):
            if phase == "restoration":
                time.sleep(0.25)
                return make_restoration_observation()
            return make_observation(lease.lease_id)

        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collect, cleanup_steps=recorder.steps(),
            policy=fast_policy(collector_timeout_s=2.0, restoration_timeout_s=0.12),
        )
        original_collect = watchdog._collect
        finished = {"done": False}

        def wrapped(phase):
            if phase == "during" and not finished["done"]:
                finished["done"] = True
                watchdog.finish()
            return original_collect(phase)

        watchdog._collect = wrapped
        started, report = self.start_and_wait(watchdog)
        self.assertTrue(started)
        self.assertEqual(report["state"], "restoration_failed")
        self.assertEqual(report["reason"], "restoration_timeout")
        self.assertIn("restoration_timeout", deadline_names(report))
        self.assertIs(report["cleanup"]["verified"], True)
        self.assert_threads_quiet()

    def test_restoration_failure_after_abort_keeps_abort_reason(self):
        lease = make_lease()
        bad = make_observation(lease.lease_id)
        bad["thermal"]["level"] = 2
        restoration = make_restoration_observation()
        restoration["direct_residuals"]["android"] = ["group:leftover"]
        collector = ScriptedCollector(lease.lease_id, during=[bad], restoration=restoration)
        recorder = CleanupRecorder()
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collector, cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        _, report = self.start_and_wait(watchdog)
        self.assertEqual(report["state"], "restoration_failed")
        self.assertEqual(report["reason"], "restoration_check_failed:trial_direct_residual:android")
        self.assertEqual(report["abort_reason"], "during_check_failed:thermal_limit_exceeded")
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertIs(report["restoration"]["verified"], False)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assert_threads_quiet()

    def test_abort_with_verified_cleanup_and_restoration_is_aborted_not_completed(self):
        lease = make_lease()
        bad = make_observation(lease.lease_id)
        bad["vpn"]["default_route_via_vpn"] = False
        collector = ScriptedCollector(lease.lease_id, during=[bad])
        recorder = CleanupRecorder()
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collector, cleanup_steps=recorder.steps(), policy=fast_policy(),
        )
        _, report = self.start_and_wait(watchdog)
        self.assertEqual(report["state"], "aborted")
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "during_check_failed:vpn_default_route_not_preserved")
        self.assertEqual(report["abort_reason"], "during_check_failed:vpn_default_route_not_preserved")
        self.assertIsNone(report["finish_reason"])
        self.assertIs(report["cleanup"]["verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertEqual(recorder.calls, ["trial:group", "trial:pairing"])
        self.assertEqual(collector.restoration_calls, 1)
        self.assert_threads_quiet()


# ---------------------------------------------------------------------------
# Concurrency across roles and static safety checks
# ---------------------------------------------------------------------------


class TestIntegrationSurface(WatchdogTestBase):
    def test_two_roles_run_independently_with_their_own_leases(self):
        holder = {}

        def build(role):
            lease = make_lease(role)
            collector = ScriptedCollector(lease.lease_id)
            recorder = CleanupRecorder()
            watchdog = dw.DirectWatchdog(
                role=role, lease=lease, collect=collector, cleanup_steps=recorder.steps(), policy=fast_policy(),
            )
            collector.on_during = finish_after(watchdog, 1)
            holder[role] = (watchdog, lease, collector, recorder)
            return watchdog

        first = build(ROLE_A)
        second = build(ROLE_W)
        self.assertTrue(first.start())
        self.assertTrue(second.start())
        report_a = first.wait(5.0)
        report_w = second.wait(5.0)
        first.join(1.0)
        second.join(1.0)
        self.assertEqual(report_a["state"], "completed")
        self.assertEqual(report_w["state"], "completed")
        self.assertEqual((report_a["stage"], report_w["stage"]), ("B1", "B2"))
        self.assertEqual(report_a["role"], ROLE_A)
        self.assertEqual(report_w["role"], ROLE_W)
        self.assertNotEqual(report_a["lease"]["lease_id"], report_w["lease"]["lease_id"])
        self.assertEqual(report_a["stage_c_eligibility"]["eligible"], False)
        self.assertEqual(report_w["stage_c_eligibility"]["eligible"], False)
        self.assertEqual(holder[ROLE_A][3].calls, ["trial:group", "trial:pairing"])
        self.assertEqual(holder[ROLE_W][3].calls, ["trial:group", "trial:pairing"])
        self.assert_threads_quiet()

    def test_wait_for_state_returns_false_when_blocked(self):
        lease = make_lease()
        bad = make_observation("wrong-lease-id")
        collector = ScriptedCollector(lease.lease_id, preflight=bad)
        watchdog = dw.DirectWatchdog(
            role=ROLE_A, lease=lease, collect=collector, cleanup_steps=CleanupRecorder().steps(), policy=fast_policy(),
        )
        self.assertTrue(watchdog.start())
        self.assertFalse(watchdog.wait_for_state(dw.WatchdogState.RUNNING, 2.0))
        self.assertFalse(watchdog.wait_for_state(dw.WatchdogState.COMPLETED, 0.05))
        self.assertEqual(watchdog.state, dw.WatchdogState.BLOCKED)
        watchdog.join(1.0)
        with self.assertRaises(TypeError):
            watchdog.wait_for_state("running", 0.1)
        self.assert_threads_quiet()

    def test_default_policy_is_strict(self):
        policy = dw.WatchdogPolicy()
        self.assertEqual(policy.max_thermal_level, 0)
        self.assertLess(policy.poll_interval_s, policy.observation_ttl_s)
        self.assertEqual(dw.MAX_OBSERVATION_AGE_MS, 15_000)
        self.assertEqual(dw.ANDROID_REQUIRED_PERMISSIONS, ("local_network", "nearby_wifi_devices"))
        self.assertEqual(dw.ALLOWED_ROLES, ("android_go", "windows_go"))
        self.assertEqual(dw.STAGE_BY_ROLE, {"android_go": "B1", "windows_go": "B2"})
        self.assertEqual(dw.LEASE_SCOPE, "connection_diagnostic")

    def test_tool_imports_are_stdlib_only_and_side_effect_free(self):
        tree = ast.parse(TOOL_PATH.read_text(encoding="utf-8"))
        modules = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    modules.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules.add(node.module.split(".")[0])
        self.assertEqual(
            modules,
            {"__future__", "copy", "itertools", "math", "secrets", "threading", "time",
             "collections", "dataclasses", "enum", "typing"},
        )

    def test_tool_source_has_no_hardware_or_network_hooks(self):
        source = TOOL_PATH.read_text(encoding="utf-8")
        forbidden = [
            "socket", "subprocess", "ctypes", "winreg", "urllib", "requests", "http.client",
            "os.system", "import os", "import platform", "adb", "netsh", "powershell",
            "wlanapi", "WlanOpenHandle", "WlanGetAvailableNetworkList", "eval(", "exec(",
            "pickle", "__import__", "importlib", "uuid", "datetime", "random.",
        ]
        for token in forbidden:
            with self.subTest(token=token):
                self.assertNotIn(token, source)

    def test_report_is_json_serializable_and_has_no_simulated_or_hardware_flags(self):
        watchdog, lease, collector, _ = self.make_watchdog()
        collector.on_during = finish_after(watchdog, 1)
        _, report = self.start_and_wait(watchdog)
        text = json.dumps(report, sort_keys=True)
        reloaded = json.loads(text)
        self.assertEqual(reloaded, report)
        self.assertIs(report["hardware_access"], False)
        self.assertIs(report["network_access"], False)
        self.assertIs(report["live_platform_connection"], False)
        self.assertEqual(report["stage_c_eligibility"], {"eligible": False, "reason": "connection_diagnostic_only"})
        self.assertEqual(dict(report["capabilities"]), {
            "connection_diagnostic": True,
            "payload_transfer": False,
            "capacity_campaign": False,
            "stage_c": False,
        })
        self.assertEqual(report["scope"], "connection_diagnostic")
        self.assertEqual(report["lease"]["scope"], "connection_diagnostic")
        self.assertEqual(report["schema"], "direct-watchdog-report/1")
        self.assertNotIn("simulated", text.lower())
        self.assertNotIn("production_approval", text.lower())
        self.assert_threads_quiet()


class ActivityObservationTests(unittest.TestCase):
    def test_explicit_paired_activity_passes_while_ui_is_background(self):
        obs = make_observation("lease-activity")
        obs["foreground"] = {"status": "observed", "android": "background",
                             "windows": "background"}
        obs["activity"] = {"status": "observed", "android": "active",
                           "windows": "active", "evidence": "explicit"}
        checks = dw._evaluate_preflight(obs, "lease-activity", 0)
        self.assertEqual([c for c in checks if c.get("reason")], [])
        by_name = {c["check"]: c for c in checks}
        self.assertEqual(by_name["activity"]["status"], "pass")
        self.assertNotIn("foreground", by_name)

    def test_inactive_or_unknown_activity_reports_worker_faults(self):
        for platform in ("android", "windows"):
            obs = make_observation("lease-activity")
            obs["activity"] = {"status": "observed", "android": "active",
                               "windows": "active", "evidence": "explicit"}
            obs["activity"][platform] = "inactive"
            reasons = [c.get("reason") for c in dw._evaluate_preflight(obs, "lease-activity", 0)]
            self.assertIn("worker_inactive:" + platform, reasons)

        for activity in (
            None,
            {},
            {"status": "unknown", "android": "active", "windows": "active"},
            {"status": "observed", "android": "unknown", "windows": "active"},
            {"status": "observed", "android": "active", "windows": "unknown"},
            {"status": "observed", "android": "active", "windows": "active",
             "evidence": "ui_foreground"},
        ):
            obs = make_observation("lease-activity")
            obs["activity"] = activity
            reasons = [c.get("reason") for c in dw._evaluate_preflight(obs, "lease-activity", 0)]
            self.assertIn("worker_unknown", reasons)

    def test_legacy_foreground_diagnostics_remain_compatible(self):
        obs = make_observation("lease-legacy")
        by_name = {c["check"]: c for c in dw._evaluate_preflight(obs, "lease-legacy", 0)}
        self.assertEqual(by_name["foreground"]["status"], "pass")
        self.assertNotIn("activity", by_name)
        obs["foreground"] = {"status": "observed", "android": "background",
                             "windows": "foreground"}
        reasons = [c.get("reason") for c in dw._evaluate_preflight(obs, "lease-legacy", 0)]
        self.assertIn("foreground_not_foreground:android", reasons)


if __name__ == "__main__":
    unittest.main(verbosity=2)
