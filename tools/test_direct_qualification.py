"""Offline tests for tools/direct_qualification.py.

Only synthetic in-memory guards and observations are used.  Network APIs,
subprocess creation and lease issuance are patched to fail during every test.
No device, network, lease or authorization is touched.
"""
from __future__ import annotations

import copy
import json
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import direct_qualification as dq
import direct_watchdog as dw

SECRET_SESSION = "SESSION-SECRET-12345"
SECRET_ROUTE = "ROUTE-SECRET-98765"


def valid_observation(frame_seq: int, age_ms: int = 10) -> dict:
    return {
        "schema": "direct-live-observation/1",
        "collector": "synthetic-qualification-test",
        "phase": "during",
        "passive": True,
        "read_only": True,
        "fresh": True,
        "age_ms": int(age_ms),
        "duration_ms": int(age_ms),
        "monitoring": {
            "passive": True,
            "android": {"passive": True, "mode": "passive", "ready": True, "fresh": True},
            "windows": {"passive": True, "mode": "passive", "ready": True, "fresh": True},
        },
        "sta": {
            "android": {"status": "observed", "ap_id": "ap-a", "channel": 36,
                        "band": "5ghz", "association_age_s": 0.1},
            "windows": {"status": "observed", "ap_id": "ap-w", "channel": 36,
                        "band": "5ghz", "association_age_s": 0.1},
        },
        "vpn": {
            "status": "observed",
            "default_route_via_vpn": True,
            "android_app_policy": "established",
            "android_default_route_via_vpn": True,
            "windows_default_route_via_vpn": True,
        },
        "routes": {
            "status": "observed",
            "android": {"internet_default_route_present": True,
                        "default_route_id": "route-a", "gateway_id": "gw-a"},
            "windows": {"internet_default_route_present": True,
                        "default_route_id": "route-w", "gateway_id": "gw-w"},
        },
        "tcp_sessions": {
            "status": "observed",
            "persistent": True,
            "sessions": [{"id": SECRET_SESSION, "state": "established"}],
        },
        "internet": {"status": "passed", "dns": "passed", "external_tcp": "passed"},
        "mobile": {"status": "observed", "samples": 2, "counter_bytes": 1000},
        "thermal": {"status": "observed", "level": 0},
        # Actual UI visibility is optional diagnostics; activity is explicit.
        "foreground": {"status": "observed", "android": "background", "windows": "background"},
        "activity": {"status": "observed", "android": "active", "windows": "active",
                     "evidence": "explicit"},
        "android_permissions": {"local_network": "granted", "nearby_wifi_devices": "granted"},
        "wifi_validation": {"status": "observed", "android": True, "windows": True,
                            "required": True},
        "location": {
            "status": "observed",
            "android": {"status": "ok", "mode": 3},
            "windows": {"status": "ok", "mode": "on"},
        },
        "android_frame": {
            "seq": int(frame_seq),
            "timing_source": "host_before_trigger",
            "collection_ms": 5,
            "max_collection_ms": 100,
        },
    }


class FakeGuard:
    def __init__(self, fixture: "Fixture", name: str):
        self.fixture = fixture
        self.name = name
        self.seq = 1
        self.start = time.monotonic()
        self.healthy = True
        self.ready = True
        self.started = True
        self.closed = False
        self.failure_reason = None
        self.missing = False
        self.collection_ms = 5.0
        self.calibrated = True
        self.active_mode = True
        self._reads = 0

    def load_plan_sample(self, idx: int):
        idx = min(int(idx), len(self.fixture.seq_plan) - 1)
        self.seq = self.fixture.seq_plan[idx]
        age_s = float(self.fixture.age_plan[idx]) / 1000.0
        self.start = self.fixture.sample_clock(idx) - age_s

    def current_sample(self):
        if self.missing:
            return None
        # Each pair reads the pre-call sample, then re-reads it at provider
        # return.  The next pair advances to a new native sample.  A realistic
        # provider hook may replace seq/start during the observation call.
        if self._reads % 2 == 0:
            self.load_plan_sample(self._reads // 2)
        self._reads += 1
        return (self.seq, self.start)

    def report(self):
        return {
            "endpoint": self.name,
            "started": self.started,
            "closed": self.closed,
            "healthy": self.healthy,
            "ready": self.ready,
            "faulted": self.failure_reason is not None,
            "failure_reason": self.failure_reason,
            "clock_offset_ms": 100 if self.calibrated else None,
            "latency": {
                "samples": self.seq,
                "collection_ms": {"max": self.collection_ms},
            },
        }


class FakeManager:
    def __init__(self, fixture: "Fixture"):
        self.fixture = fixture
        self.guards = {
            "android": FakeGuard(fixture, "android"),
            "windows": FakeGuard(fixture, "windows"),
        }
        self.started = True
        self.closed = False
        self.healthy = True
        self.ready = True
        self.failure_reason = None
        self.active_mode = True

    def start(self):
        raise AssertionError("assess must not start the monitor")

    def close(self):
        raise AssertionError("assess must not close the monitor")

    def calibrate(self, *args, **kwargs):
        raise AssertionError("assess must not calibrate the monitor")

    def report(self):
        return {
            "started": self.started,
            "closed": self.closed,
            "healthy": self.healthy,
            "ready": self.ready,
            "failure_reason": self.failure_reason,
            "endpoints": {name: guard.report() for name, guard in self.guards.items()},
        }


class FakeProvider:
    def __init__(self, fixture: "Fixture"):
        self.fixture = fixture
        self.started = True
        self.closed = False
        self.calls = 0
        self.delay = 0.0
        self.ready_report = True
        self.tcp_status = "frozen"
        self.authorization_calls = 0

    def start(self):
        raise AssertionError("assess must not start the provider")

    def close(self):
        raise AssertionError("assess must not close the provider")

    def report(self):
        tcp = {"status": self.tcp_status}
        if self.tcp_status == "frozen":
            tcp["counts"] = {"android": 1, "windows": 1}
        return {
            "schema": "direct-preservation-live-report/1",
            "started": self.started,
            "closed": self.closed,
            "tcp_controls": tcp,
            "warmup_elapsed_ms": 2500 if self.ready_report else 100,
            "min_warmup_s": 2.0,
        }

    def __call__(self, phase):
        if phase != "during":
            raise AssertionError("qualification must request during observations")
        self.calls += 1
        if self.delay:
            time.sleep(self.delay)
        fixture = self.fixture
        idx = fixture.index
        observation = fixture.observation_for(idx)
        fixture.index = min(idx + 1, len(fixture.seq_plan) - 1)
        if fixture.provider_hook is not None:
            fixture.provider_hook(idx, fixture)
        return observation


class Fixture:
    def __init__(self):
        self.index = 0
        self.seq_plan = [i + 1 for i in range(102)]
        self.age_plan = [0.0 for _ in range(102)]
        self.observation_plan = None
        self.provider_hook = None
        self._plan_clock: dict[int, float] = {}
        self._last_plan_clock: float | None = None
        self.manager = FakeManager(self)
        self.provider = FakeProvider(self)

    def sample_clock(self, idx: int) -> float:
        if idx not in self._plan_clock:
            now = time.monotonic()
            if self._last_plan_clock is not None and now <= self._last_plan_clock:
                now = self._last_plan_clock - 0.000001
            self._last_plan_clock = now
            self._plan_clock[idx] = now
        return self._plan_clock[idx]

    def observation_for(self, idx: int) -> dict:
        if self.observation_plan is not None:
            return self.observation_plan(idx)
        return valid_observation(idx + 1)

    def set_index(self, idx: int) -> None:
        self.index = min(int(idx), len(self.seq_plan) - 1)
        for guard in self.manager.guards.values():
            guard._reads = 2 * self.index
            guard.load_plan_sample(self.index)


class VirtualClock:
    """Deterministic host-monotonic clock for qualifying the blocking call path."""

    def __init__(self, now: float = 1000.0):
        self.now = float(now)

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += float(seconds)


class VirtualFixture(Fixture):
    """Realistic offline native-provider model with time advancing in calls.

    Each provider observation blocks the caller while the native guards keep
    producing strictly newer samples.  Original sample timestamps are fixed at
    collection time; the final native sample is collected before the provider
    returns and is still fresh, while the pre-call pair ages during the full
    observation.
    """

    def __init__(
        self,
        *,
        initial_age_ms: float = 50.0,
        observation_s: float = 0.22,
        update_offsets: tuple[float, ...] = (0.05, 0.10, 0.15),
        observation_age_ms: int = 220,
        update_hook=None,
    ):
        super().__init__()
        self.clock = VirtualClock(1000.0)
        self.seq_plan = [i * 10 + 1 for i in range(102)]
        self.age_plan = [float(initial_age_ms) for _ in range(102)]
        self.observation_s = float(observation_s)
        self.update_offsets = tuple(float(offset) for offset in update_offsets)
        self.custom_update_hook = update_hook
        self.observation_plan = lambda idx: valid_observation(
            idx + 1, age_ms=observation_age_ms
        )
        self.provider_hook = self._during_provider

    def sample_clock(self, idx: int) -> float:
        return self.clock.now

    def _during_provider(self, idx: int, fixture: "VirtualFixture") -> None:
        started = self.clock.now
        for offset in self.update_offsets:
            self.clock.now = started + offset
            for guard in self.manager.guards.values():
                guard.seq += 1
                guard.start = self.clock.now
        if self.custom_update_hook is not None:
            self.custom_update_hook(idx, self, started)
        self.clock.now = started + self.observation_s


class QualificationTests(unittest.TestCase):
    def setUp(self):
        self._patches = [
            patch.object(socket, "socket", side_effect=AssertionError("network forbidden")),
            patch.object(socket, "create_connection",
                         side_effect=AssertionError("network forbidden")),
            patch.object(socket, "getaddrinfo", side_effect=AssertionError("network forbidden")),
            patch.object(subprocess, "run",
                         side_effect=AssertionError("subprocess forbidden")),
            patch.object(subprocess, "Popen",
                         side_effect=AssertionError("subprocess forbidden")),
            patch.object(dw, "issue_role_lease",
                         side_effect=AssertionError("lease issuance forbidden")),
        ]
        for patcher in self._patches:
            patcher.start()
        self.fixture = Fixture()

    def tearDown(self):
        for patcher in reversed(self._patches):
            patcher.stop()

    def app(self):
        return self.fixture.manager, self.fixture.provider

    def test_active_mode_required_on_manager_and_each_guard(self):
        self.fixture.manager.active_mode = False
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "monitor_not_active")
        self.assertEqual(self.fixture.provider.calls, 0)

        self.fixture.set_index(0)
        self.fixture.manager.active_mode = True
        self.fixture.manager.guards["windows"].active_mode = False
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "guard_not_active:windows")
        self.assertEqual(self.fixture.provider.calls, 0)

    def test_explicit_activity_required_and_false_or_missing_rejected(self):
        def plan(transform):
            def observation(idx):
                obs = valid_observation(idx + 1)
                transform(obs)
                return obs
            return observation

        # Foreground visibility alone is never a fallback for activity.
        def legacy_only(obs):
            obs.pop("activity")
            obs["foreground"] = {"status": "observed", "android": "foreground",
                                 "windows": "foreground"}
        self.fixture.observation_plan = plan(legacy_only)
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "worker_unknown")

        self.fixture.set_index(0)
        self.fixture.provider.calls = 0

        def inactive_android(obs):
            obs["activity"]["android"] = "inactive"
        self.fixture.observation_plan = plan(inactive_android)
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertIn("preservation:activity:worker_inactive", report["failure"])

        self.fixture.set_index(0)
        self.fixture.provider.calls = 0

        def unknown_windows(obs):
            obs["activity"]["windows"] = "unknown"
        self.fixture.observation_plan = plan(unknown_windows)
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertIn("preservation:activity:worker_unknown", report["failure"])

    def test_valid_100_pairs_and_100_distinct_observations(self):
        manager, provider = self.app()
        report = dq.assess(manager, provider)
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["qualified"])
        self.assertEqual(report["pairs"], 100)
        self.assertEqual(report["provider_observations"], 100)
        self.assertEqual(report["failures"], [])
        self.assertIsNone(report["failure"])
        self.assertEqual(provider.calls, 100)
        self.assertEqual(report["counts"]["reconciled"], 100)
        self.assertEqual(report["counts"]["invalid_samples"], 0)
        self.assertLessEqual(report["p99_ms"], 250)
        self.assertLess(report["max_ms"], 500)
        self.assertEqual(report["max_collection_ms"], 5.0)
        # No authorization is required: synthetic observations never carry it.
        blob = json.dumps(report)
        self.assertNotIn("authorization", blob.lower())
        self.assertNotIn("lease", blob.lower())
        self.assertNotIn(SECRET_SESSION, blob)
        self.assertNotIn("ap-a", blob)
        self.assertNotIn("route-w", blob)

    def test_collection_at_exact_100ms_passes(self):
        self.fixture.manager.guards["android"].collection_ms = 100.0
        self.fixture.manager.guards["windows"].collection_ms = 99.5
        report = dq.assess(*self.app())
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["counts"]["collection_exceeded"], 0)
        self.assertEqual(report["collection_ms"], {"android": 100.0, "windows": 99.5})

    def test_collection_over_100ms_rejected_immediately(self):
        guard = self.fixture.manager.guards["windows"]
        guard.collection_ms = 100.01
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertEqual(report["pairs"], 0)
        self.assertEqual(report["counts"]["collection_exceeded"], 1)
        self.assertIn("collection_too_slow:windows", report["failure"])
        self.assertEqual(self.fixture.provider.calls, 0)

    def test_guard_sequence_regression_is_rejected(self):
        f = self.fixture
        f.seq_plan[4] = f.seq_plan[2]  # index 3 is seq 4; index 4 drops to seq 3
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertEqual(report["pairs"], 4)
        self.assertIn("seq_regression", report["failure"])
        self.assertGreaterEqual(report["counts"]["duplicate_samples"], 1)

    def test_guard_same_seq_with_changed_timestamp_is_rejected(self):
        f = self.fixture
        f.seq_plan[2] = f.seq_plan[1]
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertEqual(report["pairs"], 2)
        self.assertIn("seq_not_advancing", report["failure"])
        self.assertEqual(report["counts"]["duplicate_samples"], 1)

    def test_guard_stale_sample_is_rejected_immediately(self):
        self.fixture.age_plan[0] = 501.0
        self.fixture.set_index(0)
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertEqual(report["pairs"], 0)
        self.assertIn("sample_stale", report["failure"])
        self.assertEqual(report["counts"]["stale_samples"], 1)
        self.assertEqual(self.fixture.provider.calls, 0)

    def test_guard_missing_sample_is_rejected_immediately(self):
        self.fixture.manager.guards["android"].missing = True
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertEqual(report["pairs"], 0)
        self.assertIn("sample_missing:android", report["failure"])
        self.assertEqual(report["counts"]["invalid_samples"], 1)
        self.assertEqual(self.fixture.provider.calls, 0)

    def test_provider_freshness_and_strict_age_bound(self):
        cases = [
            ("not_fresh", {"fresh": False}, "observation_not_fresh"),
            ("age_500", {"age_ms": 500}, "observation_stale"),
            ("age_negative", {"age_ms": -1}, "observation_age_invalid"),
        ]
        for name, change, expected in cases:
            with self.subTest(name=name):
                fixture = Fixture()

                def make_obs(idx, _change=change):
                    obs = valid_observation(idx + 1)
                    obs.update(_change)
                    return obs

                fixture.observation_plan = make_obs
                report = dq.assess(fixture.manager, fixture.provider)
                self.assertFalse(report["ok"])
                self.assertEqual(report["pairs"], 0)
                self.assertIn(expected, report["failure"])

    def test_provider_frame_sequence_must_be_distinct(self):
        for seqs, expected in (
            ([1, 1, 3], "android_frame_duplicate"),
            ([1, 2, 1], "android_frame_seq_regression"),
            ([0, 1, 2], "android_frame_seq_invalid"),
        ):
            with self.subTest(seqs=seqs):
                fixture = Fixture()
                fixture.observation_plan = (
                    lambda idx, _seqs=seqs: valid_observation(_seqs[min(idx, len(_seqs) - 1)])
                )
                report = dq.assess(fixture.manager, fixture.provider)
                self.assertFalse(report["ok"])
                self.assertIn(expected, report["failure"])
                self.assertGreaterEqual(report["counts"]["duplicate_samples"] +
                                        report["counts"]["invalid_samples"], 1)

    def test_wifi_validation_required_on_both_platforms(self):
        cases = [
            ({"status": "observed", "android": True, "windows": False, "required": True},
             "wifi_not_validated"),
            ({"status": "observed", "android": False, "windows": True, "required": True},
             "wifi_not_validated"),
            ({"status": "observed", "android": True, "windows": None, "required": True},
             "wifi_validation_unavailable"),
            ({"status": "unknown", "android": None, "windows": None, "required": True},
             "wifi_validation_unavailable"),
        ]
        for wifi, expected in cases:
            with self.subTest(wifi=wifi):
                fixture = Fixture()

                def make_obs(idx, _wifi=wifi):
                    obs = valid_observation(idx + 1)
                    obs["wifi_validation"] = copy.deepcopy(_wifi)
                    return obs

                fixture.observation_plan = make_obs
                report = dq.assess(fixture.manager, fixture.provider)
                self.assertFalse(report["ok"])
                self.assertIn(expected, report["failure"])
                self.assertEqual(report["counts"]["wifi_validation_failures"], 1)

    def test_location_must_be_on_for_both_platforms(self):
        cases = [
            ("android_off", {"status": "ok", "mode": 0}),
            ("android_unknown", {"status": "unknown", "mode": None}),
            ("windows_off", {"status": "ok", "mode": "off"}),
            ("windows_unknown", {"status": "unknown", "mode": "unknown"}),
        ]
        for name, location in cases:
            with self.subTest(name=name):
                fixture = Fixture()

                def make_obs(idx, _name=name, _location=location):
                    obs = valid_observation(idx + 1)
                    platform = "android" if _name.startswith("android") else "windows"
                    obs["location"][platform] = copy.deepcopy(_location)
                    if _name == "android_unknown" or _name == "windows_unknown":
                        obs["location"]["status"] = "unknown"
                    return obs

                fixture.observation_plan = make_obs
                report = dq.assess(fixture.manager, fixture.provider)
                self.assertFalse(report["ok"])
                self.assertIn("location_off_or_unknown", report["failure"])
                self.assertEqual(report["counts"]["location_failures"], 1)

    def test_internet_failure_detail_is_bound_to_observation_and_redacted(self):
        for reason in ("callback_deadline", "passive_not_ready", SECRET_ROUTE, []):
            obs = valid_observation(1)
            obs["internet"] = dict.fromkeys(("status", "dns", "external_tcp"), "unknown")
            obs["sources"] = {"callbacks": {"liveness": {"reason": reason}}}
            code, kind = dq._validate_provider_observation(obs, None, None)
            expected = reason if reason in ("callback_deadline", "passive_not_ready") else "internet_unknown"
            self.assertEqual(code, "preservation:internet:" + expected)
            self.assertEqual(kind, "watchdog_failures")

    def test_unknown_internet_is_never_ignored(self):
        fixture = Fixture()

        def make_obs(idx):
            obs = valid_observation(idx + 1)
            obs["internet"] = {"status": "unknown", "dns": "unknown", "external_tcp": "unknown"}
            return obs

        fixture.observation_plan = make_obs
        report = dq.assess(fixture.manager, fixture.provider)
        self.assertFalse(report["ok"])
        self.assertIn("preservation:internet:internet_unknown", report["failure"])
        self.assertEqual(report["counts"]["watchdog_failures"], 1)

    def test_baseline_is_used_and_dynamic_reason_details_are_redacted(self):
        fixture = Fixture()

        def changing_obs(idx):
            obs = valid_observation(idx + 1)
            obs["routes"]["windows"]["default_route_id"] = SECRET_ROUTE
            if idx == 1:
                # Preserve the first baseline route so a TCP control loss is
                # the first failure; its raw watchdog reason contains the
                # secret session id and must be reduced to a fixed code.
                obs["tcp_sessions"]["sessions"] = [{"id": "other", "state": "established"}]
            return obs

        fixture.observation_plan = changing_obs
        report = dq.assess(fixture.manager, fixture.provider)
        self.assertFalse(report["ok"])
        self.assertIn("preservation:tcp_sessions:tcp_sessions_missing", report["failure"])
        self.assertEqual(report["pairs"], 1)
        blob = json.dumps(report)
        self.assertNotIn(SECRET_SESSION, blob)
        self.assertNotIn(SECRET_ROUTE, blob)
        self.assertNotIn("other", blob)

    def test_route_change_after_baseline_fails_closed(self):
        fixture = Fixture()

        def changing_obs(idx):
            obs = valid_observation(idx + 1)
            if idx == 1:
                obs["routes"]["windows"]["default_route_id"] = SECRET_ROUTE
            return obs

        fixture.observation_plan = changing_obs
        report = dq.assess(fixture.manager, fixture.provider)
        self.assertFalse(report["ok"])
        self.assertIn("preservation:routes:routes_changed", report["failure"])
        self.assertNotIn(SECRET_ROUTE, json.dumps(report))

    def test_p99_target_allows_one_outlier_under_500ms_max(self):
        self.fixture.age_plan[0] = 300.0
        self.fixture.set_index(0)
        report = dq.assess(*self.app())
        self.assertTrue(report["ok"], report)
        self.assertLessEqual(report["p99_ms"], 250)
        self.assertGreater(report["max_ms"], 250)
        self.assertLess(report["max_ms"], 500)

    def test_p99_over_250ms_fails_even_when_all_under_500ms(self):
        self.fixture.age_plan = [300.0 for _ in range(102)]
        self.fixture.set_index(0)
        report = dq.assess(*self.app())
        self.assertFalse(report["ok"])
        self.assertEqual(report["pairs"], 100)
        self.assertGreater(report["p99_ms"], 250)
        self.assertLess(report["max_ms"], 500)
        self.assertEqual(report["failure"], "p99_exceeded")

    def test_deadline_bounds_a_blocked_provider(self):
        self.fixture.provider.delay = 1.0
        manager, provider = self.app()
        started = time.monotonic()
        report = dq.assess(manager, provider, timeout_s=0.05)
        elapsed = time.monotonic() - started
        self.assertFalse(report["ok"])
        self.assertLess(elapsed, 0.5)
        self.assertIn(report["failure"], ("deadline_exceeded", "provider_timeout"))
        self.assertEqual(report["counts"]["timeouts"], 1)

    def test_preconditions_do_not_start_or_close_provider_or_monitor(self):
        manager, provider = self.app()

        provider.started = False
        report = dq.assess(manager, provider)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "provider_not_started")
        self.assertEqual(provider.calls, 0)
        provider.started = True

        provider.tcp_status = "warming"
        report = dq.assess(manager, provider)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "provider_not_warmed")
        self.assertEqual(provider.calls, 0)
        provider.tcp_status = "frozen"

        manager.healthy = False
        report = dq.assess(manager, provider)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "manager_unhealthy")
        manager.healthy = True

        manager.guards["android"].calibrated = False
        report = dq.assess(manager, provider)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "monitor_not_calibrated:android")
        self.assertEqual(provider.calls, 0)

    def test_guard_fault_and_manager_failure_fail_closed(self):
        manager, provider = self.app()
        manager.guards["windows"].failure_reason = "sample_stale"
        report = dq.assess(manager, provider)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "guard_failed:windows")
        manager.guards["windows"].failure_reason = None
        manager.failure_reason = "windows:collection_too_slow"
        report = dq.assess(manager, provider)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "manager_failed")
        self.assertNotIn("collection_too_slow", json.dumps(report["failures"]))

    def test_native_updates_during_full_observation_supply_return_pair(self):
        fixture = VirtualFixture()
        with patch.object(dq, "time", fixture.clock):
            report = dq.assess(fixture.manager, fixture.provider)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["pairs"], 100)
        self.assertEqual(report["provider_observations"], 100)
        self.assertEqual(fixture.provider.calls, 100)
        # Every pre-call pair is 270 ms old when the 220 ms provider observation
        # returns; the latest native pair collected during that observation is
        # 70 ms old and supplies the contemporaneous age.
        self.assertGreaterEqual(report["p99_ms"], 69.0)
        self.assertLessEqual(report["p99_ms"], 71.0)
        self.assertLess(report["max_ms"], 100.0)
        import direct_lab_trial
        self.assertTrue(direct_lab_trial.qualification_report_ok(report))

    def test_initial_pair_must_stay_fresh_at_provider_return(self):
        fixture = VirtualFixture(
            initial_age_ms=300.0,
            observation_s=0.25,
            update_offsets=(0.10, 0.20, 0.24),
            observation_age_ms=200,
        )
        with patch.object(dq, "time", fixture.clock):
            report = dq.assess(fixture.manager, fixture.provider)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "sample_stale")
        self.assertEqual(report["pairs"], 0)
        self.assertEqual(report["provider_observations"], 0)
        self.assertEqual(report["counts"]["stale_samples"], 1)
        self.assertEqual(fixture.provider.calls, 1)

    def test_stale_updated_pair_is_rejected_not_discarded(self):
        def stale_update(idx, fixture, started):
            for guard in fixture.manager.guards.values():
                guard.seq = fixture.seq_plan[idx] + 1
                guard.start = started - 0.45

        fixture = VirtualFixture(
            initial_age_ms=10.0,
            observation_s=0.22,
            update_offsets=(),
            observation_age_ms=100,
            update_hook=stale_update,
        )
        with patch.object(dq, "time", fixture.clock):
            report = dq.assess(fixture.manager, fixture.provider)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failure"], "sample_stale:android")
        self.assertEqual(report["pairs"], 0)
        self.assertEqual(report["provider_observations"], 0)
        self.assertEqual(report["counts"]["stale_samples"], 1)

    def test_updated_pair_monotonicity_and_validation_fail_closed(self):
        cases = (
            ("seq_rollback", "seq_regression:android", "duplicate_samples"),
            ("same_seq_new_time", "seq_not_advancing:android", "duplicate_samples"),
            ("timestamp_regression", "sample_time_regressed:android", "invalid_samples"),
            ("malformed_sample", "sample_invalid:android", "invalid_samples"),
            ("fault_during_observation", "manager_failed", None),
        )
        for case, expected, counter in cases:
            with self.subTest(case=case):
                def hook(idx, fixture, started, _case=case):
                    guards = fixture.manager.guards
                    if _case == "seq_rollback":
                        for guard in guards.values():
                            guard.seq = fixture.seq_plan[idx] - 1
                            guard.start = started + 0.10
                    elif _case == "same_seq_new_time":
                        for guard in guards.values():
                            guard.seq = fixture.seq_plan[idx]
                            guard.start = started + 0.10
                    elif _case == "timestamp_regression":
                        for guard in guards.values():
                            guard.seq = fixture.seq_plan[idx] + 1
                            guard.start = started - 0.06
                    elif _case == "malformed_sample":
                        guards["android"].current_sample = lambda: (123,)
                    else:
                        fixture.manager.failure_reason = "windows:collection_too_slow"

                fixture = VirtualFixture(
                    initial_age_ms=50.0,
                    observation_s=0.22,
                    update_offsets=(),
                    update_hook=hook,
                )
                if case == "seq_rollback":
                    fixture.seq_plan = [i * 10 + 10 for i in range(102)]
                with patch.object(dq, "time", fixture.clock):
                    report = dq.assess(fixture.manager, fixture.provider)
                self.assertFalse(report["ok"])
                self.assertEqual(report["failure"], expected)
                self.assertEqual(report["pairs"], 0)
                self.assertEqual(report["provider_observations"], 0)
                self.assertEqual(fixture.provider.calls, 1)
                if counter is not None:
                    self.assertEqual(report["counts"][counter], 1)

    def test_report_max_rounding_stays_compatible_with_trial_predicate(self):
        counts = {
            "required_pairs": 100, "provider_calls": 100, "provider_observations": 100,
            "invalid_samples": 0, "stale_samples": 0, "duplicate_samples": 0,
            "collection_exceeded": 0, "watchdog_failures": 0,
            "wifi_validation_failures": 0, "location_failures": 0, "timeouts": 0,
            "poll_iterations": 100,
        }
        ages = [200.0] * 99 + [499.9997]
        report = dq._build_report(
            True, [], counts, ages, {"android": 5.0, "windows": 5.0}
        )
        self.assertTrue(report["ok"])
        self.assertLess(report["max_ms"], 500.0)
        import direct_lab_trial
        self.assertTrue(direct_lab_trial.qualification_report_ok(report))


if __name__ == "__main__":
    unittest.main()
