"""Offline unit tests for direct_lab_trial. No device, network or subprocess."""
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import direct_bridge as bridge_mod
import direct_file_live as live_mod
import direct_ledger
import direct_lab_trial as trial_mod
import direct_watchdog as watchdog_mod
from direct_android_transport import ANDROID_PACKAGE
from direct_bridge import BridgeAuthorization, BridgePolicy, DirectBridgeSupervisor
from direct_fast_monitor import DIRECT_LAB_FOREGROUND_APP, FastMonitorManager
from direct_file_live import peer_reference
from direct_file_session import FileConsent, Stop, fixture_hash
from direct_java_mailbox import AndroidJavaFileMailboxSession, AndroidJavaRadioMailboxSession
from direct_ledger import Ledger
from direct_preservation_live import PreservationLiveProvider
from direct_watchdog import ROLE_ANDROID_GO, ROLE_WINDOWS_GO, RoleLease, WatchdogPolicy, issue_role_lease

APPROVAL = "operator-approval-ticket-0001"
SESSION = "a" * 32
SERIAL = "USB-LAB-1"
ADB = "adb"
APK = "/data/app/~~abc/com.fastshare.app.directlab-def/base.apk"
WINRT = "WinRT\\Device\\TestAep"
PID = 4321
APP_PATH = DIRECT_LAB_FOREGROUND_APP
SELECTED_NAME = "Quarterly Report Final.v2.PDF"
SELECTED_HEX = SELECTED_NAME.encode("ascii").hex()
SELECTED_DIGEST = "c" * 64
OTHER_DIGEST = "d" * 64


def good_qualification():
    return {
        "schema": "direct-qualification/1",
        "ok": True,
        "qualified": True,
        "failure": None,
        "failure_reason": None,
        "failures": [],
        "pairs": 100,
        "provider_observations": 100,
        "p99_ms": 12.5,
        "max_ms": 40.0,
        "max_collection_ms": 9.0,
        "collection_ms": {"android": 9.0, "windows": 8.0},
        "counts": {
            "required_pairs": 100,
            "provider_calls": 100,
            "provider_observations": 100,
            "invalid_samples": 0,
            "stale_samples": 0,
            "duplicate_samples": 0,
            "collection_exceeded": 0,
            "watchdog_failures": 0,
            "wifi_validation_failures": 0,
            "location_failures": 0,
            "timeouts": 0,
            "poll_iterations": 120,
            "pairs": 100,
            "guard_pairs": 100,
            "reconciled": 100,
            "android_pairs": 100,
            "windows_pairs": 100,
            "failures": 0,
        },
        "timings": {
            "pair_age_ms": {"p99": 12.5, "max": 40.0},
            "collection_ms": {"android": 9.0, "windows": 8.0},
        },
        "limits": {
            "pairs": 100,
            "pair_age_p99_ms": 250,
            "pair_age_max_ms_exclusive": 500,
            "collection_max_ms": 100,
            "provider_age_max_ms_exclusive": 500,
        },
    }


def assert_operator_code_safe(case, code):
    case.assertIsInstance(code, str)
    case.assertLessEqual(len(code), 120)
    case.assertRegex(code, r"^[a-z][a-z0-9_]*(?::[a-z0-9_]+){0,4}$")
    case.assertLessEqual(len("ERROR " + code), 128)


def negative_qualification(failure="sample_stale", pairs=0):
    report = good_qualification()
    report["ok"] = False
    report["qualified"] = False
    report["failure"] = failure
    report["failure_reason"] = failure
    report["failures"] = [failure]
    report["pairs"] = pairs
    report["provider_observations"] = pairs
    if pairs == 0:
        report["p99_ms"] = None
        report["max_ms"] = None
        report["timings"]["pair_age_ms"] = {"p99": None, "max": None}
    report["counts"].update({
        "provider_calls": pairs,
        "provider_observations": pairs,
        "pairs": pairs,
        "guard_pairs": pairs,
        "reconciled": pairs,
        "android_pairs": pairs,
        "windows_pairs": pairs,
        "failures": 1,
        "poll_iterations": pairs,
    })
    return report


def real_qualification_observation(frame_seq, *, session_id="session-secret-1"):
    return {
        "schema": "direct-live-observation/1",
        "collector": "synthetic-trial-test",
        "phase": "during",
        "passive": True,
        "read_only": True,
        "fresh": True,
        "age_ms": 10,
        "duration_ms": 10,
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
            "sessions": [{"id": session_id, "state": "established"}],
        },
        "internet": {"status": "passed", "dns": "passed", "external_tcp": "passed"},
        "mobile": {"status": "observed", "samples": 2, "counter_bytes": 1000},
        "thermal": {"status": "observed", "level": 0},
        "foreground": {"status": "observed", "android": "background",
                       "windows": "background"},
        "activity": {"status": "observed", "android": "active",
                     "windows": "active", "evidence": "explicit"},
        "android_permissions": {"local_network": "granted",
                                "nearby_wifi_devices": "granted"},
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


def install_real_assess(env, *, seq_plan=None, observation_plan=None):
    seq_plan = list(seq_plan) if seq_plan is not None else [i + 1 for i in range(102)]
    observation_plan = observation_plan or (
        lambda idx: real_qualification_observation(idx + 1)
    )
    provider_state = {"index": 0, "calls": 0}
    for name in ("android", "windows"):
        guard = env.manager.guards[name]
        original_report = guard.report
        guard_state = {"seq": 1, "start": time.monotonic(), "reads": 0}

        def guard_report(_original=original_report):
            data = _original()
            data["latency"] = {"collection_ms": {"max": 5.0}}
            return data

        def current_sample(_guard_state=guard_state):
            if _guard_state["reads"] % 2 == 0:
                idx = min(_guard_state["reads"] // 2, len(seq_plan) - 1)
                _guard_state["seq"] = seq_plan[idx]
                _guard_state["start"] = time.monotonic()
            _guard_state["reads"] += 1
            return (_guard_state["seq"], _guard_state["start"])

        guard.report = guard_report
        guard.current_sample = current_sample

    def provider_call(_provider, phase):
        if phase != "during":
            raise AssertionError("qualification must request during observations")
        provider_state["calls"] += 1
        idx = provider_state["index"]
        provider_state["index"] = min(idx + 1, len(seq_plan) - 1)
        return observation_plan(idx)

    return provider_call, provider_state


class FakeGuard:
    def __init__(self, args):
        self.consumer = SimpleNamespace(args=list(args))
        self.ready = True
        self.healthy = True
        self.active_mode = True
        self.closed = False
        self.close_calls = 0

    def report(self):
        return {
            "started": True,
            "closed": self.closed,
            "ready": self.ready,
            "healthy": self.healthy,
            "active_mode": self.active_mode,
            "faulted": False,
            "failure_reason": None,
            "clock_offset_ms": 1234,
        }

    def close(self):
        self.close_calls += 1
        self.closed = True
        self.ready = False
        self.healthy = False


def android_guard_args(adb=ADB, serial=SERIAL):
    return [adb, "-d", "-s", serial, "shell", "run-as", ANDROID_PACKAGE, "sh", "-c", "true"]


def windows_guard_args(pid=PID, app_path=APP_PATH):
    return [
        "PassiveMonitor.exe", "--samples", "2000", "--interval-ms", "75",
        "--foreground-pid", str(pid), "--foreground-app-path", str(app_path),
        "--verify-association",
    ]


def make_manager(adb=ADB, serial=SERIAL, pid=PID, app_path=APP_PATH):
    manager = FastMonitorManager.__new__(FastMonitorManager)
    manager.guards = {
        "android": FakeGuard(android_guard_args(adb, serial)),
        "windows": FakeGuard(windows_guard_args(pid, app_path)),
    }
    manager._cond = threading.Condition(threading.RLock())
    manager._on_fault = None
    manager._failure_reason = None
    manager._fault_delivered = False
    manager._started = True
    manager._closed = False
    return manager


class FakeProvider(PreservationLiveProvider):
    def __init__(self, manager, observer, liveness, *, pid=PID, app_path=APP_PATH,
                 serial=SERIAL, adb=ADB):
        self._life_lock = threading.RLock()
        self._started = True
        self._closed = False
        self._fast_monitor = manager
        self._windows_foreground_pid = pid
        self._windows_foreground_app_path = str(app_path)
        self._android_serial = serial
        self._adb_path = adb
        self._liveness_slot = SimpleNamespace(func=liveness)
        self._liveness_authorization = None
        self._restoration_observer = observer
        self._max_wait_s = 0.05
        self._callback_timeout_s = 0.02
        self.calls = []
        self.close_calls = 0
        self.report_override = None

    def report(self):
        if self.report_override is not None:
            return self.report_override()
        return {
            "started": self.started,
            "closed": self.closed,
            "tcp_controls": {"status": "frozen"},
            "warmup_elapsed_ms": 2500,
            "min_warmup_s": 2.0,
            "callbacks": {
                "liveness": {"configured": True},
                "restoration_configured": True,
            },
            "last_cycle_error": None,
        }

    def __call__(self, phase):
        self.calls.append(phase)
        if phase == "restoration":
            value = self._restoration_observer({"phase": "restoration", "run_id": "test"})
            return {
                "phase": "restoration",
                "fresh": True,
                "age_ms": 0,
                "status": value.get("status"),
                "direct_residuals": value.get("direct_residuals"),
                "trial_pairings_present": value.get("trial_pairings_present"),
            }
        return {"phase": phase, "fresh": True, "age_ms": 0}

    def close(self):
        self.close_calls += 1
        self._closed = True


class FakeRestorationObserver:
    def __init__(self, baseline_result=True, mark_result=True, wait_result=True,
                 baseline_raises=False, start_raises=False):
        self.baseline_result = baseline_result
        self.mark_result = mark_result
        self.wait_result = wait_result
        self.baseline_raises = baseline_raises
        self.start_raises = start_raises
        self.calls = []
        self.wait_timeouts = []
        self.close_calls = 0

    def prepare_baseline(self):
        self.calls.append("prepare_baseline")
        if self.baseline_raises:
            raise RuntimeError("baseline_error")
        return self.baseline_result

    def start(self):
        self.calls.append("start")
        if self.start_raises:
            raise RuntimeError("start_error")
        return self

    def mark_cleanup_complete(self):
        self.calls.append("mark_cleanup_complete")
        return self.mark_result

    def wait_ready(self, timeout_s=1.0):
        self.calls.append("wait_ready")
        self.wait_timeouts.append(timeout_s)
        return self.wait_result

    def __call__(self, context):
        self.calls.append(("observe", context.get("phase")))
        return {
            "status": "observed",
            "reason": None,
            "direct_residuals": {"android": [], "windows": []},
            "trial_pairings_present": [],
        }

    def close(self):
        self.close_calls += 1
        self.calls.append("close")


class FakeWindowsChannel:
    instances = []

    def __init__(self):
        self.closed = False
        self.close_calls = 0
        FakeWindowsChannel.instances.append(self)

    def close(self):
        self.close_calls += 1
        self.closed = True


class RecordingAndroidTransport(bridge_mod.AndroidRunAsBridgeTransport):
    instances = []

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        RecordingAndroidTransport.instances.append(self)


class RecordingWindowsTransport(bridge_mod.WindowsDirectBridgeTransport):
    instances = []

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        RecordingWindowsTransport.instances.append(self)


class Env:
    pass


def make_env(tmpdir):
    env = Env()
    env.observer = FakeRestorationObserver()
    env.liveness = lambda context: {"status": "passed", "dns": "passed", "external_tcp": "passed"}
    env.manager = make_manager()
    env.provider = FakeProvider(env.manager, env.observer, env.liveness)
    env.authorization = BridgeAuthorization(
        config="B1-C", role=ROLE_ANDROID_GO, approval_reference=APPROVAL,
    )
    env.lease = issue_role_lease(
        role=ROLE_ANDROID_GO, issuer="test-issuer", approval_reference=APPROVAL,
        not_after=time.monotonic() + 60.0,
    )
    env.provider._authorization_id = env.lease.lease_id
    env.session = SESSION
    env.peer_reference = peer_reference(SESSION, "B1-C", SERIAL, WINRT)
    env.consent = FileConsent(
        session=SESSION, config="B1-C", sender="android", size=65536, port=45000,
        expires=time.monotonic() + 60.0, peer_reference=env.peer_reference,
    )
    ledger_path = Path(tmpdir) / "ledger.sqlite"
    direct_ledger.create(ledger_path)
    env.ledger = Ledger(ledger_path, "B1-C")
    env.selection_calls = []
    env.selection_result = True
    env.selection_hook = None

    def confirm(consent, serial, windows_peer_id):
        env.selection_calls.append((consent.session, serial, windows_peer_id))
        if env.selection_hook is not None:
            env.selection_hook()
        return env.selection_result

    env.confirm_selection = confirm
    env.kwargs = dict(
        manager=env.manager,
        provider=env.provider,
        liveness_observer=env.liveness,
        restoration_observer=env.observer,
        lease=env.lease,
        authorization=env.authorization,
        consent=env.consent,
        ledger=env.ledger,
        confirm_selection=env.confirm_selection,
        adb_path=ADB,
        serial=SERIAL,
        lab_apk_path=APK,
        windows_peer_id=WINRT,
        windows_foreground_pid=PID,
        windows_foreground_app_path=APP_PATH,
    )
    return env


def make_selected_env(tmpdir, sender):
    env = make_env(tmpdir)
    env.consent = FileConsent(
        session=SESSION, config="B1-C", sender=sender, size=65536, port=45000,
        expires=time.monotonic() + 60.0, peer_reference=env.peer_reference,
        name_hex=SELECTED_HEX, sha256=SELECTED_DIGEST,
    )
    env.kwargs["consent"] = env.consent
    return env


def make_fake_run(record, *, simulate_restoration=True, ok=True,
                  cleanup_verified=True, restoration_verified=True,
                  report_config="B1-C", report_session=SESSION,
                  signatures_verified=True, direct_counters_verified=True,
                  result_overrides=None):
    def fake_run(self):
        record["run_calls"] = record.get("run_calls", 0) + 1
        record["live_file"] = self
        if simulate_restoration:
            record["restoration_observation"] = self.bridge._live_collector("restoration")
        self.report = {
            "ok": ok,
            "config": report_config,
            "session": report_session,
            "bridge": {"cleanup": {"cleanup_verified": cleanup_verified}},
            "restoration": {"verified": restoration_verified},
        }
        result = {
            "bytes": self.consent.size,
            "sender": self.consent.sender,
            "sha256": (fixture_hash(self.consent.size)
                       if self.consent.sha256 is None else self.consent.sha256),
            "signatures_verified": signatures_verified,
            "direct_counters_verified": direct_counters_verified,
            "endpoint_elapsed_ns": {"android": 1, "windows": 1},
            "sustained_benchmark": False,
        }
        if result_overrides:
            result.update(result_overrides)
        return result

    return fake_run


class QualificationPredicateTests(unittest.TestCase):
    def test_exact_good_report_is_accepted(self):
        self.assertTrue(trial_mod.qualification_report_ok(good_qualification()))

    def test_unknown_or_non_success_values_are_rejected(self):
        def mutate(fn):
            report = good_qualification()
            fn(report)
            return report

        cases = [
            ("not_mapping", None),
            ("ok_false", mutate(lambda r: r.__setitem__("ok", False))),
            ("ok_none", mutate(lambda r: r.__setitem__("ok", None))),
            ("ok_truthy", mutate(lambda r: r.__setitem__("ok", 1))),
            ("qualified_false", mutate(lambda r: r.__setitem__("qualified", False))),
            ("qualified_missing", mutate(lambda r: r.pop("qualified"))),
            ("failure_present", mutate(lambda r: r.__setitem__("failure", "x"))),
            ("failures_nonempty", mutate(lambda r: r.__setitem__("failures", ["x"]))),
            ("failures_none", mutate(lambda r: r.__setitem__("failures", None))),
            ("unknown_top", mutate(lambda r: r.__setitem__("extra", True))),
            ("schema_unknown", mutate(lambda r: r.__setitem__("schema", "direct-qualification/2"))),
            ("pairs_99", mutate(lambda r: r.__setitem__("pairs", 99))),
            ("observations_99", mutate(lambda r: r.__setitem__("provider_observations", 99))),
            ("p99_none", mutate(lambda r: r.__setitem__("p99_ms", None))),
            ("p99_high", mutate(lambda r: r.__setitem__("p99_ms", 250.1))),
            ("max_500", mutate(lambda r: r.__setitem__("max_ms", 500.0))),
            ("collection_high", mutate(lambda r: r.__setitem__("max_collection_ms", 100.1))),
            ("collection_none", mutate(lambda r: r["collection_ms"].__setitem__("windows", None))),
            ("counts_extra", mutate(lambda r: r["counts"].__setitem__("mystery", 0))),
            ("counts_failure", mutate(lambda r: r["counts"].__setitem__("stale_samples", 1))),
            ("counts_pairs", mutate(lambda r: r["counts"].__setitem__("pairs", 99))),
            ("timings_mismatch", mutate(lambda r: r["timings"]["pair_age_ms"].__setitem__("p99", 99.0))),
            ("limits_changed", mutate(lambda r: r["limits"].__setitem__("pair_age_p99_ms", 300))),
            ("limits_extra", mutate(lambda r: r["limits"].__setitem__("extra", 1))),
        ]
        for name, report in cases:
            with self.subTest(name=name):
                self.assertFalse(trial_mod.qualification_report_ok(report))

    def test_well_formed_negative_report_propagates_allowlisted_code_and_pairs(self):
        cases = (
            ("sample_stale", 23, "sample_stale:pairs_23"),
            ("sample_stale:windows", 23, "sample_stale:windows:pairs_23"),
            ("preservation:tcp_sessions:tcp_sessions_missing", 1,
             "preservation:tcp_sessions:tcp_sessions_missing:pairs_1"),
            ("preservation:sta:sta_changed", 0,
             "preservation:sta:sta_changed:pairs_0"),
            ("p99_exceeded", 100, "p99_exceeded:pairs_100"),
            ("collection_too_slow:windows", 0,
             "collection_too_slow:windows:pairs_0"),
            ("timeout_invalid", 0, "timeout_invalid:pairs_0"),
            ("worker_unknown", 0, "worker_unknown:pairs_0"),
            ("monitor_not_active", 0, "monitor_not_active:pairs_0"),
            ("guard_not_active:windows", 0, "guard_not_active:windows:pairs_0"),
            ("preservation:activity:worker_inactive", 0,
             "preservation:activity:worker_inactive:pairs_0"),
        )
        for failure, pairs, expected in cases:
            with self.subTest(failure=failure):
                report = negative_qualification(failure, pairs)
                self.assertFalse(trial_mod.qualification_report_ok(report))
                self.assertEqual(trial_mod._qualification_failure(report), expected)
                assert_operator_code_safe(self, "qualification_failed:" + expected)

    def test_manager_and_guard_failure_reasons_require_allowlisted_match(self):
        manager = SimpleNamespace(failure_reason="windows:sample_unhealthy:tcp_lost")
        manager_report = negative_qualification("manager_failed", 0)
        self.assertEqual(
            trial_mod._qualification_failure(manager_report, manager=manager),
            "manager_failed:windows:sample_unhealthy:tcp_lost",
        )
        assert_operator_code_safe(
            self,
            "qualification_failed:manager_failed:windows:sample_unhealthy:tcp_lost",
        )
        guard_report = negative_qualification("guard_failed:windows", 0)
        self.assertEqual(
            trial_mod._qualification_failure(guard_report, manager=manager),
            "guard_failed:windows:sample_unhealthy:tcp_lost",
        )
        assert_operator_code_safe(
            self,
            "qualification_failed:guard_failed:windows:sample_unhealthy:tcp_lost",
        )
        android_manager = SimpleNamespace(
            failure_reason="android:sample_unhealthy:sampling_stale"
        )
        self.assertEqual(
            trial_mod._qualification_failure(guard_report, manager=android_manager),
            "guard_failed:windows:pairs_0",
        )
        for bad in (
            "windows:sample_unhealthy:/tmp/secret",
            "windows:sample_unhealthy:tcp_lost:extra",
            "windows:sample_unhealthy:token_secret",
            "windows:not_a_real_reason",
            "windows:sample_unhealthy:tcp_lost\n",
            None, 123, object(),
        ):
            with self.subTest(bad=bad):
                bad_manager = SimpleNamespace(failure_reason=bad)
                suffix = trial_mod._qualification_failure(manager_report, manager=bad_manager)
                self.assertEqual(suffix, "manager_failed:pairs_0")
                self.assertNotIn("secret", suffix)
                self.assertNotIn("token", suffix)

    def test_malformed_or_untrusted_negative_reports_use_generic_fallback(self):
        cases = []

        def add(name, mutate):
            report = negative_qualification("sample_stale", 23)
            mutate(report)
            cases.append((name, report))

        def set_failure(value):
            def mutate(report):
                report["failure"] = value
                report["failure_reason"] = value
                report["failures"] = [value]
            return mutate

        for name, value in (
            ("unknown", "arbitrary_reason"),
            ("path", "sample_stale:/tmp/secret"),
            ("address", "sample_stale:10.0.0.1"),
            ("token", "sample_stale:token_secret"),
            ("uppercase", "SAMPLE_STALE"),
            ("watchdog_unknown_check", "preservation:evil:token"),
            ("watchdog_unknown_reason", "preservation:sta:evil_reason"),
            ("empty", ""),
            ("none", None),
        ):
            add(name, set_failure(value))
        add("failure_mismatch",
            lambda r: r.__setitem__("failure_reason", "p99_exceeded"))
        add("failures_extra", lambda r: r["failures"].append("sample_stale"))
        add("failures_empty", lambda r: r.__setitem__("failures", []))
        add("pairs_negative", lambda r: r.__setitem__("pairs", -1))
        add("pairs_too_high", lambda r: r.__setitem__("pairs", 101))
        add("pairs_bool", lambda r: r.__setitem__("pairs", True))
        add("pairs_string", lambda r: r.__setitem__("pairs", "23"))
        add("counts_pairs_mismatch",
            lambda r: r["counts"].__setitem__("pairs", 22))
        add("counts_failures_mismatch",
            lambda r: r["counts"].__setitem__("failures", 0))
        add("counts_extra", lambda r: r["counts"].__setitem__("extra", 0))
        add("counts_negative", lambda r: r["counts"].__setitem__("timeouts", -1))
        add("timings_mismatch",
            lambda r: r["timings"]["pair_age_ms"].__setitem__("p99", 1.0))
        add("limits_changed", lambda r: r["limits"].__setitem__("pairs", 99))
        add("collection_mismatch",
            lambda r: r["collection_ms"].__setitem__("android", 9.5))
        for name, report in cases:
            with self.subTest(name=name):
                self.assertFalse(trial_mod.qualification_report_ok(report))
                result = trial_mod._qualification_failure(report)
                self.assertEqual(result, "not_qualified")
                self.assertNotIn("secret", result)
                self.assertNotIn("token", result)
                self.assertNotIn("10.0.0.1", result)
        self.assertEqual(trial_mod._qualification_failure(None), "report_invalid")
        self.assertEqual(
            trial_mod._qualification_failure({"schema": "direct-qualification/1"}),
            "report_unknown_fields",
        )


class RestorationCollectorTests(unittest.TestCase):
    def test_boundary_once_bounded_and_only_after_cleanup_verified(self):
        calls = []

        class Observer:
            def mark_cleanup_complete(self):
                calls.append("mark")
                return True

            def wait_ready(self, timeout_s):
                calls.append(("wait", timeout_s))
                return True

        class Provider:
            _max_wait_s = 0.10
            _callback_timeout_s = 0.05

            def __call__(self, phase):
                calls.append(("provider", phase))
                return {"phase": phase, "status": "observed"}

        policy = WatchdogPolicy()
        bridge = SimpleNamespace(_watchdog=SimpleNamespace(
            state=SimpleNamespace(value="restoration"), _cleanup_verified=True,
        ))
        collector = trial_mod._RestorationCollector(
            provider=Provider(), observer=Observer(), policy=policy,
            bridge_getter=lambda: bridge,
        )
        self.assertEqual(collector("preflight"), {"phase": "preflight", "status": "observed"})
        self.assertEqual(collector("during"), {"phase": "during", "status": "observed"})
        self.assertEqual(calls, [("provider", "preflight"), ("provider", "during")])
        self.assertEqual(collector.boundary_calls, 0)

        first = collector("restoration")
        self.assertEqual(first["phase"], "restoration")
        self.assertEqual(collector.boundary_calls, 1)
        self.assertEqual(collector.mark_result, True)
        self.assertEqual(calls[2], "mark")
        self.assertEqual(calls[3][0], "wait")
        expected_budget = policy.collector_timeout_s - 0.10 - 0.05 - trial_mod.RESTORATION_WAIT_MARGIN_S
        self.assertAlmostEqual(calls[3][1], expected_budget)
        self.assertLess(calls[3][1], policy.collector_timeout_s)
        self.assertEqual(calls[4], ("provider", "restoration"))
        self.assertTrue(collector.wait_ready_result)

        collector("restoration")
        self.assertEqual(collector.boundary_calls, 1)
        self.assertEqual(collector.restoration_calls, 2)
        self.assertEqual(calls.count("mark"), 1)
        self.assertEqual(calls.count(("provider", "restoration")), 2)
        self.assertIs(collector._policy, policy)
        self.assertEqual(policy.collector_timeout_s, 1.0)

    def test_cleanup_unverified_or_wrong_state_never_marks_boundary(self):
        for state, verified in (("restoration", False), ("cleanup", True), ("restoration", None)):
            with self.subTest(state=state, verified=verified):
                calls = []

                class Observer:
                    def mark_cleanup_complete(self):
                        calls.append("mark")
                        return True

                    def wait_ready(self, timeout_s):
                        calls.append("wait")
                        return True

                class Provider:
                    _max_wait_s = 0.05
                    _callback_timeout_s = 0.02

                    def __call__(self, phase):
                        calls.append(("provider", phase))
                        return {"phase": phase}

                bridge = SimpleNamespace(_watchdog=SimpleNamespace(
                    state=SimpleNamespace(value=state), _cleanup_verified=verified,
                ))
                collector = trial_mod._RestorationCollector(
                    provider=Provider(), observer=Observer(), policy=WatchdogPolicy(),
                    bridge_getter=lambda: bridge,
                )
                with self.assertRaises(trial_mod.LabTrialError) as caught:
                    collector("restoration")
                self.assertEqual(caught.exception.code, "restoration_before_cleanup_verified")
                self.assertEqual(calls, [])
                self.assertEqual(collector.boundary_calls, 1)

    def test_boundary_false_fails_closed_without_provider_collection(self):
        calls = []

        class Observer:
            def mark_cleanup_complete(self):
                calls.append("mark")
                return False

            def wait_ready(self, timeout_s):
                calls.append("wait")
                return True

        class Provider:
            _max_wait_s = 0.05
            _callback_timeout_s = 0.02

            def __call__(self, phase):
                calls.append(("provider", phase))
                return {"phase": phase}

        collector = trial_mod._RestorationCollector(
            provider=Provider(), observer=Observer(), policy=WatchdogPolicy(),
            bridge_getter=lambda: None,
        )
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            collector("restoration")
        self.assertEqual(caught.exception.code, "restoration_boundary_failed")
        self.assertEqual(calls, ["mark"])
        self.assertEqual(collector.boundary_calls, 1)

    def test_wait_false_and_zero_budget_fail_closed_without_faking_sample(self):
        calls = []

        class Observer:
            def __init__(self, ready):
                self.ready = ready

            def mark_cleanup_complete(self):
                calls.append("mark")
                return True

            def wait_ready(self, timeout_s):
                calls.append(("wait", timeout_s))
                return self.ready

        class Provider:
            _max_wait_s = 0.05
            _callback_timeout_s = 0.02

            def __call__(self, phase):
                calls.append(("provider", phase))
                return {"phase": phase, "status": "unknown", "fresh": False}

        collector = trial_mod._RestorationCollector(
            provider=Provider(), observer=Observer(False), policy=WatchdogPolicy(),
            bridge_getter=lambda: None,
        )
        result = collector("restoration")
        self.assertEqual(result["status"], "unknown")
        self.assertFalse(collector.wait_ready_result)
        self.assertEqual(collector.wait_calls, 1)
        self.assertEqual(calls[0], "mark")
        self.assertEqual(calls[1][0], "wait")
        self.assertEqual(calls[2], ("provider", "restoration"))

        calls.clear()
        tight = WatchdogPolicy(collector_timeout_s=0.05)
        collector2 = trial_mod._RestorationCollector(
            provider=Provider(), observer=Observer(True), policy=tight,
            bridge_getter=lambda: None,
        )
        collector2("restoration")
        self.assertEqual(collector2.wait_calls, 0)
        self.assertEqual(collector2.wait_budget_s, 0.0)
        self.assertFalse(collector2.wait_ready_result)
        self.assertEqual(calls, ["mark", ("provider", "restoration")])


class TrialTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.env = make_env(self._tmp.name)
        FakeWindowsChannel.instances = []
        RecordingAndroidTransport.instances = []
        RecordingWindowsTransport.instances = []

    def patches(self, assess_return=None, fake_run=None, record_assess=None,
                patch_assess=True):
        assess_return = good_qualification() if assess_return is None else assess_return

        def assess(manager, provider):
            if record_assess is not None:
                record_assess.append((manager, provider))
            return assess_return

        stack = mock.patch.multiple(
            trial_mod,
            AndroidRunAsBridgeTransport=RecordingAndroidTransport,
            WindowsDirectBridgeTransport=RecordingWindowsTransport,
        )
        stack.start()
        self.addCleanup(stack.stop)
        if patch_assess:
            p1 = mock.patch.object(trial_mod.direct_qualification, "assess", side_effect=assess)
            p1.start()
            self.addCleanup(p1.stop)
        p2 = mock.patch.object(live_mod, "WindowsChannel", FakeWindowsChannel)
        p2.start()
        self.addCleanup(p2.stop)
        if fake_run is not None:
            p3 = mock.patch.object(live_mod.LiveFile, "run", fake_run)
            p3.start()
            self.addCleanup(p3.stop)

    def assert_fail_code(self, code, assess_calls=None):
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**self.env.kwargs)
        self.assertEqual(caught.exception.code, code)
        if assess_calls is not None:
            self.assertEqual(assess_calls, [])

    def test_successful_offline_composition_with_real_bridge_and_livefile(self):
        record = {}
        assess_calls = []
        self.patches(fake_run=make_fake_run(record), record_assess=assess_calls)
        policy = bridge_mod.default_watchdog_policy()
        kwargs = dict(self.env.kwargs, watchdog_policy=policy)
        report = trial_mod.run_direct_lab_trial(**kwargs)

        self.assertIs(report["ok"], True)
        self.assertEqual(report["schema"], trial_mod.SCHEMA)
        self.assertEqual(report["config"], "B1-C")
        self.assertEqual(report["role"], ROLE_ANDROID_GO)
        self.assertEqual(report["session"], SESSION)
        self.assertEqual(report["qualification"], good_qualification())
        self.assertEqual(report["transfer"], {
            "bytes": 65536,
            "sender": "android",
            "sha256": fixture_hash(65536),
            "signatures_verified": True,
            "direct_counters_verified": True,
            "endpoint_elapsed_ns": {"android": 1, "windows": 1},
            "sustained_benchmark": False,
        })
        self.assertTrue(report["restoration"]["baseline_prepared"])
        self.assertTrue(report["restoration"]["background_started"])
        self.assertEqual(report["restoration"]["cleanup_boundary_calls"], 1)
        self.assertEqual(report["restoration"]["wait_calls"], 1)
        self.assertIs(report["restoration"]["wait_ready"], True)
        self.assertLessEqual(report["restoration"]["wait_budget_s"], policy.collector_timeout_s)
        self.assertEqual(report["cleanup"]["cleanup_verified"], True)

        # Same manager/provider objects throughout.
        self.assertEqual(len(assess_calls), 1)
        self.assertIs(assess_calls[0][0], self.env.manager)
        self.assertIs(assess_calls[0][1], self.env.provider)
        live = record["live_file"]
        self.assertIs(live.bridge._fast_monitor, self.env.manager)
        self.assertIs(live.bridge._policy, policy)
        self.assertIs(live.bridge._transports["android"], RecordingAndroidTransport.instances[0])
        self.assertIs(live.bridge._transports["windows"], RecordingWindowsTransport.instances[0])
        self.assertIs(live.channels["windows"], FakeWindowsChannel.instances[0])
        self.assertIsInstance(live.channels["android"].pipe, AndroidJavaFileMailboxSession)
        self.assertIs(live.channels["android"].clock, live.channels["android"].pipe)
        self.assertIsInstance(RecordingAndroidTransport.instances[0]._session,
                              AndroidJavaRadioMailboxSession)
        self.assertIsNot(live.channels["android"].pipe,
                         RecordingAndroidTransport.instances[0]._session)
        self.assertEqual(live.channels["android"].pipe._lab_apk_path, APK)
        self.assertEqual(live.channels["android"].pipe._mode, "file")
        self.assertEqual(RecordingAndroidTransport.instances[0]._session._mode, "radio")
        self.assertEqual(RecordingAndroidTransport.instances[0]._poll_interval_s, 0.015)

        # Explicit selection, qualification order, observer lifecycle.
        self.assertEqual(self.env.selection_calls, [(SESSION, SERIAL, WINRT)])
        self.assertEqual(self.env.observer.calls, [
            "prepare_baseline", "start", "mark_cleanup_complete", "wait_ready",
            ("observe", "restoration"), "close",
        ])
        self.assertEqual(self.env.provider.calls, ["restoration"])
        self.assertEqual(record["restoration_observation"]["status"], "observed")
        self.assertEqual(self.env.observer.wait_timeouts[0], report["restoration"]["wait_budget_s"])

        # Cleanup via context manager: provider/manager/observer/channels/transports.
        self.assertTrue(self.env.provider.closed)
        self.assertEqual(self.env.provider.close_calls, 1)
        self.assertTrue(self.env.manager.closed)
        self.assertEqual(self.env.observer.close_calls, 1)
        self.assertTrue(live.channels["windows"].closed)
        self.assertTrue(live.channels["android"].pipe._closed)
        self.assertTrue(RecordingAndroidTransport.instances[0]._closed)
        self.assertTrue(RecordingWindowsTransport.instances[0]._closed)
        self.assertEqual(record["run_calls"], 1)

    def test_trial_accepts_omitted_windows_foreground_args_in_active_mode(self):
        record = {}
        self.patches(fake_run=make_fake_run(record))
        kwargs = dict(self.env.kwargs)
        kwargs.pop("windows_foreground_pid")
        kwargs.pop("windows_foreground_app_path")
        report = trial_mod.run_direct_lab_trial(**kwargs)
        self.assertIs(report["ok"], True)
        self.assertIn("--verify-association",
                      record["live_file"].bridge._transports["windows"]._host_args)

    def test_trial_requires_active_manager_and_guard_mode(self):
        def fresh(sub):
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            directory = Path(tmp.name) / sub
            directory.mkdir()
            return make_env(str(directory))

        env = fresh("one")
        env.manager.guards["android"].active_mode = False
        calls = []
        self.patches(record_assess=calls)
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**env.kwargs)
        self.assertEqual(caught.exception.code, "monitor_not_active")
        self.assertEqual(calls, [])

        env2 = fresh("two")
        env2.manager.guards["windows"].active_mode = False
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**env2.kwargs)
        self.assertEqual(caught.exception.code, "monitor_not_active")
        self.assertEqual(calls, [])

        env3 = fresh("three")
        original = env3.manager.guards["windows"].report
        env3.manager.guards["windows"].report = lambda: dict(original(), active_mode=False)
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**env3.kwargs)
        self.assertEqual(caught.exception.code, "guard_not_active:windows")
        self.assertEqual(calls, [])

    def test_selected_directions_bind_result_and_drop_unknown_keys(self):
        for sender in ("android", "windows"):
            with self.subTest(sender=sender):
                FakeWindowsChannel.instances = []
                RecordingAndroidTransport.instances = []
                RecordingWindowsTransport.instances = []
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                e = make_selected_env(tmp.name, sender)
                record = {}
                elapsed = {"android": 123456789, "windows": 987654321}
                self.patches(fake_run=make_fake_run(
                    record,
                    result_overrides={
                        "endpoint_elapsed_ns": elapsed,
                        "unknown_result_key": "must_not_be_copied",
                        "authorization": "unexpected",
                    },
                ))
                report = trial_mod.run_direct_lab_trial(**e.kwargs)

                self.assertIs(report["ok"], True)
                self.assertEqual(report["transfer"], {
                    "bytes": e.consent.size,
                    "sender": sender,
                    "sha256": SELECTED_DIGEST,
                    "signatures_verified": True,
                    "direct_counters_verified": True,
                    "endpoint_elapsed_ns": elapsed,
                    "sustained_benchmark": False,
                })
                self.assertNotIn("unknown_result_key", report["transfer"])
                self.assertNotIn("authorization", report["transfer"])
                self.assertIs(report["cleanup"]["cleanup_verified"], True)
                self.assertIs(report["restoration"]["verified"], True)
                self.assertEqual(report["restoration"]["cleanup_boundary_calls"], 1)
                self.assertEqual(e.selection_calls, [(SESSION, SERIAL, WINRT)])
                self.assertEqual(e.observer.calls, [
                    "prepare_baseline", "start", "mark_cleanup_complete",
                    "wait_ready", ("observe", "restoration"), "close",
                ])
                self.assertEqual(e.provider.calls, ["restoration"])
                self.assertTrue(e.provider.closed)
                self.assertTrue(e.manager.closed)
                self.assertEqual(e.observer.close_calls, 1)
                live = record["live_file"]
                self.assertTrue(live.channels["windows"].closed)
                self.assertTrue(live.channels["android"].pipe._closed)
                self.assertTrue(RecordingAndroidTransport.instances[0]._closed)
                self.assertTrue(RecordingWindowsTransport.instances[0]._closed)

    def test_late_transfer_result_mismatches_fail_closed(self):
        cases = [
            ("generated_sender", None, {"sender": "windows"}),
            ("generated_bytes", None, {"bytes": 65535}),
            ("generated_digest", None, {"sha256": OTHER_DIGEST}),
            ("selected_digest", "windows", {"sha256": fixture_hash(65536)}),
        ]
        for name, selected_sender, overrides in cases:
            with self.subTest(case=name):
                FakeWindowsChannel.instances = []
                RecordingAndroidTransport.instances = []
                RecordingWindowsTransport.instances = []
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                e = (make_env(tmp.name) if selected_sender is None
                     else make_selected_env(tmp.name, selected_sender))
                record = {}
                trial = trial_mod.DirectLabTrial(**e.kwargs)
                self.patches(fake_run=make_fake_run(
                    record, result_overrides=overrides,
                ))
                with self.assertRaises(trial_mod.LabTrialError) as caught:
                    trial.run()

                self.assertEqual(caught.exception.code, "transfer_result_mismatch")
                self.assertIsNone(trial.report)
                self.assertEqual(record["run_calls"], 1)
                self.assertIn("restoration_observation", record)
                self.assertEqual(e.observer.calls, [
                    "prepare_baseline", "start", "mark_cleanup_complete",
                    "wait_ready", ("observe", "restoration"), "close",
                ])
                self.assertEqual(e.provider.calls, ["restoration"])
                self.assertTrue(e.provider.closed)
                self.assertTrue(e.manager.closed)
                self.assertEqual(e.observer.close_calls, 1)
                live = record["live_file"]
                self.assertTrue(live.channels["windows"].closed)
                self.assertTrue(live.channels["android"].pipe._closed)
                self.assertTrue(RecordingAndroidTransport.instances[0]._closed)
                self.assertTrue(RecordingWindowsTransport.instances[0]._closed)

    def test_one_shot_reuse_is_rejected(self):
        record = {}
        self.patches(fake_run=make_fake_run(record))
        trial = trial_mod.DirectLabTrial(**self.env.kwargs)
        with trial as running:
            first = running.run()
            self.assertTrue(first["ok"])
            with self.assertRaises(trial_mod.LabTrialError) as caught:
                running.run()
            self.assertEqual(caught.exception.code, "trial_already_run")
        self.assertTrue(self.env.provider.closed)
        self.assertTrue(self.env.manager.closed)
        self.assertEqual(record["run_calls"], 1)
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial.run()
        self.assertEqual(caught.exception.code, "trial_already_run")

    def test_qualification_rejection_blocks_dispatch_and_cleans_up(self):
        bad = good_qualification()
        bad["counts"]["stale_samples"] = 1
        record = {}
        self.patches(assess_return=bad, fake_run=make_fake_run(record))
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**self.env.kwargs)
        self.assertEqual(caught.exception.code, "qualification_failed:counts_failure_nonzero")
        self.assertEqual(record.get("run_calls", 0), 0)
        self.assertEqual(self.env.selection_calls, [])
        self.assertEqual(self.env.observer.calls, ["prepare_baseline", "close"])
        self.assertTrue(self.env.provider.closed)
        self.assertTrue(self.env.manager.closed)
        self.assertTrue(RecordingAndroidTransport.instances[0]._closed)
        self.assertTrue(RecordingWindowsTransport.instances[0]._closed)
        self.assertEqual(FakeWindowsChannel.instances, [])

    def test_assess_exception_blocks_dispatch(self):
        record = {}
        self.patches(fake_run=make_fake_run(record))
        with mock.patch.object(trial_mod.direct_qualification, "assess",
                               side_effect=RuntimeError("boom")):
            with self.assertRaises(trial_mod.LabTrialError) as caught:
                trial_mod.run_direct_lab_trial(**self.env.kwargs)
        self.assertEqual(caught.exception.code, "qualification_assess_failed")
        self.assertEqual(record.get("run_calls", 0), 0)

    def test_real_assess_failure_propagates_reason_and_pair_count(self):
        e = self.fresh_env()
        seq_plan = [i + 1 for i in range(102)]
        seq_plan[23] = 22
        provider_call, _state = install_real_assess(e, seq_plan=seq_plan)
        record = {}
        self.patches(patch_assess=False, fake_run=make_fake_run(record))
        with mock.patch.object(FakeProvider, "__call__", provider_call):
            with self.assertRaises(trial_mod.LabTrialError) as caught:
                trial_mod.run_direct_lab_trial(**e.kwargs)
        code = caught.exception.code
        self.assertEqual(code, "qualification_failed:seq_regression:android:pairs_23")
        assert_operator_code_safe(self, code)
        self.assertEqual(record.get("run_calls", 0), 0)
        self.assertEqual(e.selection_calls, [])
        self.assertTrue(e.provider.closed)
        self.assertTrue(e.manager.closed)

    def test_real_assess_watchdog_failure_redacts_ids_and_paths(self):
        secret_session = "SESSION-SECRET-12345"
        secret_route = "ROUTE-SECRET-98765"
        secret_path = "C:\\Users\\secret\\route.json"

        def observation_plan(idx):
            obs = real_qualification_observation(idx + 1, session_id=secret_session)
            obs["routes"]["windows"]["default_route_id"] = secret_route
            obs["routes"]["android"]["gateway_id"] = secret_path
            if idx >= 1:
                obs["tcp_sessions"]["sessions"] = [
                    {"id": "other-" + secret_session, "state": "established"}
                ]
            return obs

        e = self.fresh_env()
        provider_call, _state = install_real_assess(e, observation_plan=observation_plan)
        record = {}
        self.patches(patch_assess=False, fake_run=make_fake_run(record))
        with mock.patch.object(FakeProvider, "__call__", provider_call):
            with self.assertRaises(trial_mod.LabTrialError) as caught:
                trial_mod.run_direct_lab_trial(**e.kwargs)
        code = caught.exception.code
        self.assertEqual(
            code,
            "qualification_failed:preservation:tcp_sessions:"
            "tcp_sessions_missing:pairs_1",
        )
        assert_operator_code_safe(self, code)
        for secret in (secret_session, secret_route, secret_path, "other-"):
            self.assertNotIn(secret, code)
        self.assertEqual(record.get("run_calls", 0), 0)
        self.assertEqual(e.selection_calls, [])

    def test_manager_failed_propagates_only_trustworthy_allowlisted_reason(self):
        e = self.fresh_env()
        e.manager._failure_reason = "windows:sample_unhealthy:tcp_lost"
        calls = []
        self.patches(record_assess=calls)
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**e.kwargs)
        code = caught.exception.code
        self.assertEqual(code, "manager_failed:windows:sample_unhealthy:tcp_lost")
        assert_operator_code_safe(self, code)
        self.assertEqual(calls, [])
        for bad in (
            "windows:sample_unhealthy:/tmp/secret",
            "windows:sample_unhealthy:tcp_lost:extra",
            "windows:sample_unhealthy:token_secret",
            "windows:not_a_real_reason",
            "windows:sample_unhealthy:tcp_lost\n",
            "android:fault",
            7, object(),
        ):
            with self.subTest(bad=bad):
                env = self.fresh_env()
                env.manager._failure_reason = bad
                self.fail_with(env, lambda _env: None, "manager_failed")

    def test_guard_failed_propagates_only_trustworthy_allowlisted_reason(self):
        e = self.fresh_env()
        guard = e.manager.guards["windows"]
        original = guard.report
        guard.report = lambda: dict(
            original(), failure_reason="sample_unhealthy:tcp_lost", faulted=True,
        )
        self.fail_with(
            e, lambda _env: None,
            "guard_failed:windows:sample_unhealthy:tcp_lost",
        )

        e2 = self.fresh_env()
        guard2 = e2.manager.guards["windows"]
        original2 = guard2.report
        guard2.report = lambda: dict(
            original2(), failure_reason="sample_unhealthy:/tmp/secret", faulted=True,
        )
        self.fail_with(e2, lambda _env: None, "guard_failed:windows")

    def test_missing_or_unbound_observers_rejected_before_assessment(self):
        cases = []
        env = self.env
        cases.append(("liveness_required", lambda: setattr(env, "liveness", None),
                      lambda: env.kwargs.__setitem__("liveness_observer", None),
                      "liveness_observer_required"))
        cases.append(("restoration_required", lambda: setattr(env, "observer", None),
                      lambda: env.kwargs.__setitem__("restoration_observer", None),
                      "restoration_observer_required"))
        cases.append(("liveness_unbound", lambda: None,
                      lambda: env.kwargs.__setitem__("liveness_observer", lambda c: {}),
                      "liveness_observer_not_bound"))
        cases.append(("restoration_unbound", lambda: None,
                      lambda: env.kwargs.__setitem__("restoration_observer", FakeRestorationObserver()),
                      "restoration_observer_not_bound"))
        for name, _setup, patch_kwargs, expected in cases:
            with self.subTest(name=name):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                e = make_env(tmp.name)
                e.kwargs = dict(env.kwargs)
                # rebuild kwargs for this env
                e.kwargs = dict(
                    manager=e.manager, provider=e.provider,
                    liveness_observer=e.liveness, restoration_observer=e.observer,
                    lease=e.lease, authorization=e.authorization, consent=e.consent,
                    ledger=e.ledger, confirm_selection=e.confirm_selection,
                    adb_path=ADB, serial=SERIAL, lab_apk_path=APK,
                    windows_peer_id=WINRT, windows_foreground_pid=PID,
                    windows_foreground_app_path=APP_PATH,
                )
                if name == "liveness_required":
                    e.kwargs["liveness_observer"] = None
                elif name == "restoration_required":
                    e.kwargs["restoration_observer"] = None
                elif name == "liveness_unbound":
                    e.kwargs["liveness_observer"] = lambda c: {}
                else:
                    e.kwargs["restoration_observer"] = FakeRestorationObserver()
                calls = []
                self.patches(record_assess=calls)
                with self.assertRaises(trial_mod.LabTrialError) as caught:
                    trial_mod.run_direct_lab_trial(**e.kwargs)
                self.assertEqual(caught.exception.code, expected)
                self.assertEqual(calls, [])

    def test_liveness_fallback_and_provider_callback_config_required(self):
        self.env.provider._liveness_authorization = object()
        calls = []
        self.patches(record_assess=calls)
        self.assert_fail_code("liveness_fallback_not_allowed", calls)

        self.env.provider._liveness_authorization = None
        self.env.provider.report_override = lambda: {
            "started": True, "closed": False,
            "tcp_controls": {"status": "frozen"}, "warmup_elapsed_ms": 2500,
            "min_warmup_s": 2.0,
            "callbacks": {"liveness": {"configured": False}, "restoration_configured": True},
        }
        self.assert_fail_code("liveness_callback_not_configured", calls)

        self.env.provider.report_override = lambda: {
            "started": True, "closed": False,
            "tcp_controls": {"status": "frozen"}, "warmup_elapsed_ms": 2500,
            "min_warmup_s": 2.0,
            "callbacks": {"liveness": {"configured": True}, "restoration_configured": False},
        }
        self.assert_fail_code("restoration_callback_not_configured", calls)

    def test_restoration_observer_lifecycle_methods_required(self):
        class CallableOnly:
            def __call__(self, context):
                return {}

        for method in ("prepare_baseline", "start", "mark_cleanup_complete", "wait_ready"):
            with self.subTest(method=method):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                e = make_env(tmp.name)
                observer = CallableOnly()
                if method != "prepare_baseline":
                    observer.prepare_baseline = lambda: True
                if method != "start":
                    observer.start = lambda: observer
                if method != "mark_cleanup_complete":
                    observer.mark_cleanup_complete = lambda: True
                if method != "wait_ready":
                    observer.wait_ready = lambda timeout_s: True
                e.observer = observer
                e.provider._restoration_observer = observer
                e.kwargs["restoration_observer"] = observer
                calls = []
                self.patches(record_assess=calls)
                with self.assertRaises(trial_mod.LabTrialError) as caught:
                    trial_mod.run_direct_lab_trial(**e.kwargs)
                self.assertEqual(caught.exception.code,
                                 "restoration_observer_" + method + "_required")
                self.assertEqual(calls, [])

    def fresh_env(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return make_env(tmp.name)

    def fail_with(self, e, mutate, expected):
        calls = []
        self.patches(record_assess=calls)
        mutate(e)
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**e.kwargs)
        self.assertEqual(caught.exception.code, expected)
        self.assertEqual(calls, [])
        return e

    def test_windows_foreground_pid_and_path_binding_required(self):
        self.fail_with(
            self.fresh_env(),
            lambda e: setattr(e.provider, "_windows_foreground_pid", PID + 1),
            "provider_windows_pid_mismatch",
        )
        self.fail_with(
            self.fresh_env(),
            lambda e: setattr(e.provider, "_windows_foreground_app_path", "C:/other/FastShare.exe"),
            "provider_windows_app_path_mismatch",
        )
        self.fail_with(
            self.fresh_env(),
            lambda e: e.kwargs.__setitem__("windows_foreground_app_path", "C:/other/FastShare.exe"),
            "windows_foreground_app_path_invalid",
        )
        self.fail_with(
            self.fresh_env(),
            lambda e: e.kwargs.__setitem__("windows_foreground_pid", True),
            "windows_foreground_pid_invalid",
        )
        self.fail_with(
            self.fresh_env(),
            lambda e: e.manager.guards["windows"].consumer.args.remove("--verify-association"),
            "manager_windows_association_unverified",
        )

        def wrong_pid(e):
            args = e.manager.guards["windows"].consumer.args
            args[args.index("--foreground-pid") + 1] = "9999"

        self.fail_with(self.fresh_env(), wrong_pid, "manager_windows_pid_mismatch")

        def wrong_path(e):
            args = e.manager.guards["windows"].consumer.args
            args[args.index("--foreground-app-path") + 1] = "C:/other/FastShare.exe"

        self.fail_with(self.fresh_env(), wrong_path, "manager_windows_app_path_mismatch")

    def test_android_usb_lab_apk_and_manager_binding_required(self):
        for bad_serial in ("192.168.1.10:5555", "adb-123._adb-tls-connect._tcp", "emulator-5554"):
            with self.subTest(bad_serial=bad_serial):
                calls = []
                self.patches(record_assess=calls)
                e = self.fresh_env()
                e.kwargs["serial"] = bad_serial
                with self.assertRaises(trial_mod.LabTrialError) as caught:
                    trial_mod.run_direct_lab_trial(**e.kwargs)
                self.assertIn("serial", caught.exception.code)
                self.assertEqual(calls, [])

        for bad_apk in ("/data/local/tmp/base.apk", "/data/app/other/base.apk",
                        "/data/app/~~abc/com.fastshare.app.directlab-def/split.apk"):
            with self.subTest(bad_apk=bad_apk):
                self.fail_with(
                    self.fresh_env(),
                    lambda e, value=bad_apk: e.kwargs.__setitem__("lab_apk_path", value),
                    "android_lab_apk_path_invalid",
                )

        self.fail_with(
            self.fresh_env(),
            lambda e: setattr(e.provider, "_android_serial", "USB-OTHER"),
            "provider_android_serial_mismatch",
        )
        self.fail_with(
            self.fresh_env(),
            lambda e: setattr(e.provider, "_adb_path", "other-adb"),
            "provider_adb_path_mismatch",
        )

        def wrong_serial_arg(e):
            args = e.manager.guards["android"].consumer.args
            args[args.index("-s") + 1] = "USB-OTHER"

        self.fail_with(self.fresh_env(), wrong_serial_arg, "manager_android_selection_unverified")

    def test_same_manager_provider_and_warmed_calibrated_state_required(self):
        self.fail_with(
            self.fresh_env(),
            lambda e: setattr(e.provider, "_fast_monitor", object()),
            "provider_manager_mismatch",
        )
        self.fail_with(
            self.fresh_env(),
            lambda e: setattr(e.manager, "_failure_reason", "android:fault"),
            "manager_failed",
        )

        def uncalibrated(e):
            guard = e.manager.guards["android"]
            original = guard.report
            guard.report = lambda: dict(original(), clock_offset_ms=None)

        self.fail_with(self.fresh_env(), uncalibrated, "guard_not_calibrated:android")

        def provider_report(overrides):
            def mutate(e):
                base = {
                    "started": True, "closed": False,
                    "tcp_controls": {"status": "frozen"}, "warmup_elapsed_ms": 2500,
                    "min_warmup_s": 2.0,
                    "callbacks": {"liveness": {"configured": True}, "restoration_configured": True},
                }
                base.update(overrides)
                e.provider.report_override = lambda: base
            return mutate

        self.fail_with(
            self.fresh_env(),
            provider_report({"tcp_controls": {"status": "warming"}, "warmup_elapsed_ms": 500}),
            "provider_not_warmed",
        )
        self.fail_with(
            self.fresh_env(),
            provider_report({"started": False}),
            "provider_not_running",
        )
        self.fail_with(
            self.fresh_env(),
            provider_report({"callbacks": {"liveness": {"configured": False},
                                          "restoration_configured": True}}),
            "liveness_callback_not_configured",
        )

    def test_fixed_provider_lease_required_before_qualification(self):
        for key, value in (("_authorization_id", None), ("_authorization_id", "other"),
                           ("_authorization_provider", lambda: "other")):
            with self.subTest(key=key, value=value):
                e = self.fresh_env()
                self.fail_with(e, lambda env: setattr(env.provider, key, value),
                               "provider_lease_mismatch")
                self.assertFalse(e.lease.consumed)

    def test_windows_go_binds_manual_address_role_and_ledger(self):
        record = {}
        self.patches(fake_run=make_fake_run(record, report_config="B1-D"))
        e = self.env
        role = trial_mod.ROLE_WINDOWS_GO
        lease = issue_role_lease(role=role, issuer="test-issuer", approval_reference=APPROVAL,
                                 not_after=time.monotonic() + 60)
        e.provider._authorization_id = lease.lease_id
        address = "02:11:22:33:44:55"
        e.kwargs.update(
            windows_go_address=address, lease=lease,
            authorization=BridgeAuthorization(config="B1-D", role=role, approval_reference=APPROVAL),
            ledger=Ledger(Path(self._tmp.name) / "ledger.sqlite", "B1-D"),
            consent=FileConsent(session=SESSION, config="B1-D", sender="windows",
                                size=65536, port=45000, expires=time.monotonic() + 60,
                                peer_reference=peer_reference(SESSION, "B1-D", SERIAL, WINRT)))
        report = trial_mod.run_direct_lab_trial(**e.kwargs)
        self.assertEqual((report["config"], report["role"]), ("B1-D", role))
        bridge = record["live_file"].bridge
        self.assertEqual(bridge._go_endpoint, "windows")
        self.assertEqual(bridge._android_peer, address)
        self.assertNotIn(address, str(report))

    def test_windows_go_rejects_non_peer_addresses(self):
        for value in ("", "02:00:00:00:00:00", "00:00:00:00:00:00",
                      "01:11:22:33:44:55", "ff:ff:ff:ff:ff:ff", "127.0.0.1", None):
            self.assertFalse(trial_mod.valid_windows_go_address(value))

    def test_lease_approval_and_session_verification(self):
        def other_config(e):
            e.authorization = BridgeAuthorization(
                config="B1-A", role=ROLE_ANDROID_GO, approval_reference=APPROVAL,
            )
            e.kwargs["authorization"] = e.authorization

        self.fail_with(self.fresh_env(), other_config, "config_not_permitted")

        def other_consent(e):
            other_peer = peer_reference(SESSION, "B1-A", SERIAL, WINRT)
            e.kwargs["consent"] = FileConsent(
                session=SESSION, config="B1-A", sender="android", size=65536, port=45000,
                expires=time.monotonic() + 60.0, peer_reference=other_peer,
            )

        self.fail_with(self.fresh_env(), other_consent, "consent_config_not_permitted")

        def approval_mismatch(e):
            e.authorization = BridgeAuthorization(
                config="B1-C", role=ROLE_ANDROID_GO, approval_reference="different-approval",
            )
            e.kwargs["authorization"] = e.authorization

        self.fail_with(self.fresh_env(), approval_mismatch, "approval_reference_mismatch")

        def wrong_role_lease(e):
            e.kwargs["lease"] = issue_role_lease(
                role=ROLE_WINDOWS_GO, issuer="test-issuer", approval_reference=APPROVAL,
                not_after=time.monotonic() + 60.0,
            )

        self.fail_with(self.fresh_env(), wrong_role_lease, "lease_role_mismatch")
        self.fail_with(
            self.fresh_env(),
            lambda e: e.lease.revoke("test"),
            "lease_revoked",
        )
        self.fail_with(
            self.fresh_env(),
            lambda e: e.lease._consume(ROLE_ANDROID_GO, time.monotonic(), lambda reason: None),
            "lease_already_consumed",
        )

        calls = []
        self.patches(record_assess=calls)
        e = self.fresh_env()
        e.kwargs["lease"] = issue_role_lease(
            role=ROLE_ANDROID_GO, issuer="test-issuer", approval_reference=APPROVAL,
            not_after=time.monotonic() + 0.03,
        )
        time.sleep(0.05)
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**e.kwargs)
        self.assertEqual(caught.exception.code, "lease_expired")
        self.assertEqual(calls, [])

        e2 = self.fresh_env()
        e2.kwargs["consent"] = FileConsent(
            session=SESSION, config="B1-C", sender="android", size=65536, port=45000,
            expires=time.monotonic() + 0.03, peer_reference=e2.peer_reference,
        )
        time.sleep(0.05)
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**e2.kwargs)
        self.assertEqual(caught.exception.code, "consent_expiry_window_invalid")
        self.assertEqual(calls, [])

    def test_ledger_existing_only_and_config_match(self):
        calls = []
        self.patches(record_assess=calls)
        missing = Path(self._tmp.name) / "missing-ledger.sqlite"
        self.env.kwargs["ledger"] = Ledger(missing, "B1-C")
        self.assert_fail_code("ledger_unavailable", calls)
        self.assertFalse(missing.exists())

        other_path = Path(self._tmp.name) / "other-ledger.sqlite"
        direct_ledger.create(other_path)
        self.env.kwargs["ledger"] = Ledger(other_path, "B1-A")
        self.assert_fail_code("ledger_config_mismatch", calls)

    def test_selection_peer_reference_and_callback_required(self):
        def wrong_peer(e):
            wrong = peer_reference(SESSION, "B1-C", SERIAL, "WinRT\\Other")
            e.kwargs["consent"] = FileConsent(
                session=SESSION, config="B1-C", sender="android", size=65536, port=45000,
                expires=time.monotonic() + 60.0, peer_reference=wrong,
            )

        self.fail_with(self.fresh_env(), wrong_peer, "selection_peer_reference_mismatch")

        calls = []
        record = {}
        self.patches(fake_run=make_fake_run(record), record_assess=calls)
        e = self.fresh_env()
        e.selection_result = False
        with self.assertRaises(Stop) as caught:
            trial_mod.run_direct_lab_trial(**e.kwargs)
        self.assertEqual(str(caught.exception), "selection_unconfirmed")
        self.assertEqual(record.get("run_calls", 0), 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(e.selection_calls, [(SESSION, SERIAL, WINRT)])
        self.assertEqual(e.observer.calls, ["prepare_baseline", "start", "close"])
        self.assertTrue(e.provider.closed)
        self.assertTrue(e.manager.closed)
        self.assertTrue(RecordingAndroidTransport.instances[0]._closed)
        self.assertTrue(RecordingWindowsTransport.instances[0]._closed)

        # A callback that raises fails closed before LiveFile.run dispatch.
        calls = []
        record = {}
        self.patches(fake_run=make_fake_run(record), record_assess=calls)
        e2 = self.fresh_env()

        def boom():
            raise RuntimeError("selection_error")

        e2.selection_hook = boom
        with self.assertRaises(RuntimeError):
            trial_mod.run_direct_lab_trial(**e2.kwargs)
        self.assertEqual(record.get("run_calls", 0), 0)
        self.assertEqual(len(calls), 1)
        self.assertTrue(e2.provider.closed)
        self.assertTrue(e2.manager.closed)

    def test_restoration_baseline_and_start_failures_block_dispatch(self):
        calls = []
        self.patches(record_assess=calls)
        self.env.observer.baseline_result = False
        self.assert_fail_code("restoration_baseline_unavailable", calls)
        self.assertEqual(self.env.observer.calls, ["prepare_baseline", "close"])

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        e = make_env(tmp.name)
        e.observer.baseline_raises = True
        e.kwargs.update(manager=e.manager, provider=e.provider,
                        restoration_observer=e.observer, liveness_observer=e.liveness,
                        lease=e.lease, authorization=e.authorization, consent=e.consent,
                        ledger=e.ledger)
        self.patches(record_assess=calls)
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**e.kwargs)
        self.assertEqual(caught.exception.code, "restoration_baseline_failed")
        self.assertEqual(calls, [])

        tmp2 = tempfile.TemporaryDirectory()
        self.addCleanup(tmp2.cleanup)
        e2 = make_env(tmp2.name)
        e2.observer.start_raises = True
        e2.kwargs.update(manager=e2.manager, provider=e2.provider,
                         restoration_observer=e2.observer, liveness_observer=e2.liveness,
                         lease=e2.lease, authorization=e2.authorization, consent=e2.consent,
                         ledger=e2.ledger)
        record = {}
        self.patches(fake_run=make_fake_run(record), record_assess=calls)
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**e2.kwargs)
        self.assertEqual(caught.exception.code, "restoration_start_failed")
        self.assertEqual(len(calls), 1)
        self.assertEqual(record.get("run_calls", 0), 0)
        self.assertEqual(e2.observer.calls, ["prepare_baseline", "start", "close"])
        self.assertTrue(e2.provider.closed)
        self.assertTrue(e2.manager.closed)

    def test_unverified_reports_never_succeed(self):
        cases = [
            ("restoration_unverified", dict(restoration_verified=False)),
            ("bridge_cleanup_unverified", dict(cleanup_verified=False)),
            ("bridge_report_not_ok", dict(ok=False)),
            ("bridge_report_binding_mismatch", dict(report_session="b" * 32)),
            ("transfer_result_unverified", dict(signatures_verified=False)),
            ("transfer_result_unverified", dict(direct_counters_verified=False)),
        ]
        for expected, overrides in cases:
            with self.subTest(expected=expected, overrides=overrides):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                e = make_env(tmp.name)
                e.kwargs.update(manager=e.manager, provider=e.provider,
                                restoration_observer=e.observer, liveness_observer=e.liveness,
                                lease=e.lease, authorization=e.authorization,
                                consent=e.consent, ledger=e.ledger,
                                confirm_selection=e.confirm_selection)
                record = {}
                calls = []
                self.patches(fake_run=make_fake_run(record, **overrides), record_assess=calls)
                with self.assertRaises(trial_mod.LabTrialError) as caught:
                    trial_mod.run_direct_lab_trial(**e.kwargs)
                self.assertEqual(caught.exception.code, expected)
                self.assertEqual(record["run_calls"], 1)
                self.assertTrue(e.provider.closed)
                self.assertTrue(e.manager.closed)

        # A run that returns success without ever invoking the restoration hook fails.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        e = make_env(tmp.name)
        e.kwargs.update(manager=e.manager, provider=e.provider,
                        restoration_observer=e.observer, liveness_observer=e.liveness,
                        lease=e.lease, authorization=e.authorization, consent=e.consent,
                        ledger=e.ledger, confirm_selection=e.confirm_selection)
        record = {}
        self.patches(fake_run=make_fake_run(record, simulate_restoration=False))
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**e.kwargs)
        self.assertEqual(caught.exception.code, "restoration_boundary_not_invoked_once")

    def test_post_construction_pre_dispatch_failure_cleans_live_channels(self):
        record = {}
        self.patches(fake_run=make_fake_run(record))

        def sabotage():
            # Selection confirmed but manager becomes unhealthy before dispatch.
            self.env.manager._failure_reason = "windows:fault"

        self.env.selection_hook = sabotage
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**self.env.kwargs)
        self.assertEqual(caught.exception.code, "manager_unhealthy")
        self.assertEqual(record.get("run_calls", 0), 0)
        self.assertEqual(len(FakeWindowsChannel.instances), 1)
        self.assertTrue(FakeWindowsChannel.instances[0].closed)
        live = self.env.observer  # keep local; live file not directly exposed
        self.assertEqual(self.env.observer.calls, ["prepare_baseline", "start", "close"])
        self.assertTrue(self.env.provider.closed)
        self.assertTrue(self.env.manager.closed)
        self.assertTrue(RecordingAndroidTransport.instances[0]._closed)
        self.assertTrue(RecordingWindowsTransport.instances[0]._closed)

    def test_cleanup_errors_on_success_fail_closed(self):
        record = {}
        self.patches(fake_run=make_fake_run(record))

        def bad_close():
            raise RuntimeError("close_failure")

        self.env.observer.close = bad_close
        with self.assertRaises(trial_mod.LabTrialError) as caught:
            trial_mod.run_direct_lab_trial(**self.env.kwargs)
        self.assertEqual(caught.exception.code, "trial_cleanup_failed")
        self.assertTrue(self.env.provider.closed)
        self.assertTrue(self.env.manager.closed)


if __name__ == "__main__":
    unittest.main()
