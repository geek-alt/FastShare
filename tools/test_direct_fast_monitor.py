#!/usr/bin/env python3
"""Offline tests for tools/direct_fast_monitor.py (v0.6B.1).

Run:
    python -B tools/test_direct_fast_monitor.py -v
    python -B -m pytest tools/test_direct_fast_monitor.py -q -p no:cacheprovider

No real devices, network, adb, PassiveMonitor.exe, DirectBridge.exe or shell
processes are executed.  Every test patches subprocess.run and subprocess.Popen
to raise; consumers only use injected fake popen factories/stdout queues and
guards/managers use fake in-memory consumers and manual clocks.
"""
from __future__ import annotations

import ast
import copy
import json
import os
import queue
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import direct_fast_monitor as fm  # noqa: E402

TOOL_PATH = HERE / "direct_fast_monitor.py"
JAVA_MONITOR_ENGINE = (
    REPO_ROOT / "apps" / "android" / "app" / "src" / "debug" / "java"
    / "com" / "fastshare" / "app" / "WifiDirectMonitorEngine.java"
)
WINDOWS_PASSIVE_MODELS = (
    HERE / "wifi_direct_windows" / "src" / "passive" / "PassiveModels.cs"
)
FIXED_CLOCK = 0


def wait_for(predicate, timeout=2.0, interval=0.002):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())


def make_sample(
    endpoint="android",
    seq=1,
    sampled_ms=1000,
    elapsed_ms=5,
    healthy=True,
    reason="ok",
    checks=None,
    active_mode=False,
    **overrides,
):
    if active_mode:
        keys = (fm.ACTIVE_ANDROID_CHECK_KEYS if endpoint == "android"
                else fm.ACTIVE_WINDOWS_CHECK_KEYS)
    else:
        keys = fm.ANDROID_CHECK_KEYS if endpoint == "android" else fm.WINDOWS_CHECK_KEYS
    values = {key: True for key in keys}
    if checks is not None:
        values.update(checks)
    sample = {
        "version": 1,
        "endpoint": endpoint,
        "seq": int(seq),
        "sampled_ms": int(sampled_ms),
        "elapsed_ms": int(elapsed_ms),
        "healthy": healthy,
        "reason": reason,
        "checks": values,
    }
    sample.update(overrides)
    return sample


class OfflineTestBase(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self._forbid_run = mock.patch(
            "subprocess.run",
            side_effect=AssertionError("real subprocess.run is forbidden in offline tests"),
        )
        self._forbid_popen = mock.patch(
            "subprocess.Popen",
            side_effect=AssertionError("real subprocess.Popen is forbidden in offline tests"),
        )
        self._forbid_run.start()
        self._forbid_popen.start()

    def tearDown(self):
        self._forbid_popen.stop()
        self._forbid_run.stop()
        super().tearDown()


class ManualConsumer:
    """In-memory consumer driven synchronously by tests."""

    def __init__(self, endpoint="android"):
        self.endpoint = endpoint
        self.start_calls = 0
        self.close_calls = 0
        self.emit = None
        self.fault = None
        self.start_error = None

    def start(self, emit, fault):
        self.start_calls += 1
        if self.start_error is not None:
            raise self.start_error
        self.emit = emit
        self.fault = fault

    def close(self):
        self.close_calls += 1

    def push(self, sample, received_ms):
        self.emit(sample, received_ms)


class GuardHarness:
    """Guard + ManualConsumer with deterministic sample-time bookkeeping."""

    def __init__(
        self,
        endpoint="android",
        policy=None,
        host_clock_ms=None,
        on_fault=None,
        start=True,
    ):
        self.endpoint = endpoint
        self.consumer = ManualConsumer(endpoint)
        self.policy = policy or fm.FastMonitorPolicy()
        self.guard = fm.FastMonitorGuard(
            endpoint,
            self.consumer,
            policy=self.policy,
            host_clock_ms=host_clock_ms or (lambda: FIXED_CLOCK),
            on_fault=on_fault,
        )
        if start:
            self.guard.start()
        self.seq = 0
        self.sampled = 0
        self.offset = 0

    def emit(self, sample, received_ms):
        self.consumer.push(sample, received_ms)

    def healthy(
        self,
        *,
        endpoint=None,
        sampled_step=50,
        sampled_ms=None,
        elapsed_ms=5,
        lag_ms=0,
        checks=None,
        received_ms=None,
    ):
        ep = endpoint or self.endpoint
        self.seq += 1
        if sampled_ms is not None:
            self.sampled = sampled_ms
        else:
            self.sampled = 1000 if self.sampled == 0 else self.sampled + sampled_step
        sample = make_sample(
            ep,
            self.seq,
            self.sampled,
            elapsed_ms=elapsed_ms,
            checks=checks,
        )
        completion = self.sampled + elapsed_ms
        if received_ms is None:
            received_ms = completion + self.offset + lag_ms
        before = self.guard.accepted_count
        self.emit(sample, received_ms)
        if self.guard.accepted_count > before:
            self.offset = self.guard.report()["clock_offset_ms"]
        return sample

    def first_sample(self, **kwargs):
        kwargs.setdefault("sampled_ms", 1000)
        return self.healthy(**kwargs)


# ---------------------------------------------------------------------------
# Fake process/stdout doubles for persistent consumers
# ---------------------------------------------------------------------------


class BlockingStdout:
    def __init__(self):
        self._queue = queue.Queue()
        self.close_calls = 0

    def push(self, text):
        self._queue.put(("line", text))

    def finish(self):
        self._queue.put(("eof", None))

    def fail(self, exc):
        self._queue.put(("exc", exc))

    def readline(self):
        kind, value = self._queue.get()
        if kind == "eof":
            return ""
        if kind == "exc":
            raise value
        return value

    def close(self):
        self.close_calls += 1
        self._queue.put(("eof", None))


class StalledStdout:
    """readline() blocks until released; close() does not unblock it."""

    def __init__(self):
        self.entered = threading.Event()
        self.release_gate = threading.Event()
        self.close_calls = 0

    def readline(self):
        self.entered.set()
        self.release_gate.wait(5.0)
        return ""

    def close(self):
        self.close_calls += 1

    def release(self):
        self.release_gate.set()


class FakeProcess:
    def __init__(self, stdout=None, wait_plan=None):
        self.stdout = stdout if stdout is not None else BlockingStdout()
        self.stdin = None
        self.terminated = 0
        self.killed = 0
        self.wait_calls = []
        self.calls = []
        self._wait_plan = list(wait_plan) if wait_plan is not None else [0]

    def terminate(self):
        self.terminated += 1
        self.calls.append("terminate")

    def kill(self):
        self.killed += 1
        self.calls.append("kill")

    def wait(self, timeout=None):
        self.wait_calls.append(timeout)
        self.calls.append(("wait", timeout))
        action = self._wait_plan.pop(0) if self._wait_plan else 0
        if isinstance(action, BaseException):
            raise action
        return action


class RecordingPopen:
    def __init__(self, outcomes=None):
        self.calls = []
        self._outcomes = list(outcomes) if outcomes is not None else []

    def __call__(self, args, **kwargs):
        self.calls.append((list(args) if isinstance(args, (list, tuple)) else args, dict(kwargs)))
        if self._outcomes:
            outcome = self._outcomes.pop(0)
        else:
            outcome = FakeProcess()
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def start_consumer(consumer):
    emits = []
    faults = []

    def on_emit(sample, received_ms):
        emits.append((sample, received_ms))

    def on_fault(reason):
        faults.append(reason)

    consumer.start(on_emit, on_fault)
    return emits, faults


def push_fresh(consumer, endpoint="android", **overrides):
    now = int(time.monotonic() * 1000.0)
    elapsed = overrides.setdefault("elapsed_ms", 5)
    sampled = overrides.pop("sampled_ms", None)
    if sampled is None:
        sampled = now - elapsed
    sample = make_sample(endpoint, sampled_ms=sampled, **overrides)
    consumer.push(sample, now)
    return sample


def make_manual_manager(policy=None, host_clock_ms=None, on_fault=None):
    def build(endpoint):
        consumer = ManualConsumer(endpoint)
        guard = fm.FastMonitorGuard(
            endpoint,
            consumer,
            policy=policy or fm.FastMonitorPolicy(),
            host_clock_ms=host_clock_ms,
        )
        return guard, consumer

    android_guard, android_consumer = build("android")
    windows_guard, windows_consumer = build("windows")
    manager = fm.FastMonitorManager({"android": android_guard, "windows": windows_guard})
    if on_fault is not None:
        manager.bind_fault_handler(on_fault)
    return manager, android_guard, windows_guard, android_consumer, windows_consumer


# ---------------------------------------------------------------------------
# Schema, constants and percentiles
# ---------------------------------------------------------------------------


class TestSchemaAndConstants(OfflineTestBase):
    def test_constants_and_exact_schema_contract(self):
        self.assertEqual(fm.SAMPLE_VERSION, 1)
        self.assertEqual(fm.MAX_COLLECTION_MS, 100)
        self.assertEqual(fm.MAX_SAMPLE_AGE_MS, 500)
        self.assertEqual(fm.TARGET_COMBINED_P99_MS, 250)
        self.assertEqual(fm.DEFAULT_INTERVAL_MS, 50)
        self.assertEqual(fm.DEFAULT_STALE_TIMEOUT_MS, 500)
        self.assertEqual(
            fm.SAMPLE_KEYS,
            frozenset({
                "version", "endpoint", "seq", "sampled_ms", "elapsed_ms",
                "healthy", "reason", "checks",
            }),
        )
        self.assertEqual(
            tuple(fm.ANDROID_CHECK_KEYS),
            ("wifi", "vpn", "routes", "foreground", "association", "thermal", "mobile"),
        )
        self.assertEqual(
            tuple(fm.WINDOWS_CHECK_KEYS),
            ("wifi", "vpn", "routes", "foreground", "association", "tcp"),
        )
        self.assertEqual(fm.ANDROID_PACKAGE, "com.fastshare.app.directlab")
        self.assertEqual(fm.ANDROID_MONITOR_REL, "files/direct-bridge/monitor.json")
        self.assertEqual(
            tuple(fm.ACTIVE_ANDROID_CHECK_KEYS),
            ("wifi", "vpn", "routes", "active", "association", "thermal", "mobile"),
        )
        self.assertEqual(
            tuple(fm.ACTIVE_WINDOWS_CHECK_KEYS),
            ("wifi", "vpn", "routes", "active", "association", "tcp"),
        )
        # Per-endpoint reason vocabularies are exact, fixed and distinct.
        self.assertEqual(len(fm.ANDROID_SAMPLE_REASON_CODES), 23)
        self.assertEqual(len(fm.WINDOWS_SAMPLE_REASON_CODES), 31)
        self.assertEqual(len(set(fm.ANDROID_SAMPLE_REASON_CODES)), 23)
        self.assertEqual(len(set(fm.WINDOWS_SAMPLE_REASON_CODES)), 31)
        self.assertIn("active_unknown", fm.ANDROID_SAMPLE_REASON_CODES)
        self.assertIn("active_lost", fm.ANDROID_SAMPLE_REASON_CODES)
        self.assertNotIn("foreground_lost", fm.ANDROID_SAMPLE_REASON_CODES)
        self.assertIn("worker_inactive", fm.WINDOWS_SAMPLE_REASON_CODES)
        self.assertIn("worker_unknown", fm.WINDOWS_SAMPLE_REASON_CODES)
        self.assertEqual(fm.SAMPLE_REASON_CODES, fm.WINDOWS_SAMPLE_REASON_CODES)
        self.assertEqual(
            fm.SAMPLE_REASON_CODES_BY_ENDPOINT,
            {
                "android": fm.ANDROID_SAMPLE_REASON_CODES,
                "windows": fm.WINDOWS_SAMPLE_REASON_CODES,
            },
        )
        self.assertEqual(
            fm.ALL_SAMPLE_REASON_CODES,
            tuple(dict.fromkeys(fm.ANDROID_SAMPLE_REASON_CODES + fm.WINDOWS_SAMPLE_REASON_CODES)),
        )
        self.assertIn("ok", fm.ANDROID_SAMPLE_REASON_CODES)
        self.assertIn("ok", fm.WINDOWS_SAMPLE_REASON_CODES)
        self.assertIn("sampling_missing", fm.ANDROID_SAMPLE_REASON_CODES)
        self.assertNotIn("sampling_missing", fm.WINDOWS_SAMPLE_REASON_CODES)
        self.assertIn("vpn_inactive", fm.WINDOWS_SAMPLE_REASON_CODES)
        self.assertNotIn("vpn_inactive", fm.ANDROID_SAMPLE_REASON_CODES)
        self.assertIn("evidence_timeout", fm.ANDROID_SAMPLE_REASON_CODES)
        self.assertNotIn("evidence_timeout", fm.WINDOWS_SAMPLE_REASON_CODES)

    def test_validate_sample_accepts_valid_android_and_windows_shapes(self):
        android_ok = fm.validate_sample(make_sample("android"), endpoint="android")
        windows_ok = fm.validate_sample(make_sample("windows"), endpoint="windows")
        self.assertEqual(android_ok["endpoint"], "android")
        self.assertEqual(windows_ok["endpoint"], "windows")
        self.assertEqual(set(android_ok["checks"]), set(fm.ANDROID_CHECK_KEYS))
        self.assertEqual(set(windows_ok["checks"]), set(fm.WINDOWS_CHECK_KEYS))
        self.assertEqual(android_ok["version"], 1)
        self.assertEqual(android_ok["reason"], "ok")
        # Null checks and unhealthy fixed reasons are structurally valid.
        android_missing = make_sample(
            "android", healthy=False, reason="sampling_missing",
            checks={key: None for key in fm.ANDROID_CHECK_KEYS},
        )
        windows_down = make_sample(
            "windows", healthy=False, reason="vpn_inactive", checks={"vpn": False},
        )
        self.assertFalse(fm.validate_sample(android_missing)["healthy"])
        self.assertEqual(fm.validate_sample(windows_down)["reason"], "vpn_inactive")
        # Zero sampled_ms/elapsed_ms and elapsed_ms=100 are structurally valid;
        # bounds are enforced by the guard.
        zero = make_sample("android", sampled_ms=0, elapsed_ms=0)
        self.assertEqual(fm.validate_sample(zero)["sampled_ms"], 0)
        max_elapsed = make_sample("windows", elapsed_ms=100)
        self.assertEqual(fm.validate_sample(max_elapsed)["elapsed_ms"], 100)
        # Every mandatory check may be bool or null structurally.
        for endpoint in ("android", "windows"):
            for key in fm.CHECK_KEYS_BY_ENDPOINT[endpoint]:
                for value in (True, False, None):
                    with self.subTest(endpoint=endpoint, key=key, value=value):
                        sample = make_sample(endpoint, checks={key: value})
                        validated = fm.validate_sample(sample)
                        self.assertIs(validated["checks"][key], value)
        # Endpoint=None accepts either wire and normalizes to a fresh dict.
        source = make_sample("android")
        normalized = fm.validate_sample(source)
        self.assertEqual(normalized, source)
        self.assertIsNot(normalized, source)
        self.assertIsNot(normalized["checks"], source["checks"])

    def test_validate_sample_rejects_structural_violations(self):
        base_android = make_sample("android")
        base_windows = make_sample("windows")
        cases = []

        def add(name, sample, expected, endpoint=None):
            cases.append((name, sample, endpoint, expected))

        for name, bad in (
            ("none", None), ("list", []), ("string", "x"), ("int", 5),
        ):
            add("not_object_" + name, bad, "sample_not_object")
        for key in sorted(fm.SAMPLE_KEYS):
            sample = copy.deepcopy(base_android)
            del sample[key]
            add("missing_" + key, sample, "sample_keys_invalid")
        extra = copy.deepcopy(base_android)
        extra["extra"] = 1
        add("extra_key", extra, "sample_keys_invalid")
        for desc, value in (
            ("true_bool", True), ("false_bool", False), ("two", 2),
            ("string", "1"), ("float", 1.0), ("none", None),
        ):
            sample = copy.deepcopy(base_android)
            sample["version"] = value
            add("version_" + desc, sample, "version_invalid")
        for desc, value in (
            ("ios", "ios"), ("none", None), ("int", 5), ("list", []),
        ):
            sample = copy.deepcopy(base_android)
            sample["endpoint"] = value
            add("endpoint_" + desc, sample, "endpoint_invalid")
        add("endpoint_mismatch", base_windows, "endpoint_mismatch", endpoint="android")
        add("endpoint_mismatch_reverse", base_android, "endpoint_mismatch", endpoint="windows")
        add("endpoint_kw_invalid", base_android, "endpoint_invalid", endpoint="ios")
        for desc, value in (
            ("zero", 0), ("negative", -1), ("true_bool", True), ("string", "1"),
            ("float", 1.5), ("none", None),
        ):
            sample = copy.deepcopy(base_android)
            sample["seq"] = value
            add("seq_" + desc, sample, "seq_invalid")
        for field in ("sampled_ms", "elapsed_ms"):
            for desc, value in (
                ("negative", -1), ("true_bool", True), ("false_bool", False),
                ("string", "0"), ("float", 1.5), ("none", None),
            ):
                sample = copy.deepcopy(base_android)
                sample[field] = value
                add(field + "_" + desc, sample, field + "_invalid")
        for desc, value in (
            ("int_one", 1), ("int_zero", 0), ("string", "true"), ("none", None),
            ("list", []),
        ):
            sample = copy.deepcopy(base_android)
            sample["healthy"] = value
            add("healthy_" + desc, sample, "healthy_invalid")
        for desc, value in (
            ("none", None), ("int", 5), ("empty", ""), ("unknown", "not_a_code"),
            ("windows_code_on_android", "vpn_inactive"),
            ("android_code_on_windows", "sampling_missing"),
            ("ok_wrong_case", "OK"),
        ):
            endpoint = "windows" if desc == "android_code_on_windows" else "android"
            sample = make_sample(endpoint, healthy=False, reason="vpn_inactive" if endpoint == "windows" else "wifi_unknown")
            sample["reason"] = value
            add("reason_" + desc, sample, "reason_invalid")
        for desc, value in (
            ("none", None), ("list", []), ("string", "x"),
        ):
            sample = copy.deepcopy(base_android)
            sample["checks"] = value
            add("checks_" + desc, sample, "checks_invalid")
        sample = copy.deepcopy(base_android)
        del sample["checks"]["wifi"]
        add("checks_missing_wifi", sample, "checks_keys_invalid")
        sample = copy.deepcopy(base_android)
        sample["checks"]["tcp"] = True
        add("checks_extra_tcp_on_android", sample, "checks_keys_invalid")
        sample = copy.deepcopy(base_windows)
        sample["checks"]["mobile"] = True
        add("checks_extra_mobile_on_windows", sample, "checks_keys_invalid")
        sample = copy.deepcopy(base_windows)
        sample["checks"] = {key: True for key in fm.ANDROID_CHECK_KEYS}
        add("checks_wrong_endpoint_set", sample, "checks_keys_invalid")
        for key in fm.ANDROID_CHECK_KEYS:
            for desc, value in (
                ("int_one", 1), ("int_zero", 0), ("string", "yes"), ("list", []),
            ):
                sample = copy.deepcopy(base_android)
                sample["checks"][key] = value
                add("check_bad_" + key + "_" + desc, sample, "check_value_invalid:" + key)

        for name, sample, endpoint, expected in cases:
            with self.subTest(case=name):
                with self.assertRaises(fm.FastSampleError) as caught:
                    if endpoint is None:
                        fm.validate_sample(sample)
                    else:
                        fm.validate_sample(sample, endpoint=endpoint)
                self.assertEqual(caught.exception.code, expected)
                self.assertEqual(str(caught.exception), expected)


class ActiveModeTests(OfflineTestBase):
    def test_active_schema_accepts_active_and_rejects_legacy_ui_frame(self):
        for endpoint in ("android", "windows"):
            sample = make_sample(endpoint, active_mode=True)
            validated = fm.validate_sample(sample, endpoint=endpoint, active_mode=True)
            self.assertIs(validated["checks"]["active"], True)
            with self.assertRaises(fm.FastSampleError) as caught:
                fm.validate_sample(make_sample(endpoint), endpoint=endpoint, active_mode=True)
            self.assertEqual(caught.exception.code, "checks_keys_invalid")
            with self.assertRaises(fm.FastSampleError) as caught:
                fm.validate_sample(sample, endpoint=endpoint)
            self.assertEqual(caught.exception.code, "checks_keys_invalid")
        with self.assertRaises(fm.FastSampleError) as caught:
            fm.validate_sample(make_sample("windows", active_mode=True), active_mode="yes")
        self.assertEqual(caught.exception.code, "active_mode_invalid")

    def test_active_guard_accepts_healthy_active_sample_and_reports_mode(self):
        for endpoint in ("android", "windows"):
            consumer = ManualConsumer(endpoint)
            guard = fm.FastMonitorGuard(
                endpoint, consumer, active_mode=True, host_clock_ms=lambda: 1005,
            )
            guard.start()
            consumer.push(make_sample(endpoint, active_mode=True, sampled_ms=1000), 1005)
            self.assertTrue(guard.healthy)
            self.assertTrue(guard.active_mode)
            self.assertIs(guard.report()["active_mode"], True)
            self.assertEqual(guard.accepted_count, 1)
            guard.close()

    def test_active_guard_rejects_old_ui_frame_without_fallback(self):
        for endpoint in ("android", "windows"):
            consumer = ManualConsumer(endpoint)
            guard = fm.FastMonitorGuard(
                endpoint, consumer, active_mode=True, host_clock_ms=lambda: 1005,
            )
            guard.start()
            consumer.push(make_sample(endpoint, sampled_ms=1000), 1005)
            self.assertEqual(guard.failure_reason, "schema_invalid:checks_keys_invalid")
            self.assertFalse(guard.healthy)
            guard.close()

    def test_false_or_missing_active_reports_worker_faults(self):
        for endpoint in ("android", "windows"):
            consumer = ManualConsumer(endpoint)
            guard = fm.FastMonitorGuard(
                endpoint, consumer, active_mode=True, host_clock_ms=lambda: 1005,
            )
            guard.start()
            consumer.push(
                make_sample(endpoint, active_mode=True, sampled_ms=1000,
                            checks={"active": False}),
                1005,
            )
            self.assertEqual(guard.failure_reason, "worker_inactive")
            guard.close()

            consumer = ManualConsumer(endpoint)
            guard = fm.FastMonitorGuard(
                endpoint, consumer, active_mode=True, host_clock_ms=lambda: 1005,
            )
            guard.start()
            consumer.push(
                make_sample(endpoint, active_mode=True, sampled_ms=1000,
                            checks={"active": None}),
                1005,
            )
            self.assertEqual(guard.failure_reason, "worker_unknown")
            guard.close()

    def test_windows_worker_unhealthy_reasons_are_fixed_and_terminal(self):
        for reason in ("worker_inactive", "worker_unknown"):
            consumer = ManualConsumer("windows")
            guard = fm.FastMonitorGuard(
                "windows", consumer, active_mode=True, host_clock_ms=lambda: 1300,
            )
            guard.start()
            sample = make_sample(
                "windows", active_mode=True, sampled_ms=1000, elapsed_ms=250,
                healthy=False, reason=reason, checks={"active": None},
            )
            consumer.push(sample, 1300)
            self.assertEqual(guard.failure_reason, "sample_unhealthy:" + reason)
            guard.close()

    def test_build_fast_monitor_propagates_active_mode(self):
        manager = fm.build_fast_monitor(active_mode=True)
        self.assertTrue(manager.active_mode)
        self.assertIs(manager.report()["active_mode"], True)
        for guard in manager.guards.values():
            self.assertTrue(guard.active_mode)
            self.assertIs(guard.report()["active_mode"], True)
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.build_fast_monitor(active_mode="yes")
        self.assertEqual(caught.exception.code, "active_mode_invalid")


class TestPercentiles(OfflineTestBase):
    def test_nearest_rank_exact_values(self):
        values = list(range(1, 11))
        self.assertEqual(fm.percentile_nearest_rank(values, 0), 1)
        self.assertEqual(fm.percentile_nearest_rank(values, 50), 5)
        self.assertEqual(fm.percentile_nearest_rank(values, 95), 10)
        self.assertEqual(fm.percentile_nearest_rank(values, 99), 10)
        hundred = list(range(1, 101))
        self.assertEqual(fm.percentile_nearest_rank(hundred, 50), 50)
        self.assertEqual(fm.percentile_nearest_rank(hundred, 95), 95)
        self.assertEqual(fm.percentile_nearest_rank(hundred, 99), 99)
        self.assertEqual(fm.percentile_nearest_rank(list(range(1, 102)), 99), 100)
        self.assertEqual(fm.percentile_nearest_rank([5], 0), 5)
        self.assertEqual(fm.percentile_nearest_rank([5], 50), 5)
        self.assertEqual(fm.percentile_nearest_rank([5], 95), 5)
        self.assertEqual(fm.percentile_nearest_rank([5], 99), 5)
        self.assertEqual(fm.percentile_nearest_rank([100, 1], 50), 1)
        self.assertEqual(fm.percentile_nearest_rank([3, 1, 2], 50), 2)
        self.assertEqual(fm.percentile_nearest_rank([3, 1, 2], 95), 3)
        self.assertEqual(fm.percentile_nearest_rank([1, 2, 3, 4], 75), 3)
        self.assertEqual(fm.percentile_nearest_rank([5, 5, 5], 99), 5)

    def test_empty_and_invalid_percentiles(self):
        for percentile in (0, 50, 95, 99, 100):
            self.assertIsNone(fm.percentile_nearest_rank([], percentile))
        for bad in (-0.1, 100.1, True, False, "50", None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    fm.percentile_nearest_rank([1, 2, 3], bad)
                with self.assertRaises(ValueError):
                    fm.percentile_nearest_rank([], bad)


# ---------------------------------------------------------------------------
# Policy, guard lifecycle and sample processing
# ---------------------------------------------------------------------------


class TestGuardPolicyAndConstruction(OfflineTestBase):
    def test_policy_defaults_and_validation(self):
        policy = fm.FastMonitorPolicy()
        self.assertEqual(policy.clock_uncertainty_ms, fm.DEFAULT_CLOCK_UNCERTAINTY_MS)
        self.assertEqual(policy.transport_lag_allowance_ms, fm.DEFAULT_TRANSPORT_LAG_ALLOWANCE_MS)
        self.assertEqual(policy.stale_timeout_ms, fm.DEFAULT_STALE_TIMEOUT_MS)
        self.assertEqual(policy.startup_timeout_ms, fm.DEFAULT_STARTUP_TIMEOUT_MS)
        self.assertEqual(fm.DEFAULT_CLOCK_UNCERTAINTY_MS, 10)
        self.assertEqual(fm.DEFAULT_TRANSPORT_LAG_ALLOWANCE_MS, 10)
        fm.FastMonitorPolicy(clock_uncertainty_ms=0, transport_lag_allowance_ms=0)
        fm.FastMonitorPolicy(clock_uncertainty_ms=199, transport_lag_allowance_ms=300)
        for kw in (
            {"clock_uncertainty_ms": -1},
            {"transport_lag_allowance_ms": -1},
            {"clock_uncertainty_ms": True},
            {"transport_lag_allowance_ms": 1.5},
            {"clock_uncertainty_ms": 250, "transport_lag_allowance_ms": 250},
            {"clock_uncertainty_ms": 300, "transport_lag_allowance_ms": 300},
            {"stale_timeout_ms": 0},
            {"stale_timeout_ms": -5},
            {"stale_timeout_ms": True},
            {"startup_timeout_ms": 0},
            {"startup_timeout_ms": -5},
            {"startup_timeout_ms": "1000"},
        ):
            with self.subTest(kw=kw):
                with self.assertRaises(fm.FastMonitorError) as caught:
                    fm.FastMonitorPolicy(**kw)
                self.assertTrue(
                    caught.exception.code.startswith("policy_invalid:"),
                    caught.exception.code,
                )

    def test_guard_constructor_and_handler_validation(self):
        consumer = ManualConsumer()
        for endpoint in ("ios", "", None, 5):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(fm.FastMonitorError) as caught:
                    fm.FastMonitorGuard(endpoint, consumer)
                self.assertEqual(caught.exception.code, "endpoint_invalid")
        for bad_consumer in (None, object(), {"start": lambda *a: None}):
            with self.assertRaises(fm.FastMonitorError) as caught:
                fm.FastMonitorGuard("android", bad_consumer)
            self.assertEqual(caught.exception.code, "consumer_invalid")
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.FastMonitorGuard("android", consumer, policy=object())
        self.assertEqual(caught.exception.code, "policy_invalid")
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.FastMonitorGuard("android", consumer, host_clock_ms=123)
        self.assertEqual(caught.exception.code, "host_clock_invalid")
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.FastMonitorGuard("android", consumer, on_fault="nope")
        self.assertEqual(caught.exception.code, "fault_handler_invalid")
        guard = fm.FastMonitorGuard("android", consumer)
        with self.assertRaises(fm.FastMonitorError) as caught:
            guard.set_fault_handler("nope")
        self.assertEqual(caught.exception.code, "fault_handler_invalid")
        self.assertEqual(consumer.start_calls, 0)
        self.assertEqual(consumer.close_calls, 0)


class TestGuardSampleProcessing(OfflineTestBase):
    def test_wait_for_next_sample_never_reuses_previous_proof(self):
        h = GuardHarness("android", host_clock_ms=lambda: 1100)
        try:
            h.healthy(elapsed_ms=5)
            self.assertIsNone(h.guard.wait_for_next_sample(1, 0))
            h.healthy(elapsed_ms=5)
            self.assertEqual(h.guard.wait_for_next_sample(1, .06)[0], 2)
        finally:
            h.guard.close()
        self.assertIsNone(h.guard.wait_for_next_sample(1, .06))

    def test_accepts_healthy_samples_and_reports_exact_latency_percentiles(self):
        h = GuardHarness("android")
        self.assertFalse(h.guard.ready)
        self.assertFalse(h.guard.healthy)
        h.healthy(elapsed_ms=5)   # sampled 1000, received 1005 -> age 20, combined 25
        h.healthy(elapsed_ms=7)   # sampled 1050, received 1057 -> age 20, combined 27
        h.healthy(elapsed_ms=0)   # sampled 1100, received 1100 -> age 20, combined 20
        report = h.guard.report()
        self.assertTrue(h.guard.ready)
        self.assertTrue(h.guard.healthy)
        self.assertEqual(report["failure_reason"], None)
        self.assertFalse(report["faulted"])
        self.assertEqual(report["samples_accepted"], 3)
        self.assertEqual(report["duplicates_ignored"], 0)
        self.assertEqual(report["last_seq"], 3)
        self.assertEqual(report["last_sampled_ms"], 1100)
        self.assertEqual(report["clock_offset_ms"], 0)
        self.assertEqual(report["limits"], {
            "max_collection_ms": 100,
            "max_sample_age_ms": 500,
            "target_combined_p99_ms": 250,
        })
        latency = report["latency"]
        self.assertEqual(latency["samples"], 3)
        self.assertEqual(latency["percentile_method"], "nearest-rank")
        self.assertEqual(latency["target_combined_p99_ms"], 250)
        self.assertIs(latency["p99_within_target"], True)
        self.assertEqual(latency["collection_ms"], {"p50": 5, "p95": 7, "p99": 7, "max": 7})
        self.assertEqual(latency["transport_age_ms"], {"p50": 0, "p95": 0, "p99": 0, "max": 0})
        self.assertEqual(latency["effective_age_ms"], {"p50": 20, "p95": 20, "p99": 20, "max": 20})
        self.assertEqual(latency["combined_ms"], {"p50": 25, "p95": 27, "p99": 27, "max": 27})
        # Empty latency report before the first accepted sample.
        empty = GuardHarness("windows")
        empty_report = empty.guard.report()
        self.assertEqual(empty_report["samples_accepted"], 0)
        self.assertIsNone(empty_report["latency"]["combined_ms"]["p99"])
        self.assertIs(empty_report["latency"]["p99_within_target"], False)
        empty.healthy()
        self.assertTrue(empty.guard.ready)

    def test_hard_collection_and_effective_age_bounds(self):
        # elapsed_ms == 100 accepted; 101 faults closed.
        h = GuardHarness("android", policy=fm.FastMonitorPolicy(
            clock_uncertainty_ms=0, transport_lag_allowance_ms=0,
        ))
        h.first_sample(elapsed_ms=100)
        self.assertEqual(h.guard.report()["samples_accepted"], 1)
        self.assertIsNone(h.guard.failure_reason)
        h2 = GuardHarness("android", policy=fm.FastMonitorPolicy(
            clock_uncertainty_ms=0, transport_lag_allowance_ms=0,
        ))
        reasons = []
        h2.guard.set_fault_handler(reasons.append)
        h2.first_sample(elapsed_ms=101)
        self.assertEqual(h2.guard.failure_reason, "collection_too_slow")
        self.assertEqual(reasons, ["collection_too_slow"])
        self.assertEqual(h2.guard.report()["samples_accepted"], 0)

        # Default allowances 10+10: transport age 480 -> effective age 500
        # accepted; 481 -> effective age 501 faults stale.
        h3 = GuardHarness("android")
        h3.first_sample()
        h3.healthy(lag_ms=480)
        report = h3.guard.report()
        self.assertEqual(report["failure_reason"], None)
        self.assertEqual(report["samples_accepted"], 2)
        self.assertEqual(report["latency"]["effective_age_ms"]["max"], 500)
        self.assertEqual(report["latency"]["combined_ms"]["max"], 505)
        self.assertIs(report["latency"]["p99_within_target"], False)
        self.assertEqual(h3.guard.accepted_count, 2)

        h4 = GuardHarness("windows")
        h4.first_sample()
        h4.healthy(lag_ms=481)
        self.assertEqual(h4.guard.failure_reason, "sample_stale")
        self.assertEqual(h4.guard.report()["samples_accepted"], 1)
        self.assertFalse(h4.guard.ready)

        # Custom allowances are included in effective age.
        h5 = GuardHarness("windows", policy=fm.FastMonitorPolicy(
            clock_uncertainty_ms=15, transport_lag_allowance_ms=5,
        ))
        h5.first_sample()
        h5.healthy(lag_ms=480)
        self.assertIsNone(h5.guard.failure_reason)
        self.assertEqual(h5.guard.report()["latency"]["effective_age_ms"]["max"], 500)
        h6 = GuardHarness("windows", policy=fm.FastMonitorPolicy(
            clock_uncertainty_ms=15, transport_lag_allowance_ms=5,
        ))
        h6.first_sample()
        h6.healthy(lag_ms=481)
        self.assertEqual(h6.guard.failure_reason, "sample_stale")

        # Negative clock skew within allowances is clamped to transport age 0.
        h7 = GuardHarness("android")
        h7.first_sample()
        h7.healthy(lag_ms=-20)
        self.assertEqual(h7.guard.report()["samples_accepted"], 2)
        self.assertEqual(h7.guard.report()["latency"]["transport_age_ms"]["max"], 0)
        self.assertEqual(h7.guard.report()["latency"]["effective_age_ms"]["max"], 20)
        h8 = GuardHarness("android")
        h8.first_sample()
        h8.healthy(lag_ms=-21)
        self.assertEqual(h8.guard.failure_reason, "sample_time_inconsistent")

    def test_clock_offset_calibrated_once_and_never_reanchored(self):
        policy = fm.FastMonitorPolicy(clock_uncertainty_ms=20, transport_lag_allowance_ms=0)
        h = GuardHarness("android", policy=policy)
        # First accepted sample has +100 ms apparent lag; this becomes the
        # one-time clock offset (documented limitation).
        h.first_sample(lag_ms=100)
        self.assertEqual(h.guard.report()["clock_offset_ms"], 100)
        self.assertEqual(h.guard.report()["latency"]["transport_age_ms"]["max"], 0)
        h.healthy(lag_ms=0)
        self.assertEqual(h.guard.report()["samples_accepted"], 2)
        self.assertEqual(h.guard.report()["clock_offset_ms"], 100)
        # A later sample at the original uncalibrated host time would need the
        # offset re-anchored; it is rejected as inconsistent instead.
        seq = h.seq + 1
        sampled = h.sampled + 50
        sample = make_sample("android", seq, sampled, elapsed_ms=5)
        h.emit(sample, sampled + 5)  # 100 ms earlier than calibrated offset
        self.assertEqual(h.guard.failure_reason, "sample_time_inconsistent")
        self.assertEqual(h.guard.report()["clock_offset_ms"], 100)
        self.assertEqual(h.guard.report()["samples_accepted"], 2)

        # With default allowances (20 ms), -20 ms raw skew is tolerated and
        # clamped; -21 ms faults inconsistent.
        h2 = GuardHarness("android")
        h2.first_sample()
        h2.healthy(lag_ms=-20)
        self.assertIsNone(h2.guard.failure_reason)
        h3 = GuardHarness("android")
        h3.first_sample()
        h3.healthy(lag_ms=-21)
        self.assertEqual(h3.guard.failure_reason, "sample_time_inconsistent")

    def test_duplicate_echoes_ignored_without_refreshing_freshness(self):
        h = GuardHarness("android")
        first = h.first_sample()
        self.assertEqual(h.guard.accepted_count, 1)
        h.emit(dict(first), 1005 + 25)
        reordered = {key: first[key] for key in reversed(list(first.keys()))}
        h.emit(reordered, 1005 + 50)
        report = h.guard.report()
        self.assertEqual(report["samples_accepted"], 1)
        self.assertEqual(report["duplicates_ignored"], 2)
        self.assertEqual(report["last_seq"], 1)
        self.assertIsNone(report["failure_reason"])
        self.assertTrue(h.guard.ready)
        # A new seq still works after duplicates.
        h.healthy()
        report2 = h.guard.report()
        self.assertEqual(report2["samples_accepted"], 2)
        self.assertEqual(report2["duplicates_ignored"], 2)
        self.assertEqual(report2["last_seq"], 2)

    def test_replay_and_monotonic_violations_fault_and_latch(self):
        def scenario(name, build_bad):
            with self.subTest(case=name):
                reasons = []
                h = GuardHarness("android", on_fault=reasons.append)
                h.first_sample()       # seq 1, sampled 1000
                h.healthy()            # seq 2, sampled 1050
                bad = build_bad(h)
                h.emit(bad, 2000 + h.offset)
                self.assertEqual(h.guard.failure_reason, name)
                self.assertEqual(reasons, [name])
                self.assertEqual(h.guard.report()["samples_accepted"], 2)
                self.assertFalse(h.guard.ready)
                self.assertFalse(h.guard.healthy)
                # No recovery on later healthy samples or further faults.
                h.healthy()
                h.emit({"bad": True}, 3000)
                self.assertEqual(h.guard.failure_reason, name)
                self.assertEqual(reasons, [name])
                self.assertEqual(h.guard.report()["samples_accepted"], 2)

        scenario(
            "replay_seq_regression",
            lambda h: make_sample("android", seq=1, sampled_ms=1300, elapsed_ms=5),
        )
        scenario(
            "replay_same_seq_mismatch",
            lambda h: make_sample("android", seq=2, sampled_ms=1050, elapsed_ms=6),
        )
        scenario(
            "sampled_ms_not_monotonic",
            lambda h: make_sample("android", seq=3, sampled_ms=1050, elapsed_ms=5),
        )
        scenario(
            "sampled_ms_not_monotonic",
            lambda h: make_sample("android", seq=3, sampled_ms=1049, elapsed_ms=5),
        )

    def test_unhealthy_reason_and_check_failures(self):
        first_received = 1005

        def fault_for(endpoint, sample):
            reasons = []
            h = GuardHarness(endpoint, on_fault=reasons.append)
            h.emit(sample, first_received)
            return h.guard.failure_reason, reasons, h

        cases = [
            ("android_unhealthy_vpn", "android", make_sample(
                "android", healthy=False, reason="vpn_unknown", checks={"vpn": None},
            ), "sample_unhealthy:vpn_unknown"),
            ("windows_unhealthy_vpn", "windows", make_sample(
                "windows", healthy=False, reason="vpn_inactive", checks={"vpn": False},
            ), "sample_unhealthy:vpn_inactive"),
            ("android_initial_sampling_missing", "android", make_sample(
                "android", healthy=False, reason="sampling_missing",
                checks={key: None for key in fm.ANDROID_CHECK_KEYS},
            ), "sample_unhealthy:sampling_missing"),
            ("unhealthy_reason_ok", "android", make_sample(
                "android", healthy=False, reason="ok",
            ), "healthy_reason_invalid:ok"),
            ("healthy_failure_reason", "windows", make_sample(
                "windows", healthy=True, reason="vpn_inactive",
            ), "healthy_reason_invalid:vpn_inactive"),
            ("healthy_android_failure_reason", "android", make_sample(
                "android", healthy=True, reason="sampling_missing",
            ), "healthy_reason_invalid:sampling_missing"),
            ("schema_bad_reason", "android", make_sample(
                "android", healthy=False, reason="not_a_fixed_code",
            ), "schema_invalid:reason_invalid"),
            ("schema_unknown_reason", "windows", make_sample(
                "windows", healthy=False, reason="sampling_missing",
            ), "schema_invalid:reason_invalid"),
            ("schema_not_object", "android", ["not", "a", "sample"],
             "schema_invalid:sample_not_object"),
            ("schema_extra_key", "android", dict(make_sample("android"), extra=1),
             "schema_invalid:sample_keys_invalid"),
            ("schema_wrong_endpoint", "android", make_sample("windows"),
             "schema_invalid:endpoint_mismatch"),
            ("schema_bad_check_type", "android", make_sample("android", checks={"wifi": 1}),
             "schema_invalid:check_value_invalid:wifi"),
        ]
        for name, endpoint, sample, expected in cases:
            with self.subTest(case=name):
                reason, reasons, h = fault_for(endpoint, sample)
                self.assertEqual(reason, expected)
                self.assertEqual(reasons, [expected])
                self.assertEqual(h.guard.report()["samples_accepted"], 0)

        # Every mandatory check false/None fails closed with a fixed code.
        for endpoint in ("android", "windows"):
            for key in fm.CHECK_KEYS_BY_ENDPOINT[endpoint]:
                for value, prefix in ((False, "check_failed:"), (None, "check_unknown:")):
                    with self.subTest(endpoint=endpoint, key=key, value=value):
                        sample = make_sample(endpoint, healthy=True, reason="ok", checks={key: value})
                        reason, reasons, _ = fault_for(endpoint, sample)
                        self.assertEqual(reason, prefix + key)
                        self.assertEqual(reasons, [prefix + key])

    def test_windows_cold_terminal_unhealthy_sample_reports_specific_reason_before_elapsed(self):
        reasons = (
            "wifi_unknown", "wifi_disconnected", "vpn_unknown", "vpn_inactive",
            "routes_unknown", "routes_missing", "foreground_unknown", "foreground_lost",
            "tcp_unknown", "tcp_lost", "association_unknown", "association_lost",
        )
        for reason in reasons:
            with self.subTest(reason=reason):
                faults = []
                h = GuardHarness("windows", host_clock_ms=lambda: 1300, on_fault=faults.append)
                checks = (
                    {key: None for key in fm.WINDOWS_CHECK_KEYS}
                    if reason == "tcp_unknown"
                    else None
                )
                sample = make_sample(
                    "windows", seq=1, sampled_ms=1000, elapsed_ms=250,
                    healthy=False, reason=reason, checks=checks,
                )
                h.emit(sample, 1300)
                self.assertEqual(h.guard.failure_reason, "sample_unhealthy:" + reason)
                self.assertEqual(faults, ["sample_unhealthy:" + reason])
                self.assertEqual(h.guard.accepted_count, 0)
                self.assertFalse(h.guard.ready)
                self.assertFalse(h.guard.healthy)
                h.guard.close()

    def test_sample_time_invalid_and_fault_latching_callback_once(self):
        reasons = []
        h = GuardHarness("android", on_fault=reasons.append)
        h.emit(make_sample("android"), -1)
        self.assertEqual(h.guard.failure_reason, "sample_time_invalid")
        self.assertEqual(reasons, ["sample_time_invalid"])
        h.emit(make_sample("android"), True)
        self.assertEqual(reasons, ["sample_time_invalid"])
        self.assertFalse(h.guard.ready)
        self.assertFalse(h.guard.wait_ready(0.02))

        # Callback exceptions are swallowed; the fault still latches once.
        def raising(reason):
            reasons2.append(reason)
            raise RuntimeError("callback failure")

        reasons2 = []
        h2 = GuardHarness("android", on_fault=raising)
        h2.emit(make_sample("android", healthy=False, reason="wifi_unknown"), 1005)
        self.assertEqual(h2.guard.failure_reason, "sample_unhealthy:wifi_unknown")
        self.assertEqual(reasons2, ["sample_unhealthy:wifi_unknown"])
        h2.emit(make_sample("android", seq=2, sampled_ms=1050), 1055)
        self.assertEqual(reasons2, ["sample_unhealthy:wifi_unknown"])
        self.assertEqual(h2.guard.accepted_count, 0)

    def test_late_bound_fault_handler_receives_fault_once(self):
        h = GuardHarness("android", on_fault=None)
        h.emit(make_sample("android", healthy=False, reason="wifi_unknown"), 1005)
        self.assertEqual(h.guard.failure_reason, "sample_unhealthy:wifi_unknown")
        first, second = [], []
        h.guard.set_fault_handler(first.append)
        self.assertEqual(first, ["sample_unhealthy:wifi_unknown"])
        h.guard.set_fault_handler(second.append)
        self.assertEqual(second, [])
        self.assertEqual(h.guard.failure_reason, "sample_unhealthy:wifi_unknown")

    def test_ready_wait_ready_and_close_lifecycle(self):
        h = GuardHarness("android", start=False)
        self.assertFalse(h.guard.ready)
        self.assertFalse(h.guard.healthy)
        self.assertFalse(h.guard.wait_ready(0.01))
        self.assertEqual(h.consumer.start_calls, 0)
        h.guard.start()
        self.assertEqual(h.consumer.start_calls, 1)
        h.guard.start()  # idempotent
        self.assertEqual(h.consumer.start_calls, 1)
        self.assertFalse(h.guard.wait_ready(0.01))
        h.first_sample()
        self.assertTrue(h.guard.ready)
        self.assertTrue(h.guard.healthy)
        self.assertTrue(h.guard.wait_ready(0.1))
        h.guard.close()
        self.assertEqual(h.consumer.close_calls, 1)
        self.assertFalse(h.guard.healthy)
        self.assertFalse(h.guard.ready)
        self.assertFalse(h.guard.wait_ready(0.01))
        report = h.guard.report()
        self.assertIs(report["closed"], True)
        self.assertIs(report["healthy"], False)
        self.assertIs(report["ready"], False)
        self.assertIsNone(report["failure_reason"])
        h.guard.close()
        self.assertEqual(h.consumer.close_calls, 1)
        with self.assertRaises(fm.FastMonitorError) as caught:
            h.guard.start()
        self.assertEqual(caught.exception.code, "guard_closed")

        # close before start is idempotent and start is rejected.
        h2 = GuardHarness("android", start=False)
        h2.guard.close()
        h2.guard.close()
        self.assertEqual(h2.consumer.close_calls, 1)
        with self.assertRaises(fm.FastMonitorError) as caught:
            h2.guard.start()
        self.assertEqual(caught.exception.code, "guard_closed")

    def test_consumer_start_failure_faults_guard_closed(self):
        reasons = []
        h = GuardHarness("android", on_fault=reasons.append, start=False)
        h.consumer.start_error = RuntimeError("boom")
        h.guard.start()  # never raises; faults closed instead
        self.assertEqual(reasons, ["consumer_start_failed:RuntimeError"])
        self.assertEqual(h.guard.failure_reason, "consumer_start_failed:RuntimeError")
        self.assertFalse(h.guard.ready)
        self.assertFalse(h.guard.wait_ready(0.02))
        self.assertFalse(h.guard.healthy)
        h.guard.start()
        self.assertEqual(h.consumer.start_calls, 1)
        self.assertEqual(reasons, ["consumer_start_failed:RuntimeError"])
        h.guard.close()


# ---------------------------------------------------------------------------
# Independent guard watchdog timing
# ---------------------------------------------------------------------------


class TestGuardWatchdog(OfflineTestBase):
    def test_startup_timeout_faults_without_any_sample(self):
        policy = fm.FastMonitorPolicy(startup_timeout_ms=60, stale_timeout_ms=5000)
        consumer = ManualConsumer()
        event = threading.Event()
        reasons = []

        def on_fault(reason):
            reasons.append(reason)
            event.set()

        guard = fm.FastMonitorGuard("android", consumer, policy=policy, on_fault=on_fault)
        guard.start()
        try:
            self.assertTrue(event.wait(2.0), "startup timeout did not fire")
            self.assertEqual(reasons, ["startup_timeout"])
            self.assertEqual(guard.failure_reason, "startup_timeout")
            self.assertFalse(guard.ready)
            self.assertFalse(guard.healthy)
            self.assertFalse(guard.wait_ready(0.02))
            time.sleep(0.05)
            self.assertEqual(reasons, ["startup_timeout"])
            self.assertEqual(guard.report()["samples_accepted"], 0)
        finally:
            guard.close()

    def test_stale_timeout_faults_while_consumer_is_stalled(self):
        policy = fm.FastMonitorPolicy(startup_timeout_ms=1000, stale_timeout_ms=70)
        consumer = ManualConsumer()
        event = threading.Event()
        reasons = []

        def on_fault(reason):
            reasons.append(reason)
            event.set()

        guard = fm.FastMonitorGuard("android", consumer, policy=policy, on_fault=on_fault)
        guard.start()
        try:
            now = int(time.monotonic() * 1000.0)
            sample = make_sample("android", seq=1, sampled_ms=now - 5, elapsed_ms=5)
            consumer.emit(sample, now)
            self.assertEqual(guard.accepted_count, 1)
            emitted_at = time.monotonic()
            self.assertTrue(event.wait(2.0), "stale sample timeout did not fire")
            elapsed = time.monotonic() - emitted_at
            self.assertEqual(reasons, ["sample_timeout"])
            self.assertEqual(guard.failure_reason, "sample_timeout")
            self.assertGreaterEqual(elapsed, 0.04)
            self.assertLess(elapsed, 1.5)
            self.assertFalse(guard.ready)
            self.assertFalse(guard.healthy)
            time.sleep(0.05)
            self.assertEqual(reasons, ["sample_timeout"])
        finally:
            guard.close()

    def test_duplicate_echoes_do_not_refresh_freshness(self):
        policy = fm.FastMonitorPolicy(startup_timeout_ms=1000, stale_timeout_ms=90)
        consumer = ManualConsumer()
        event = threading.Event()
        reasons = []

        def on_fault(reason):
            reasons.append(reason)
            event.set()

        guard = fm.FastMonitorGuard("windows", consumer, policy=policy, on_fault=on_fault)
        guard.start()
        try:
            now = int(time.monotonic() * 1000.0)
            sample = make_sample("windows", seq=1, sampled_ms=now - 5, elapsed_ms=5)
            consumer.emit(sample, now)
            self.assertEqual(guard.accepted_count, 1)
            started = time.monotonic()
            # Poll echoes of the exact same document must not keep it fresh.
            while not event.is_set() and time.monotonic() - started < 1.5:
                consumer.emit(copy.deepcopy(sample), int(time.monotonic() * 1000.0))
                time.sleep(0.012)
            elapsed = time.monotonic() - started
            self.assertTrue(event.is_set(), "duplicate echoes refreshed freshness")
            self.assertEqual(reasons, ["sample_timeout"])
            self.assertEqual(guard.failure_reason, "sample_timeout")
            self.assertLess(elapsed, 1.0)
            report = guard.report()
            self.assertEqual(report["samples_accepted"], 1)
            self.assertGreaterEqual(report["duplicates_ignored"], 2)
        finally:
            guard.close()

    def test_new_healthy_samples_keep_guard_alive_then_missed_stale_fails(self):
        policy = fm.FastMonitorPolicy(startup_timeout_ms=400, stale_timeout_ms=120)
        consumer = ManualConsumer()
        event = threading.Event()
        reasons = []

        def on_fault(reason):
            reasons.append(reason)
            event.set()

        guard = fm.FastMonitorGuard("android", consumer, policy=policy, on_fault=on_fault)
        guard.start()
        try:
            last_sampled = 0
            seq = 0
            loop_end = time.monotonic() + 0.32
            while time.monotonic() < loop_end:
                now = int(time.monotonic() * 1000.0)
                seq += 1
                sampled = max(now - 5, last_sampled + 1)
                last_sampled = sampled
                sample = make_sample("android", seq=seq, sampled_ms=sampled, elapsed_ms=5)
                consumer.emit(sample, now)
                time.sleep(0.025)
            self.assertFalse(event.is_set(), reasons)
            self.assertIsNone(guard.failure_reason)
            self.assertTrue(guard.healthy)
            self.assertGreaterEqual(guard.accepted_count, 8)
            self.assertTrue(event.wait(2.0), "stale timeout did not fire after stall")
            self.assertEqual(reasons, ["sample_timeout"])
            time.sleep(0.03)
            self.assertEqual(reasons, ["sample_timeout"])
        finally:
            guard.close()

    def test_close_cancels_watchdog_without_fault(self):
        policy = fm.FastMonitorPolicy(startup_timeout_ms=60, stale_timeout_ms=60)
        consumer = ManualConsumer()
        event = threading.Event()
        reasons = []
        guard = fm.FastMonitorGuard(
            "android", consumer, policy=policy,
            on_fault=lambda reason: (reasons.append(reason), event.set()),
        )
        guard.start()
        guard.close()
        try:
            self.assertFalse(event.wait(0.15))
            self.assertEqual(reasons, [])
            self.assertIsNone(guard.failure_reason)
            report = guard.report()
            self.assertIs(report["closed"], True)
            self.assertIsNone(report["failure_reason"])
            guard.close()
            self.assertEqual(consumer.close_calls, 1)
        finally:
            guard.close()


# ---------------------------------------------------------------------------
# Persistent Windows PassiveMonitor.exe consumer
# ---------------------------------------------------------------------------


class TestWindowsConsumer(OfflineTestBase):
    def test_argv_safe_popen_kwargs_and_streaming(self):
        process = FakeProcess()
        factory = RecordingPopen([process])
        consumer = fm.WindowsPassiveMonitorConsumer(
            samples=123,
            interval_ms=25,
            exe_path=r"C:\fake\bin\PassiveMonitor.exe",
            popen_factory=factory,
            host_clock_ms=lambda: 4321,
        )
        expected_args = [
            r"C:\fake\bin\PassiveMonitor.exe",
            "--samples", "123", "--interval-ms", "25",
        ]
        self.assertEqual(consumer.args, expected_args)
        self.assertEqual(factory.calls, [])
        emits, faults = start_consumer(consumer)
        self.assertEqual(len(factory.calls), 1)
        args, kwargs = factory.calls[0]
        self.assertEqual(args, expected_args)
        self.assertIs(kwargs["shell"], False)
        self.assertIs(kwargs["stdout"], subprocess.PIPE)
        self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
        self.assertIs(kwargs["stderr"], subprocess.DEVNULL)
        self.assertIs(kwargs["text"], True)
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "strict")
        self.assertEqual(kwargs["bufsize"], 1)
        self.assertEqual(kwargs["cwd"], os.path.dirname(r"C:\fake\bin\PassiveMonitor.exe"))
        # Start is idempotent; no second process.
        consumer.start(emits.append, faults.append)
        self.assertEqual(len(factory.calls), 1)
        first = make_sample("windows", seq=1, sampled_ms=1000)
        second = make_sample("windows", seq=2, sampled_ms=1050)
        process.stdout.push("\n")
        process.stdout.push("   \n")
        process.stdout.push(json.dumps(first) + "\n")
        process.stdout.push("\n")
        process.stdout.push(json.dumps(second) + "\r\n")
        self.assertTrue(wait_for(lambda: len(emits) == 2, 2.0))
        self.assertEqual(emits[0], (first, 4321))
        self.assertEqual(emits[1], (second, 4321))
        self.assertEqual(faults, [])
        consumer.close()
        consumer.close()
        self.assertEqual(process.terminated, 1)
        self.assertEqual(process.calls, ["terminate", ("wait", 0.5)])
        self.assertEqual(process.stdout.close_calls, 1)
        # Close before reader observes EOF suppresses host_lost.
        time.sleep(0.03)
        self.assertEqual(faults, [])
        with self.assertRaises(fm.FastMonitorError) as caught:
            consumer.start(emits.append, faults.append)
        self.assertEqual(caught.exception.code, "consumer_closed")

    def test_constructor_validation(self):
        for samples in (0, -1, True, 1.5, "10", 10_000_001):
            with self.subTest(samples=samples):
                with self.assertRaises(fm.FastMonitorError) as caught:
                    fm.WindowsPassiveMonitorConsumer(samples=samples)
                self.assertEqual(caught.exception.code, "samples_invalid")
        for interval in (0, 1001, True, 1.5, "50"):
            with self.subTest(interval=interval):
                with self.assertRaises(fm.FastMonitorError) as caught:
                    fm.WindowsPassiveMonitorConsumer(interval_ms=interval)
                self.assertEqual(caught.exception.code, "interval_ms_invalid")
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.WindowsPassiveMonitorConsumer(popen_factory="nope")
        self.assertEqual(caught.exception.code, "popen_factory_invalid")

    def test_explicit_foreground_selection_args_validation_and_reports_omit_identifiers(self):
        known = fm.DEFAULT_WINDOWS_FOREGROUND_APP
        self.assertTrue(known.is_absolute())
        self.assertEqual(known.name, "FastShare.exe")
        self.assertEqual(known.parent.name, "ready")
        self.assertEqual(known.parent.parent.name, "windows")
        self.assertEqual(known.parent.parent.parent.name, "apps")

        default_process = FakeProcess()
        default_consumer = fm.WindowsPassiveMonitorConsumer(
            exe_path=r"C:\fake\bin\PassiveMonitor.exe",
            popen_factory=RecordingPopen([default_process]),
        )
        self.assertEqual(default_consumer.args, [
            r"C:\fake\bin\PassiveMonitor.exe",
            "--samples", "2000", "--interval-ms", "50",
        ])
        self.assertNotIn("--foreground-pid", default_consumer.args)
        self.assertNotIn("--foreground-app-path", default_consumer.args)

        pid = 8675309
        process = FakeProcess()
        factory = RecordingPopen([process])
        consumer = fm.WindowsPassiveMonitorConsumer(
            samples=3,
            interval_ms=25,
            exe_path=r"C:\fake\bin\PassiveMonitor.exe",
            foreground_pid=pid,
            foreground_app_path=known,
            popen_factory=factory,
            host_clock_ms=lambda: 1000,
        )
        expected_args = [
            r"C:\fake\bin\PassiveMonitor.exe",
            "--samples", "3", "--interval-ms", "25",
            "--foreground-pid", str(pid),
            "--foreground-app-path", str(known),
        ]
        self.assertEqual(consumer.args, expected_args)
        emits, faults = start_consumer(consumer)
        self.assertEqual(factory.calls[0][0], expected_args)
        self.assertIs(factory.calls[0][1]["shell"], False)
        self.assertEqual(faults, [])
        guard = fm.FastMonitorGuard("windows", consumer, host_clock_ms=lambda: 1000)
        report_text = json.dumps(guard.report(), sort_keys=True)
        for identifier in (str(pid), str(known), "FastShare.exe", "PassiveMonitor.exe"):
            self.assertNotIn(identifier, report_text)
        guard.close()
        self.assertEqual(process.terminated, 1)

        bad_selections = [
            ({"foreground_pid": pid}, "windows_foreground_selection_incomplete"),
            ({"foreground_app_path": known}, "windows_foreground_selection_incomplete"),
            ({"foreground_pid": pid, "foreground_app_path": None}, "windows_foreground_selection_incomplete"),
            ({"foreground_pid": 0, "foreground_app_path": known}, "windows_foreground_pid_invalid"),
            ({"foreground_pid": -1, "foreground_app_path": known}, "windows_foreground_pid_invalid"),
            ({"foreground_pid": True, "foreground_app_path": known}, "windows_foreground_pid_invalid"),
            ({"foreground_pid": "123", "foreground_app_path": known}, "windows_foreground_pid_invalid"),
            ({"foreground_pid": 2 ** 32, "foreground_app_path": known}, "windows_foreground_pid_invalid"),
            ({"foreground_pid": pid, "foreground_app_path": known.parent.parent / "bin" / "FastShare.exe"}, "windows_foreground_app_path_invalid"),
            ({"foreground_pid": pid, "foreground_app_path": "apps/windows/ready/FastShare.exe"}, "windows_foreground_app_path_invalid"),
            ({"foreground_pid": pid, "foreground_app_path": ""}, "windows_foreground_app_path_invalid"),
            ({"foreground_pid": pid, "foreground_app_path": 123}, "windows_foreground_app_path_invalid"),
        ]
        for kwargs, code in bad_selections:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(fm.FastMonitorError) as caught:
                    fm.WindowsPassiveMonitorConsumer(**kwargs)
                self.assertEqual(caught.exception.code, code)
                self.assertNotIn(str(pid), str(caught.exception))
                self.assertNotIn("FastShare", str(caught.exception))

    def test_verify_association_opt_in_flag_validation_and_build_forwarding(self):
        default_process = FakeProcess()
        default_consumer = fm.WindowsPassiveMonitorConsumer(
            exe_path=r"C:\fake\bin\PassiveMonitor.exe",
            popen_factory=RecordingPopen([default_process]),
        )
        self.assertEqual(default_consumer.args, [
            r"C:\fake\bin\PassiveMonitor.exe",
            "--samples", "2000", "--interval-ms", "50",
        ])
        self.assertNotIn("--verify-association", default_consumer.args)

        process = FakeProcess()
        factory = RecordingPopen([process])
        consumer = fm.WindowsPassiveMonitorConsumer(
            samples=4,
            interval_ms=50,
            exe_path=r"C:\fake\bin\PassiveMonitor.exe",
            verify_association=True,
            popen_factory=factory,
            host_clock_ms=lambda: 1000,
        )
        expected_args = [
            r"C:\fake\bin\PassiveMonitor.exe",
            "--samples", "4", "--interval-ms", "50",
            "--verify-association",
        ]
        self.assertEqual(consumer.args, expected_args)
        emits, faults = start_consumer(consumer)
        self.assertEqual(factory.calls[0][0], expected_args)
        self.assertIs(factory.calls[0][1]["shell"], False)
        self.assertEqual(faults, [])
        consumer.close()

        combined = fm.WindowsPassiveMonitorConsumer(
            samples=2,
            interval_ms=50,
            exe_path=r"C:\fake\bin\PassiveMonitor.exe",
            foreground_pid=4242,
            foreground_app_path=fm.DEFAULT_WINDOWS_FOREGROUND_APP,
            verify_association=True,
            popen_factory=RecordingPopen([FakeProcess()]),
        )
        self.assertEqual(combined.args, [
            r"C:\fake\bin\PassiveMonitor.exe",
            "--samples", "2", "--interval-ms", "50",
            "--foreground-pid", "4242",
            "--foreground-app-path", str(fm.DEFAULT_WINDOWS_FOREGROUND_APP),
            "--verify-association",
        ])

        for bad in (1, 0, "true", None, []):
            with self.subTest(bad=bad):
                with self.assertRaises(fm.FastMonitorError) as caught:
                    fm.WindowsPassiveMonitorConsumer(verify_association=bad)
                self.assertEqual(caught.exception.code, "verify_association_invalid")

        android_process = FakeProcess()
        windows_process = FakeProcess()
        manager = fm.build_fast_monitor(
            android_popen_factory=RecordingPopen([android_process]),
            windows_popen_factory=RecordingPopen([windows_process]),
            windows_monitor_path=r"C:\fake\bin\PassiveMonitor.exe",
            windows_verify_association=True,
            host_clock_ms=lambda: 1000,
        )
        self.assertEqual(manager.guards["windows"].consumer.args, [
            r"C:\fake\bin\PassiveMonitor.exe",
            "--samples", "2000", "--interval-ms", "50",
            "--verify-association",
        ])
        self.assertNotIn("--verify-association", fm.build_fast_monitor().guards["windows"].consumer.args)
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.build_fast_monitor(windows_verify_association="yes")
        self.assertEqual(caught.exception.code, "verify_association_invalid")

    def test_malformed_json_eof_and_transport_error(self):
        # Malformed JSON line faults once and stops the reader.
        process = FakeProcess()
        consumer = fm.WindowsPassiveMonitorConsumer(
            exe_path=r"C:\fake\PassiveMonitor.exe",
            popen_factory=RecordingPopen([process]),
        )
        emits, faults = start_consumer(consumer)
        process.stdout.push("{not json}\n")
        self.assertTrue(wait_for(lambda: faults, 2.0))
        self.assertEqual(faults, ["malformed_sample"])
        self.assertEqual(emits, [])
        consumer.close()
        self.assertEqual(faults, ["malformed_sample"])

        # EOF before close is host loss (after delivering earlier lines).
        process2 = FakeProcess()
        consumer2 = fm.WindowsPassiveMonitorConsumer(
            exe_path=r"C:\fake\PassiveMonitor.exe",
            popen_factory=RecordingPopen([process2]),
        )
        emits2, faults2 = start_consumer(consumer2)
        sample = make_sample("windows")
        process2.stdout.push(json.dumps(sample) + "\n")
        process2.stdout.finish()
        self.assertTrue(wait_for(lambda: len(emits2) == 1 and faults2, 2.0))
        self.assertEqual(emits2[0][0], sample)
        self.assertEqual(faults2, ["host_lost"])
        consumer2.close()
        self.assertEqual(faults2, ["host_lost"])

        # Immediate EOF is also host loss.
        process3 = FakeProcess()
        consumer3 = fm.WindowsPassiveMonitorConsumer(
            exe_path=r"C:\fake\PassiveMonitor.exe",
            popen_factory=RecordingPopen([process3]),
        )
        _, faults3 = start_consumer(consumer3)
        process3.stdout.finish()
        self.assertTrue(wait_for(lambda: faults3, 2.0))
        self.assertEqual(faults3, ["host_lost"])
        consumer3.close()

        # Read exception is a transport error.
        process4 = FakeProcess()
        consumer4 = fm.WindowsPassiveMonitorConsumer(
            exe_path=r"C:\fake\PassiveMonitor.exe",
            popen_factory=RecordingPopen([process4]),
        )
        _, faults4 = start_consumer(consumer4)
        process4.stdout.fail(OSError("broken pipe"))
        self.assertTrue(wait_for(lambda: faults4, 2.0))
        self.assertEqual(faults4, ["transport_error"])
        consumer4.close()

    def test_cold_terminal_unhealthy_sample_then_eof_keeps_specific_fault(self):
        process = FakeProcess()
        consumer = fm.WindowsPassiveMonitorConsumer(
            exe_path=r"C:\fake\PassiveMonitor.exe",
            popen_factory=RecordingPopen([process]),
            host_clock_ms=lambda: 1250,
        )
        guard = fm.FastMonitorGuard("windows", consumer, host_clock_ms=lambda: 1250)
        faults = []
        guard.set_fault_handler(faults.append)
        guard.start()
        sample = make_sample(
            "windows", seq=1, sampled_ms=1000, elapsed_ms=250,
            healthy=False, reason="tcp_unknown",
            checks={key: None for key in fm.WINDOWS_CHECK_KEYS},
        )
        process.stdout.push(json.dumps(sample) + "\n")
        process.stdout.finish()
        self.assertTrue(wait_for(lambda: faults, 2.0))
        time.sleep(0.05)
        self.assertEqual(guard.failure_reason, "sample_unhealthy:tcp_unknown")
        self.assertEqual(faults, ["sample_unhealthy:tcp_unknown"])
        self.assertEqual(guard.report()["samples_accepted"], 0)
        self.assertFalse(guard.ready)
        guard.close()

    def test_start_failures_and_missing_default_binary(self):
        for name, outcome in (
            ("oserror", OSError("missing")),
            ("runtime", RuntimeError("boom")),
            ("none", None),
        ):
            with self.subTest(case=name):
                factory = RecordingPopen([outcome] if outcome is not None else [None])
                consumer = fm.WindowsPassiveMonitorConsumer(
                    exe_path=r"C:\fake\PassiveMonitor.exe",
                    popen_factory=factory,
                )
                emits, faults = start_consumer(consumer)
                self.assertEqual(faults, ["start_failed"])
                self.assertEqual(emits, [])
                consumer.close()
        # Default path missing: faults start_failed without touching Popen.
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist" / "PassiveMonitor.exe"
            consumer = fm.WindowsPassiveMonitorConsumer(exe_path=missing)
            _, faults = start_consumer(consumer)
            self.assertEqual(faults, ["start_failed"])
            self.assertFalse(missing.exists())
            consumer.close()

    def test_bounded_close_terminates_then_kills_idempotently(self):
        timed_out = FakeProcess(wait_plan=[subprocess.TimeoutExpired("PassiveMonitor", 0.5), 0])
        consumer = fm.WindowsPassiveMonitorConsumer(
            exe_path=r"C:\fake\PassiveMonitor.exe",
            popen_factory=RecordingPopen([timed_out]),
        )
        start_consumer(consumer)
        started = time.monotonic()
        consumer.close()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.5)
        self.assertEqual(
            timed_out.calls,
            ["terminate", ("wait", 0.5), "kill", ("wait", 0.5)],
        )
        self.assertEqual(timed_out.terminated, 1)
        self.assertEqual(timed_out.killed, 1)
        self.assertEqual(timed_out.stdout.close_calls, 1)
        consumer.close()
        self.assertEqual(timed_out.terminated, 1)
        self.assertEqual(timed_out.killed, 1)
        self.assertEqual(len(timed_out.calls), 4)

    def test_close_while_reader_pipe_is_blocked_is_bounded(self):
        stalled = StalledStdout()
        process = FakeProcess(stdout=stalled, wait_plan=[0])
        consumer = fm.WindowsPassiveMonitorConsumer(
            exe_path=r"C:\fake\PassiveMonitor.exe",
            popen_factory=RecordingPopen([process]),
        )
        emits, faults = start_consumer(consumer)
        self.assertTrue(stalled.entered.wait(1.0))
        started = time.monotonic()
        consumer.close()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.2)
        self.assertEqual(stalled.close_calls, 1)
        self.assertEqual(process.terminated, 1)
        self.assertEqual(faults, [])
        self.assertEqual(emits, [])
        stalled.release()
        time.sleep(0.02)

    def test_close_racing_during_start_tears_down_fresh_process(self):
        process = FakeProcess()
        holder = {}

        def factory(args, **kwargs):
            holder["consumer"].close()
            return process

        consumer = fm.WindowsPassiveMonitorConsumer(
            exe_path=r"C:\fake\PassiveMonitor.exe",
            popen_factory=factory,
        )
        holder["consumer"] = consumer
        emits, faults = start_consumer(consumer)
        self.assertEqual(process.terminated, 1)
        self.assertEqual(process.stdout.close_calls, 1)
        self.assertEqual(emits, [])
        self.assertEqual(faults, [])
        consumer.close()
        self.assertEqual(process.terminated, 1)


# ---------------------------------------------------------------------------
# Persistent USB-only Android adb shell consumer
# ---------------------------------------------------------------------------


class TestAndroidConsumer(OfflineTestBase):
    def test_argv_usb_only_quoting_and_safe_kwargs(self):
        script = fm.android_monitor_script(50)
        for serial in (None, "USB-SERIAL-1"):
            with self.subTest(serial=serial):
                process = FakeProcess()
                factory = RecordingPopen([process])
                consumer = fm.AndroidMonitorConsumer(
                    adb_path="adb",
                    serial=serial,
                    interval_ms=50,
                    popen_factory=factory,
                    host_clock_ms=lambda: 7777,
                )
                expected_prefix = ["adb", "-d"]
                if serial is not None:
                    expected_prefix += ["-s", serial]
                expected_prefix += ["shell", "run-as", fm.ANDROID_PACKAGE, "sh", "-c"]
                self.assertEqual(consumer.args[:-1], expected_prefix)
                self.assertTrue(consumer.args[-1].startswith("'"))
                self.assertTrue(consumer.args[-1].endswith("'"))
                remote = shlex.split(" ".join(consumer.args[consumer.args.index("shell") + 1:]))
                self.assertEqual(remote, ["run-as", fm.ANDROID_PACKAGE, "sh", "-c", script])
                self.assertEqual(consumer.args.count("-d"), 1)
                self.assertEqual(consumer.args.count("shell"), 1)
                self.assertEqual(consumer.args.count("run-as"), 1)
                self.assertEqual(consumer.args[consumer.args.index("run-as") + 1], "com.fastshare.app.directlab")
                emits, faults = start_consumer(consumer)
                args, kwargs = factory.calls[0]
                self.assertEqual(args[:-1], expected_prefix)
                self.assertIs(kwargs["shell"], False)
                self.assertIs(kwargs["stdout"], subprocess.PIPE)
                self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
                self.assertIs(kwargs["stderr"], subprocess.DEVNULL)
                self.assertEqual(kwargs["bufsize"], 1)
                sample = make_sample("android")
                process.stdout.push(json.dumps(sample) + "\n")
                self.assertTrue(wait_for(lambda: emits, 2.0))
                self.assertEqual(emits[0], (sample, 7777))
                self.assertEqual(faults, [])
                consumer.close()
                self.assertEqual(process.terminated, 1)

    def test_usb_serial_validation_rejects_wireless_mdns_and_emulator(self):
        invalid = [
            "", " ", "192.168.1.5:5555", "host.local:5555", "adb-ABC:5555",
            "emulator-5554", "EMULATOR-5554", "Emulator-5554",
            "adb-123456._adb-tls-connect._tcp", "adb-123._adb-tls-connect",
            "device._tcp", "device._tcp.local", "serial with space", "a/b",
            "-leading", ".leading", "_leading", "bad;command", "bad\x00null",
            "a" * 129, 12345, ["list"],
        ]
        for serial in invalid:
            if serial is None:
                continue
            with self.subTest(serial=serial):
                with self.assertRaises(fm.FastMonitorError) as caught:
                    fm.AndroidMonitorConsumer(serial=serial)
                self.assertEqual(caught.exception.code, "android_usb_serial_invalid")
        valid = ["SERIAL-1", "R5CT123ABC", "dev.usb_1-modern", "A", "a" * 128]
        for serial in valid:
            with self.subTest(valid=serial):
                consumer = fm.AndroidMonitorConsumer(serial=serial)
                self.assertIn("-s", consumer.args)
                self.assertEqual(consumer.args[consumer.args.index("-s") + 1], serial)
                self.assertEqual(fm.validate_usb_serial(serial), serial)

    def test_monitor_script_is_read_only_and_never_launches_app(self):
        script = fm.android_monitor_script(50)
        self.assertEqual(
            script,
            'n=7200; while (( n-- )); do cat files/direct-bridge/monitor.json'
            ' 2>/dev/null; printf "\\n" || exit 1; sleep 0.050; done',
        )
        fast = fm.AndroidMonitorConsumer(interval_ms=25, builtin_read=True)
        self.assertIn("|| exit 1;", fast.args[-1])
        self.assertIn("n=14400;", fast.args[-1])
        self.assertNotIn("'", script)
        # run-as is applied once around the whole loop in argv, not per sample.
        self.assertNotIn("run-as", script)
        self.assertIn("cat files/direct-bridge/monitor.json", script)
        args = fm.android_monitor_args(interval_ms=50)
        self.assertEqual(args[:5], ["adb", "-d", "shell", "run-as", "com.fastshare.app.directlab"])
        self.assertEqual(args[5:8], ["sh", "-c", shlex.quote(script)])
        self.assertEqual(args.count("run-as"), 1)
        remote = shlex.split(" ".join(args[3:]))
        self.assertEqual(remote, ["run-as", "com.fastshare.app.directlab", "sh", "-c", script])
        lowered = script.lower()
        for forbidden in (
            "am start", "am broadcast", "monkey", "activity", "pm ",
            " rm ", " mv ", " cp ", " touch ", " tee ", "chmod", "chown",
            "install", "push", "pull", "write", "echo ", "> files", ">>",
            "$(", "`", "su ", "setprop", "settings put", "input ",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, lowered)
        # The only redirection is discarding stderr to /dev/null.
        self.assertNotIn(">", script.replace("2>/dev/null", ""))
        self.assertIn('printf "\\n"', script)
        # Interval validation: 10..1000 integer only, no shell input.
        self.assertIn("sleep 0.010;", fm.android_monitor_script(10))
        self.assertIn("sleep 1.000;", fm.android_monitor_script(1000))
        for interval in (0, 9, 1001, True, 1.5, "50"):
            with self.subTest(interval=interval):
                with self.assertRaises(fm.FastMonitorError) as caught:
                    fm.android_monitor_script(interval)
                self.assertEqual(caught.exception.code, "interval_ms_invalid")
        for adb_path in ("", " ", 5, None):
            with self.subTest(adb_path=adb_path):
                with self.assertRaises(fm.FastMonitorError) as caught:
                    fm.android_monitor_args(adb_path=adb_path)
                self.assertEqual(caught.exception.code, "android_adb_path_invalid")

    def test_streaming_malformed_eof_transport_error_and_start_failure(self):
        # Valid lines then EOF -> emitted samples then host_lost once.
        process = FakeProcess()
        consumer = fm.AndroidMonitorConsumer(
            popen_factory=RecordingPopen([process]), host_clock_ms=lambda: 9000,
        )
        emits, faults = start_consumer(consumer)
        sample = make_sample("android")
        process.stdout.push("\n")
        process.stdout.push(json.dumps(sample) + "\n")
        process.stdout.finish()
        self.assertTrue(wait_for(lambda: len(emits) == 1 and faults, 2.0))
        self.assertEqual(emits[0], (sample, 9000))
        self.assertEqual(faults, ["host_lost"])
        consumer.close()
        self.assertEqual(faults, ["host_lost"])

        # Malformed JSON -> malformed_sample only.
        process2 = FakeProcess()
        consumer2 = fm.AndroidMonitorConsumer(popen_factory=RecordingPopen([process2]))
        emits2, faults2 = start_consumer(consumer2)
        process2.stdout.push("{bad\n")
        self.assertTrue(wait_for(lambda: faults2, 2.0))
        self.assertEqual(emits2, [])
        self.assertEqual(faults2, ["malformed_sample"])
        consumer2.close()

        # Read exception -> transport_error.
        process3 = FakeProcess()
        consumer3 = fm.AndroidMonitorConsumer(popen_factory=RecordingPopen([process3]))
        _, faults3 = start_consumer(consumer3)
        process3.stdout.fail(OSError("adb pipe closed"))
        self.assertTrue(wait_for(lambda: faults3, 2.0))
        self.assertEqual(faults3, ["transport_error"])
        consumer3.close()

        # Start failures -> start_failed.
        for name, outcome in (
            ("oserror", OSError("adb missing")),
            ("runtime", RuntimeError("boom")),
            ("none", None),
        ):
            with self.subTest(case=name):
                consumer4 = fm.AndroidMonitorConsumer(
                    popen_factory=RecordingPopen([None] if outcome is None else [outcome]),
                )
                _, faults4 = start_consumer(consumer4)
                self.assertEqual(faults4, ["start_failed"])
                consumer4.close()

    def test_close_bounded_idempotent_and_start_after_close(self):
        process = FakeProcess(wait_plan=[subprocess.TimeoutExpired("adb", 0.5), 0])
        consumer = fm.AndroidMonitorConsumer(popen_factory=RecordingPopen([process]))
        start_consumer(consumer)
        started = time.monotonic()
        consumer.close()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.5)
        self.assertEqual(
            process.calls,
            ["terminate", ("wait", 0.5), "kill", ("wait", 0.5)],
        )
        self.assertEqual(process.killed, 1)
        consumer.close()
        self.assertEqual(process.terminated, 1)
        self.assertEqual(process.killed, 1)
        self.assertEqual(len(process.calls), 4)
        with self.assertRaises(fm.FastMonitorError) as caught:
            consumer.start(lambda *a: None, lambda *a: None)
        self.assertEqual(caught.exception.code, "consumer_closed")

    def test_constructor_validation(self):
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.AndroidMonitorConsumer(popen_factory="nope")
        self.assertEqual(caught.exception.code, "popen_factory_invalid")
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.AndroidMonitorConsumer(interval_ms=50, serial="emulator-5554")
        self.assertEqual(caught.exception.code, "android_usb_serial_invalid")


# ---------------------------------------------------------------------------
# Multi-endpoint manager and builder
# ---------------------------------------------------------------------------


class TestManagerAndBuilder(OfflineTestBase):
    def test_manager_requires_both_valid_guards(self):
        android = fm.FastMonitorGuard("android", ManualConsumer("android"))
        windows = fm.FastMonitorGuard("windows", ManualConsumer("windows"))
        invalid = [
            None,
            [],
            {},
            {"android": android},
            {"windows": windows},
            {"android": object(), "windows": windows},
            {"android": android, "windows": object()},
            {"android": windows, "windows": android},
            {"android": android, "windows": android},
        ]
        for guards in invalid:
            with self.subTest(guards=type(guards).__name__):
                with self.assertRaises(fm.FastMonitorError) as caught:
                    fm.FastMonitorManager(guards)
                self.assertIn(caught.exception.code, (
                    "fast_monitor_guards_required", "fast_monitor_guard_invalid:android",
                    "fast_monitor_guard_invalid:windows",
                ))
        manager = fm.FastMonitorManager({"android": android, "windows": windows})
        self.assertEqual(manager.guards, {"android": android, "windows": windows})
        self.assertFalse(manager.started)
        self.assertFalse(manager.closed)

    def test_manager_start_ready_report_latency_and_close(self):
        manager, android_guard, windows_guard, android_consumer, windows_consumer = (
            make_manual_manager()
        )
        self.assertFalse(manager.ready)
        self.assertFalse(manager.healthy)
        self.assertFalse(manager.wait_ready(0.01))
        self.assertEqual(manager.accepted_counts(), {"android": 0, "windows": 0})
        manager.start()
        manager.start()
        self.assertEqual(android_consumer.start_calls, 1)
        self.assertEqual(windows_consumer.start_calls, 1)
        self.assertTrue(manager.started)
        # One endpoint ready is not enough.
        push_fresh(android_consumer, "android")
        self.assertEqual(manager.accepted_counts(), {"android": 1, "windows": 0})
        self.assertFalse(manager.ready)
        self.assertFalse(manager.healthy)
        self.assertFalse(manager.wait_ready(0.01))
        push_fresh(windows_consumer, "windows")
        self.assertEqual(manager.accepted_counts(), {"android": 1, "windows": 1})
        self.assertTrue(manager.ready)
        self.assertTrue(manager.healthy)
        self.assertTrue(manager.wait_ready(0.1))
        report = manager.report()
        self.assertIs(report["configured"], True)
        self.assertIs(report["started"], True)
        self.assertIs(report["closed"], False)
        self.assertIs(report["ready"], True)
        self.assertIs(report["healthy"], True)
        self.assertIsNone(report["failure_reason"])
        self.assertEqual(report["target_combined_p99_ms"], 250)
        self.assertEqual(report["p99_within_target"], {"android": True, "windows": True})
        for endpoint in ("android", "windows"):
            endpoint_report = report["endpoints"][endpoint]
            self.assertEqual(endpoint_report["samples_accepted"], 1)
            self.assertIs(endpoint_report["healthy"], True)
            self.assertEqual(endpoint_report["latency"]["samples"], 1)
            self.assertEqual(endpoint_report["latency"]["combined_ms"]["p99"], 25)
        manager.close()
        manager.close()
        self.assertTrue(manager.closed)
        self.assertTrue(manager.started)
        self.assertEqual(android_consumer.close_calls, 1)
        self.assertEqual(windows_consumer.close_calls, 1)
        self.assertFalse(manager.ready)
        self.assertFalse(manager.healthy)
        self.assertFalse(manager.wait_ready(0.01))
        after = manager.report()
        self.assertIs(after["closed"], True)
        self.assertIs(after["ready"], False)
        self.assertIs(after["healthy"], False)
        with self.assertRaises(fm.FastMonitorError) as caught:
            manager.start()
        self.assertEqual(caught.exception.code, "fast_monitor_closed")

    def test_manager_aggregates_first_fault_once_and_reports_endpoint_faults(self):
        events = []
        manager, android_guard, windows_guard, android_consumer, windows_consumer = (
            make_manual_manager(on_fault=events.append)
        )
        manager.start()
        push_fresh(windows_consumer, "windows", healthy=False, reason="vpn_inactive")
        failure = "windows:sample_unhealthy:vpn_inactive"
        self.assertEqual(manager.failure_reason, failure)
        self.assertEqual(events, [failure])
        self.assertFalse(manager.ready)
        self.assertFalse(manager.healthy)
        self.assertFalse(manager.wait_ready(0.02))
        push_fresh(android_consumer, "android", healthy=False, reason="wifi_unknown")
        self.assertEqual(manager.failure_reason, failure)
        report = manager.report()
        self.assertEqual(report["failure_reason"], failure)
        self.assertEqual(report["endpoints"]["windows"]["failure_reason"], "sample_unhealthy:vpn_inactive")
        self.assertEqual(report["endpoints"]["android"]["failure_reason"], "sample_unhealthy:wifi_unknown")
        self.assertIs(report["endpoints"]["android"]["faulted"], True)
        # Rebinding after the aggregated fault does not deliver it a second time.
        later = []
        manager.bind_fault_handler(later.append)
        self.assertEqual(events, [failure])
        self.assertEqual(later, [])
        manager.close()

        # A handler bound after the fault receives it exactly once.
        events2 = []
        manager2, _, _, android2, windows2 = make_manual_manager()
        manager2.start()
        push_fresh(windows2, "windows", healthy=False, reason="wifi_unknown")
        self.assertEqual(manager2.failure_reason, "windows:sample_unhealthy:wifi_unknown")
        manager2.bind_fault_handler(events2.append)
        self.assertEqual(events2, ["windows:sample_unhealthy:wifi_unknown"])
        other = []
        manager2.bind_fault_handler(other.append)
        self.assertEqual(other, [])
        manager2.close()

    def test_manager_start_reports_guard_start_failures(self):
        events = []
        manager, _, _, android_consumer, _ = make_manual_manager(on_fault=events.append)
        android_consumer.start_error = RuntimeError("boom")
        manager.start()
        self.assertEqual(events, ["android:consumer_start_failed:RuntimeError"])
        self.assertEqual(manager.failure_reason, "android:consumer_start_failed:RuntimeError")
        self.assertTrue(manager.started)
        self.assertFalse(manager.ready)
        manager.close()

        events2 = []
        manager2, android_guard2, windows_guard2, _, _ = make_manual_manager(on_fault=events2.append)
        android_guard2.close()  # guard already closed -> start raises guard_closed
        manager2.start()
        self.assertEqual(events2, ["android:start_failed:FastMonitorError"])
        self.assertEqual(manager2.failure_reason, "android:start_failed:FastMonitorError")
        self.assertFalse(manager2.ready)
        manager2.close()

    def test_build_fast_monitor_real_consumers_with_fake_popen_only(self):
        android_process = FakeProcess()
        windows_process = FakeProcess()
        android_factory = RecordingPopen([android_process])
        windows_factory = RecordingPopen([windows_process])
        manager = fm.build_fast_monitor(
            policy=fm.FastMonitorPolicy(),
            android_serial="USB-SERIAL-9",
            adb_path="adb",
            interval_ms=50,
            windows_samples=7,
            windows_interval_ms=25,
            windows_monitor_path=r"C:\fake\bin\PassiveMonitor.exe",
            windows_foreground_pid=424242,
            windows_foreground_app_path=fm.DEFAULT_WINDOWS_FOREGROUND_APP,
            windows_verify_association=True,
            android_popen_factory=android_factory,
            windows_popen_factory=windows_factory,
            host_clock_ms=lambda: 5000,
        )
        self.assertEqual(android_factory.calls, [])
        self.assertEqual(windows_factory.calls, [])
        self.assertIsInstance(manager.guards["android"].consumer, fm.AndroidMonitorConsumer)
        self.assertIsInstance(manager.guards["windows"].consumer, fm.WindowsPassiveMonitorConsumer)
        self.assertEqual(manager.guards["windows"].consumer.args, [
            r"C:\fake\bin\PassiveMonitor.exe", "--samples", "7", "--interval-ms", "25",
            "--foreground-pid", "424242",
            "--foreground-app-path", str(fm.DEFAULT_WINDOWS_FOREGROUND_APP),
            "--verify-association",
        ])
        self.assertEqual(
            manager.guards["android"].consumer.args[:5],
            ["adb", "-d", "-s", "USB-SERIAL-9", "shell"],
        )
        manager.start()
        self.assertEqual(len(android_factory.calls), 1)
        self.assertEqual(len(windows_factory.calls), 1)
        self.assertEqual(android_factory.calls[0][1]["shell"], False)
        self.assertEqual(windows_factory.calls[0][1]["shell"], False)
        sample_a = make_sample("android", seq=1, sampled_ms=4000, elapsed_ms=5)
        sample_w = make_sample("windows", seq=1, sampled_ms=4000, elapsed_ms=5)
        android_process.stdout.push(json.dumps(sample_a) + "\n")
        windows_process.stdout.push(json.dumps(sample_w) + "\n")
        self.assertTrue(wait_for(lambda: manager.ready, 2.0))
        self.assertEqual(manager.accepted_counts(), {"android": 1, "windows": 1})
        self.assertEqual(manager.report()["endpoints"]["android"]["clock_offset_ms"], 995)
        report_text = json.dumps(manager.report(), sort_keys=True)
        for identifier in ("424242", str(fm.DEFAULT_WINDOWS_FOREGROUND_APP), "FastShare.exe", "PassiveMonitor.exe"):
            self.assertNotIn(identifier, report_text)
        manager.close()
        self.assertEqual(android_process.terminated, 1)
        self.assertEqual(windows_process.terminated, 1)
        report = manager.report()
        self.assertIs(report["closed"], True)
        self.assertEqual(report["endpoints"]["android"]["samples_accepted"], 1)
        self.assertNotIn("424242", json.dumps(report, sort_keys=True))
        self.assertNotIn(str(fm.DEFAULT_WINDOWS_FOREGROUND_APP), json.dumps(report, sort_keys=True))

        # Default constructor builds without launching anything; close is safe.
        default_manager = fm.build_fast_monitor()
        self.assertEqual(android_factory.calls[-1][0][:2], ["adb", "-d"])
        self.assertEqual(
            default_manager.guards["windows"].consumer.args[1:],
            ["--samples", "2000", "--interval-ms", "50"],
        )
        self.assertFalse(default_manager.started)
        default_manager.close()
        self.assertTrue(default_manager.closed)

    def test_build_fast_monitor_validates_configuration(self):
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.build_fast_monitor(android_serial="emulator-5554")
        self.assertEqual(caught.exception.code, "android_usb_serial_invalid")
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.build_fast_monitor(policy=object())
        self.assertEqual(caught.exception.code, "policy_invalid")
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.build_fast_monitor(windows_samples=0)
        self.assertEqual(caught.exception.code, "samples_invalid")
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.build_fast_monitor(windows_foreground_pid=4242)
        self.assertEqual(caught.exception.code, "windows_foreground_selection_incomplete")
        with self.assertRaises(fm.FastMonitorError) as caught:
            fm.build_fast_monitor(
                windows_foreground_pid=4242,
                windows_foreground_app_path=r"C:\fake\FastShare.exe",
            )
        self.assertEqual(caught.exception.code, "windows_foreground_app_path_invalid")


# ---------------------------------------------------------------------------
# Static surface audit and cross-source vocabulary alignment
# ---------------------------------------------------------------------------


class TestStaticAuditAndCrossSource(OfflineTestBase):
    def test_no_cli_transfer_activation_or_lease_issuance_surface(self):
        source = TOOL_PATH.read_text(encoding="utf-8")
        self.assertNotIn('if __name__ == "__main__"', source)
        self.assertNotIn("if __name__ == '__main__'", source)
        self.assertNotIn("subprocess.run", source)
        self.assertNotIn("os.system", source)
        self.assertNotIn("shell=True", source)
        tree = ast.parse(source)
        forbidden_imports = {"argparse", "getopt", "click", "typer"}
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = (
                    [alias.name for alias in node.names]
                    if isinstance(node, ast.Import)
                    else [node.module or ""]
                )
                for name in names:
                    self.assertNotIn(name.split(".")[0], forbidden_imports)
            if isinstance(node, ast.Call):
                for keyword in node.keywords:
                    if keyword.arg == "shell":
                        self.assertNotEqual(getattr(keyword.value, "value", None), True)
                if isinstance(node.func, ast.Attribute):
                    self.assertNotIn(node.func.attr, {"system", "Popen", "run"})
                if isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"system", "Popen", "run", "eval", "exec"})
            if isinstance(node, ast.If):
                test = node.test
                if isinstance(test, ast.Compare) and isinstance(test.left, ast.Name):
                    self.assertNotEqual(test.left.id, "__name__")
        # Importing the module executes only definitions/constants, never a CLI.
        for node in tree.body:
            self.assertIsInstance(node, (
                ast.Expr, ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign,
                ast.ClassDef, ast.FunctionDef,
            ))
        # No exported activation/transfer/lease/CLI API.
        for name in fm.__all__:
            self.assertTrue(hasattr(fm, name), name)
            lowered = name.lower()
            for forbidden in ("activate", "transfer", "lease", "issue", "payload", "cli", "main"):
                self.assertNotIn(forbidden, lowered, name)
        self.assertFalse(hasattr(fm, "main"))
        # Limitations are documented in the module contract.
        doc = " ".join((fm.__doc__ or "").lower().split())
        self.assertIn("remaining limits", doc)
        self.assertIn("limitation", doc)
        self.assertIn("no cli", doc)
        self.assertIn("blind timer", doc)

    def test_cross_source_reason_and_check_vocabularies(self):
        self.assertTrue(JAVA_MONITOR_ENGINE.is_file(), JAVA_MONITOR_ENGINE)
        self.assertTrue(WINDOWS_PASSIVE_MODELS.is_file(), WINDOWS_PASSIVE_MODELS)
        java = JAVA_MONITOR_ENGINE.read_text(encoding="utf-8")
        java_reasons = re.findall(
            r'static final String REASON_[A-Z0-9_]+ = "([^"]+)";', java,
        )
        self.assertEqual(tuple(java_reasons), fm.ANDROID_SAMPLE_REASON_CODES)
        build_json = java[java.index("static String buildJson"):]
        java_keys = re.findall(r'j\.put\("([^"]+)"', build_json)
        self.assertEqual(set(java_keys), set(fm.SAMPLE_KEYS))
        java_check_keys = re.findall(
            r'putNullableBool\(checksJson, "([^"]+)"', build_json,
        )
        # Android lab monitor always publishes the active check instead of UI
        # foreground visibility.
        self.assertEqual(set(java_check_keys), set(fm.ACTIVE_ANDROID_CHECK_KEYS))
        self.assertEqual(len(java_check_keys), len(fm.ACTIVE_ANDROID_CHECK_KEYS))

        cs = WINDOWS_PASSIVE_MODELS.read_text(encoding="utf-8")
        reason_block = cs[
            cs.index("public static class PassiveReasonCodes"):
            cs.index("public static class PassiveSampleEvaluator")
        ]
        cs_reasons = re.findall(
            r'public const string \w+ = "([^"]+)";', reason_block,
        )
        self.assertEqual(tuple(cs_reasons), fm.WINDOWS_SAMPLE_REASON_CODES)
        self.assertEqual(tuple(cs_reasons), fm.SAMPLE_REASON_CODES)
        passive_json = cs[cs.index("public static class PassiveJson"):]
        cs_fields = re.findall(r'sb\.Append\("(?:,)?\\"([a-z_]+)\\":', passive_json)
        self.assertIn("version", cs_fields)
        self.assertIn("checks", cs_fields)
        schema_fields = set(cs_fields[:8])
        self.assertEqual(schema_fields, set(fm.SAMPLE_KEYS))
        cs_check_fields = set(cs_fields[8:])
        self.assertEqual(
            cs_check_fields,
            set(fm.WINDOWS_CHECK_KEYS) | set(fm.ACTIVE_WINDOWS_CHECK_KEYS),
        )
        self.assertIn("active", cs_check_fields)
        self.assertIn("foreground", cs_check_fields)


if __name__ == "__main__":
    unittest.main(verbosity=2)
