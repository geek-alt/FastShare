#!/usr/bin/env python3
"""Read-only offline qualification for a live fast monitor and preservation provider.

Usage
-----
    import direct_qualification

    report = direct_qualification.assess(manager, provider)
    if not report["ok"]:
        print(report["failures"], report["counts"])

The caller supplies an already started, calibrated FastMonitorManager and an
already started, warmed PreservationLiveProvider.  assess() contains no CLI,
starts no process, opens no socket, issues no lease and never requests or
mints authorization.  It only reads current guard samples/reports and consumes
100 distinct "during" observations from the provider.

Qualification requires all of the following, performed as one consecutive
100-pair run with a hard deadline:
  * both guards advance their sequence for every pair;
  * a pair is captured before each provider observation and must still be
    younger than 500 ms when the provider returns; the latest native pair is
    re-read at provider return (and must remain monotonic, distinct and
    verifiable with its original collection timestamp) to provide the
    contemporaneous pair age;
  * pair ages (host monotonic time minus the oldest collected sample start)
    have nearest-rank p99 <= 250 ms and every age < 500 ms;
  * each guard report's maximum accepted collection time is <= 100 ms;
  * 100 distinct provider observations, each fresh with age < 500 ms, with a
    strictly advancing android_frame.seq;
  * monitor and guard reports explicitly require active mode, and every
    observation carries explicit paired activity evidence (both platforms
    active) rather than legacy UI foreground evidence;
  * watchdog _preservation_checks(obs, baseline, None, max_thermal) passes
    for every observation.  The first observation establishes the baseline via
    _extract_baseline without requiring an authorization id or lease;
  * Wi-Fi validation is true on both platforms and Location is on for both
    platforms.

Failures are fixed, redacted codes only.  No raw observation, identifiers,
sequence values, authorization ids, exception messages or paths are returned.
Any invalid, stale, repeated, unauthorized-looking or failed sample ends the
run immediately; the overall run is time bounded.
"""
from __future__ import annotations

import math
import re
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from direct_live_collector import PROBE_FAILURES
import direct_watchdog as _watchdog
from direct_fast_monitor import (
    MAX_COLLECTION_MS,
    MAX_SAMPLE_AGE_MS,
    TARGET_COMBINED_P99_MS,
    percentile_nearest_rank,
)

__all__ = [
    "MAX_THERMAL_LEVEL",
    "MODULE_VERSION",
    "PAIR_LIMIT",
    "P99_AGE_LIMIT_MS",
    "PROVIDER_CALL_TIMEOUT_S",
    "POLL_INTERVAL_S",
    "QUALIFICATION_TIMEOUT_S",
    "REQUIRED_PAIRS",
    "assess",
]

MODULE_VERSION = "direct-qualification/1"
REQUIRED_PAIRS = 100
PAIR_LIMIT = REQUIRED_PAIRS
P99_AGE_LIMIT_MS = TARGET_COMBINED_P99_MS       # <= 250 ms
MAX_PROVIDER_AGE_MS = MAX_SAMPLE_AGE_MS         # strictly < 500 ms
MAX_PAIR_AGE_MS = MAX_SAMPLE_AGE_MS             # strictly < 500 ms
QUALIFICATION_TIMEOUT_S = 30.0
PROVIDER_CALL_TIMEOUT_S = 0.60
POLL_INTERVAL_S = 0.005
MAX_THERMAL_LEVEL = _watchdog.WatchdogPolicy().max_thermal_level

_SAFE_TOKEN = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_SAFE_FAILURE = re.compile(r"^[a-z][a-z0-9_]*(?::[a-z][a-z0-9_]*){0,4}$")
_MISSING = object()
_ERROR = object()


def _safe_token(value: Any, default: str = "unknown") -> str:
    if isinstance(value, str) and _SAFE_TOKEN.fullmatch(value):
        return value
    return default


def _safe_failure_code(value: Any, default: str = "failure") -> str:
    if isinstance(value, str) and len(value) <= 128 and _SAFE_FAILURE.fullmatch(value):
        return value
    return default


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_number(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(float(value))


def _read_attr(obj: Any, name: str) -> Any:
    try:
        return getattr(obj, name, _MISSING)
    except Exception:
        return _ERROR


def _nearest_rank(values: list[float], percentile: int) -> float | None:
    if not values:
        return None
    return float(percentile_nearest_rank(values, percentile))


def _build_report(
    ok: bool,
    failures: list[str],
    counts: dict[str, int],
    ages: list[float],
    collection_ms: Mapping[str, float | None],
) -> dict[str, Any]:
    counts = dict(counts)
    counts["pairs"] = len(ages)
    counts["guard_pairs"] = len(ages)
    counts["reconciled"] = len(ages)
    counts["android_pairs"] = len(ages)
    counts["windows_pairs"] = len(ages)
    counts["failures"] = len(failures)

    p99 = _nearest_rank(ages, 99)
    max_age = max(ages) if ages else None
    p99_out = None if p99 is None else round(p99, 3)
    max_out = None if max_age is None else round(float(max_age), 3)
    if (max_out is not None and max_age is not None
            and max_out >= MAX_PAIR_AGE_MS and float(max_age) < MAX_PAIR_AGE_MS):
        # Never let display rounding turn a valid <500 ms age into 500 ms,
        # which direct_lab_trial's strict report predicate rejects.
        max_out = math.floor(float(max_age) * 1000.0) / 1000.0

    android_collection = collection_ms.get("android")
    windows_collection = collection_ms.get("windows")
    present_collections = [value for value in (android_collection, windows_collection)
                           if isinstance(value, (int, float))]
    max_collection = max(present_collections) if present_collections else None

    failure = failures[0] if failures else None
    qualified = bool(ok and not failures and len(ages) == REQUIRED_PAIRS)
    return {
        "schema": MODULE_VERSION,
        "ok": qualified,
        "qualified": qualified,
        "failure": failure,
        "failure_reason": failure,
        "failures": list(failures),
        "pairs": len(ages),
        "provider_observations": int(counts["provider_observations"]),
        "p99_ms": p99_out,
        "max_ms": max_out,
        "max_collection_ms": max_collection,
        "collection_ms": {
            "android": android_collection,
            "windows": windows_collection,
        },
        "counts": counts,
        "timings": {
            "pair_age_ms": {"p99": p99_out, "max": max_out},
            "collection_ms": {
                "android": android_collection,
                "windows": windows_collection,
            },
        },
        "limits": {
            "pairs": REQUIRED_PAIRS,
            "pair_age_p99_ms": P99_AGE_LIMIT_MS,
            "pair_age_max_ms_exclusive": MAX_PAIR_AGE_MS,
            "collection_max_ms": MAX_COLLECTION_MS,
            "provider_age_max_ms_exclusive": MAX_PROVIDER_AGE_MS,
        },
    }


def _check_monitor_state(manager: Any, guards: Mapping[str, Any]) -> str | None:
    active_mode = _read_attr(manager, "active_mode")
    if active_mode is _ERROR:
        return "manager_invalid"
    if active_mode is not True:
        return "monitor_not_active"
    closed = _read_attr(manager, "closed")
    if closed is not _MISSING:
        if closed is True:
            return "manager_closed"
        if closed is not False:
            return "manager_invalid"
    started = _read_attr(manager, "started")
    if started is not _MISSING and started is not True:
        return "manager_not_started"
    failure = _read_attr(manager, "failure_reason")
    if failure is _ERROR:
        return "manager_invalid"
    if failure is not _MISSING and failure is not None:
        return "manager_failed"
    healthy = _read_attr(manager, "healthy")
    if healthy is _ERROR:
        return "manager_invalid"
    if healthy is not _MISSING and healthy is not True:
        return "manager_unhealthy"
    ready = _read_attr(manager, "ready")
    if ready is _ERROR:
        return "manager_invalid"
    if ready is not _MISSING and ready is not True:
        return "manager_not_ready"

    for name in ("android", "windows"):
        guard = guards[name]
        guard_active = _read_attr(guard, "active_mode")
        if guard_active is _ERROR:
            return "guard_invalid:" + name
        if guard_active is not True:
            return "guard_not_active:" + name
        closed = _read_attr(guard, "closed")
        if closed is True:
            return "guard_closed:" + name
        started = _read_attr(guard, "started")
        if started is not _MISSING and started is not True:
            return "guard_not_started:" + name
        failure = _read_attr(guard, "failure_reason")
        if failure is _ERROR:
            return "guard_invalid:" + name
        if failure is not _MISSING and failure is not None:
            return "guard_failed:" + name
        healthy = _read_attr(guard, "healthy")
        if healthy is _ERROR:
            return "guard_invalid:" + name
        if healthy is not _MISSING and healthy is not True:
            return "guard_unhealthy:" + name
        ready = _read_attr(guard, "ready")
        if ready is _ERROR:
            return "guard_invalid:" + name
        if ready is not _MISSING and ready is not True:
            return "guard_not_ready:" + name
    return None


def _check_provider_state(provider: Any) -> str | None:
    if not callable(provider):
        return "provider_invalid"
    started = _read_attr(provider, "started")
    if started is _ERROR:
        return "provider_invalid"
    if started is not _MISSING and started is not True:
        return "provider_not_started"
    closed = _read_attr(provider, "closed")
    if closed is _ERROR:
        return "provider_invalid"
    if closed is True:
        return "provider_closed"
    if closed is not _MISSING and closed is not False:
        return "provider_invalid"

    report_fn = _read_attr(provider, "report")
    if report_fn is _ERROR:
        return "provider_invalid"
    if report_fn is _MISSING or not callable(report_fn):
        return None
    try:
        report = report_fn()
    except Exception:
        return "provider_invalid"
    if not isinstance(report, Mapping):
        return "provider_invalid"
    if report.get("closed") is True:
        return "provider_closed"
    if "started" in report and report.get("started") is not True:
        return "provider_not_started"

    tcp = report.get("tcp_controls")
    if isinstance(tcp, Mapping) and tcp.get("status") != "frozen":
        return "provider_not_warmed"
    elapsed = report.get("warmup_elapsed_ms")
    required = report.get("min_warmup_s")
    if _is_int(elapsed) and _is_number(required):
        if float(elapsed) + 1e-9 < float(required) * 1000.0:
            return "provider_not_warmed"
    return None


def _guard_collection_max(
    guard: Any, manager: Any, endpoint: str
) -> tuple[str | None, str | None, float | None]:
    report: Any = _MISSING
    report_fn = _read_attr(guard, "report")
    if report_fn is _ERROR:
        return "guard_report_invalid", "invalid_samples", None
    if report_fn is not _MISSING and callable(report_fn):
        try:
            report = report_fn()
        except Exception:
            return "guard_report_invalid", "invalid_samples", None
        if not isinstance(report, Mapping):
            return "guard_report_invalid", "invalid_samples", None
        if report.get("closed") is True:
            return "guard_closed:" + endpoint, None, None
        if "started" in report and report.get("started") is not True:
            return "guard_not_started:" + endpoint, None, None
        if report.get("faulted") is True or report.get("failure_reason") is not None:
            return "guard_failed:" + endpoint, None, None
        if report.get("healthy") is False or report.get("ready") is False:
            return "guard_unhealthy:" + endpoint, None, None
        if "clock_offset_ms" in report and report.get("clock_offset_ms") is None:
            return "monitor_not_calibrated:" + endpoint, None, None

    value: Any = _MISSING
    if isinstance(report, Mapping):
        latency = report.get("latency")
        collection = latency.get("collection_ms") if isinstance(latency, Mapping) else None
        if isinstance(collection, Mapping) and "max" in collection:
            value = collection.get("max")

    if value is _MISSING:
        manager_report_fn = _read_attr(manager, "report")
        if manager_report_fn is _ERROR:
            return "guard_report_invalid", "invalid_samples", None
        if manager_report_fn is not _MISSING and callable(manager_report_fn):
            try:
                manager_report = manager_report_fn()
            except Exception:
                return "guard_report_invalid", "invalid_samples", None
            if isinstance(manager_report, Mapping):
                endpoints = manager_report.get("endpoints")
                endpoint_report = endpoints.get(endpoint) if isinstance(endpoints, Mapping) else None
                latency = endpoint_report.get("latency") if isinstance(endpoint_report, Mapping) else None
                collection = latency.get("collection_ms") if isinstance(latency, Mapping) else None
                if isinstance(collection, Mapping) and "max" in collection:
                    value = collection.get("max")

    if value is _MISSING:
        return "collection_unavailable:" + endpoint, "invalid_samples", None
    if not _is_number(value) or float(value) < 0:
        return "collection_invalid:" + endpoint, "invalid_samples", None
    maximum = float(value)
    if maximum > MAX_COLLECTION_MS:
        return "collection_too_slow:" + endpoint, "collection_exceeded", maximum
    return None, None, maximum


def _validate_wifi_and_location(obs: Mapping[str, Any]) -> tuple[str | None, str | None]:
    wifi = obs.get("wifi_validation")
    if not isinstance(wifi, Mapping):
        return "wifi_validation_unavailable", "wifi_validation_failures"
    if wifi.get("status") != "observed":
        return "wifi_validation_unavailable", "wifi_validation_failures"
    android_wifi = wifi.get("android")
    windows_wifi = wifi.get("windows")
    if type(android_wifi) is not bool or type(windows_wifi) is not bool:
        if android_wifi is None or windows_wifi is None:
            return "wifi_validation_unavailable", "wifi_validation_failures"
        return "wifi_validation_invalid", "wifi_validation_failures"
    if android_wifi is not True or windows_wifi is not True:
        return "wifi_not_validated", "wifi_validation_failures"

    location = obs.get("location")
    if not isinstance(location, Mapping) or location.get("status") != "observed":
        return "location_off_or_unknown", "location_failures"
    android_location = location.get("android")
    windows_location = location.get("windows")
    if not isinstance(android_location, Mapping) or not isinstance(windows_location, Mapping):
        return "location_off_or_unknown", "location_failures"
    android_mode = android_location.get("mode")
    if (android_location.get("status") != "ok"
            or type(android_mode) is not int
            or android_mode not in (1, 2, 3)):
        return "location_off_or_unknown", "location_failures"
    if windows_location.get("status") != "ok" or windows_location.get("mode") != "on":
        return "location_off_or_unknown", "location_failures"
    return None, None


def _validate_provider_observation(
    obs: Any,
    baseline: Mapping[str, Any] | None,
    previous_frame_seq: int | None,
) -> tuple[str | None, str | None]:
    if not isinstance(obs, Mapping):
        return "observation_invalid", "invalid_samples"
    if obs.get("fresh") is not True:
        return "observation_not_fresh", "invalid_samples"
    age = obs.get("age_ms")
    if not _is_int(age) or age < 0:
        return "observation_age_invalid", "invalid_samples"
    if age >= MAX_PROVIDER_AGE_MS:
        return "observation_stale", "stale_samples"

    frame = obs.get("android_frame")
    if not isinstance(frame, Mapping):
        return "android_frame_invalid", "invalid_samples"
    seq = frame.get("seq")
    if not _is_int(seq) or seq <= 0:
        return "android_frame_seq_invalid", "invalid_samples"
    if previous_frame_seq is not None:
        if seq == previous_frame_seq:
            return "android_frame_duplicate", "duplicate_samples"
        if seq < previous_frame_seq:
            return "android_frame_seq_regression", "duplicate_samples"
    if "collection_ms" in frame:
        collection = frame.get("collection_ms")
        if not _is_int(collection) or collection < 0:
            return "android_frame_collection_invalid", "invalid_samples"
        if collection > MAX_COLLECTION_MS:
            return "collection_too_slow:provider", "collection_exceeded"

    code, kind = _validate_wifi_and_location(obs)
    if code is not None:
        return code, kind

    # Lab qualification requires explicit paired activity evidence. A legacy
    # foreground-only observation is never accepted as a fallback here.
    if "activity" not in obs:
        return "worker_unknown", "watchdog_failures"

    try:
        checks = _watchdog._preservation_checks(obs, baseline, None, MAX_THERMAL_LEVEL)
    except Exception:
        return "preservation_checks_invalid", "watchdog_failures"
    if not isinstance(checks, list) or not checks:
        return "preservation_checks_invalid", "watchdog_failures"
    for check in checks:
        if not isinstance(check, Mapping):
            return "preservation_checks_invalid", "watchdog_failures"
        if check.get("status") == "pass" and check.get("reason") is None:
            continue
        name = _safe_token(check.get("check"))
        raw_reason = check.get("reason")
        base = "unknown"
        if isinstance(raw_reason, str):
            base = _safe_token(raw_reason.split(":", 1)[0])
        if name == "internet" and base == "internet_unknown":
            # Use only the source paired with this failed observation. Never
            # consult a later callback or forward arbitrary exception text.
            detail = obs
            for key in ("sources", "callbacks", "liveness", "reason"):
                detail = detail.get(key) if isinstance(detail, Mapping) else None
            if type(detail) is str and detail in PROBE_FAILURES:
                base = detail
        return "preservation:" + name + ":" + base, "watchdog_failures"
    return None, None


def _extract_baseline_without_authorization(obs: Mapping[str, Any]) -> dict[str, Any] | None:
    # Try the watchdog extractor on the observation as-is first.  Its current
    # implementation also copies an authorization_id field, which does not
    # exist for an authorization-free observation; only in that KeyError case
    # supply an empty placeholder on a private shallow copy, then strip it.
    # Nothing is ever issued, required, read into the report or retained.
    try:
        try:
            baseline = _watchdog._extract_baseline(obs)
        except KeyError:
            view = dict(obs)
            view["authorization_id"] = ""
            baseline = _watchdog._extract_baseline(view)
        if not isinstance(baseline, Mapping):
            return None
        cleaned = dict(baseline)
        cleaned.pop("authorization_id", None)
        return cleaned
    except Exception:
        return None


def _read_guard_sample(
    guard: Any, name: str
) -> tuple[str | None, str | None, tuple[int, float, float] | None]:
    try:
        sample = guard.current_sample()
    except Exception:
        return "guard_sample_error:" + name, "invalid_samples", None
    if sample is None:
        return "sample_missing:" + name, "invalid_samples", None
    if not isinstance(sample, (tuple, list)) or len(sample) != 2:
        return "sample_invalid:" + name, "invalid_samples", None
    seq, start = sample
    if not _is_int(seq) or seq <= 0:
        return "seq_invalid:" + name, "invalid_samples", None
    if not _is_number(start) or float(start) < 0:
        return "sample_time_invalid:" + name, "invalid_samples", None
    start_f = float(start)
    now_read = time.monotonic()
    age_now = (now_read - start_f) * 1000.0
    if age_now < 0:
        return "sample_time_inconsistent:" + name, "invalid_samples", None
    if age_now >= MAX_PAIR_AGE_MS:
        return "sample_stale:" + name, "stale_samples", None
    return None, None, (seq, start_f, age_now)


def _bounded_provider_call(
    provider: Any, timeout_s: float
) -> tuple[str, Any]:
    result: dict[str, Any] = {}
    done = threading.Event()

    def target() -> None:
        try:
            result["value"] = provider("during")
        except BaseException:
            result["error"] = True
        finally:
            done.set()

    worker = threading.Thread(target=target, name="direct-qualification-provider", daemon=True)
    worker.start()
    if not done.wait(timeout_s):
        return "timeout", None
    if result.get("error"):
        return "error", None
    return "ok", result.get("value")


def assess(manager: Any, provider: Any, *, timeout_s: float | None = None) -> dict[str, Any]:
    """Assess 100 paired guard samples reconciled with 100 provider observations.

    The function is read-only with respect to the caller's already-started
    monitor and warmed provider.  It returns a redacted report (see module
    docstring); it never raises for malformed inputs and never starts, closes,
    calibrates, leases or authorizes anything.
    """
    if timeout_s is None:
        timeout = QUALIFICATION_TIMEOUT_S
    else:
        if not _is_number(timeout_s) or float(timeout_s) <= 0:
            return _build_report(False, ["timeout_invalid"], {
                "required_pairs": REQUIRED_PAIRS, "provider_calls": 0,
                "provider_observations": 0, "invalid_samples": 0,
                "stale_samples": 0, "duplicate_samples": 0,
                "collection_exceeded": 0, "watchdog_failures": 0,
                "wifi_validation_failures": 0, "location_failures": 0,
                "timeouts": 0, "poll_iterations": 0,
            }, [], {"android": None, "windows": None})
        timeout = float(timeout_s)

    counts: dict[str, int] = {
        "required_pairs": REQUIRED_PAIRS,
        "provider_calls": 0,
        "provider_observations": 0,
        "invalid_samples": 0,
        "stale_samples": 0,
        "duplicate_samples": 0,
        "collection_exceeded": 0,
        "watchdog_failures": 0,
        "wifi_validation_failures": 0,
        "location_failures": 0,
        "timeouts": 0,
        "poll_iterations": 0,
    }
    ages: list[float] = []
    collection_ms: dict[str, float | None] = {"android": None, "windows": None}
    failures: list[str] = []

    def fail(code: str, kind: str | None = None) -> dict[str, Any]:
        failures.append(_safe_failure_code(code))
        if kind is not None:
            counts[kind] = counts.get(kind, 0) + 1
        return _build_report(False, failures, counts, ages, collection_ms)

    try:
        guards = _read_attr(manager, "guards")
        if not isinstance(guards, Mapping) or not all(name in guards for name in ("android", "windows")):
            return fail("manager_invalid")
        code = _check_monitor_state(manager, guards)
        if code is not None:
            return fail(code)
        code = _check_provider_state(provider)
        if code is not None:
            return fail(code)

        deadline = time.monotonic() + timeout
        previous_seq = {"android": 0, "windows": 0}
        previous_poll: dict[str, tuple[int | None, float | None]] = {
            "android": (None, None),
            "windows": (None, None),
        }
        previous_frame_seq: int | None = None
        baseline: Mapping[str, Any] | None = None

        while len(ages) < REQUIRED_PAIRS:
            if time.monotonic() >= deadline:
                return fail("deadline_exceeded", "timeouts")
            code = _check_monitor_state(manager, guards)
            if code is not None:
                return fail(code)
            counts["poll_iterations"] += 1

            readings: dict[str, tuple[int, float, float]] = {}
            for name in ("android", "windows"):
                code, kind, reading = _read_guard_sample(guards[name], name)
                if code is not None:
                    return fail(code, kind)
                assert reading is not None
                seq, start_f, age_now = reading

                last_seq, last_start = previous_poll[name]
                if last_seq is not None:
                    if seq < last_seq:
                        return fail("seq_regression:" + name, "duplicate_samples")
                    if seq == last_seq and start_f != last_start:
                        return fail("seq_not_advancing:" + name, "duplicate_samples")
                if seq < previous_seq[name]:
                    return fail("seq_regression:" + name, "duplicate_samples")
                previous_poll[name] = (seq, start_f)
                readings[name] = (seq, start_f, age_now)

            if not all(readings[name][0] > previous_seq[name] for name in ("android", "windows")):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return fail("deadline_exceeded", "timeouts")
                time.sleep(min(POLL_INTERVAL_S, remaining))
                continue

            for name in ("android", "windows"):
                code, kind, maximum = _guard_collection_max(guards[name], manager, name)
                if maximum is not None:
                    collection_ms[name] = maximum if collection_ms[name] is None else max(
                        float(collection_ms[name]), maximum
                    )
                if code is not None:
                    return fail(code, kind)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return fail("deadline_exceeded", "timeouts")
            call_timeout = min(remaining, PROVIDER_CALL_TIMEOUT_S)
            counts["provider_calls"] += 1
            outcome, observation = _bounded_provider_call(provider, call_timeout)
            if outcome == "timeout":
                if call_timeout >= remaining - 1e-9:
                    return fail("deadline_exceeded", "timeouts")
                return fail("provider_timeout", "timeouts")
            if outcome == "error":
                return fail("provider_error", "invalid_samples")

            # The captured pair and the provider observation must be
            # contemporaneous.  First require the original pair to still be
            # within the absolute freshness lifetime at provider return.
            now_return = time.monotonic()
            initial_pair_age = max(
                (now_return - readings[name][1]) * 1000.0
                for name in ("android", "windows")
            )
            if initial_pair_age < 0:
                return fail("sample_time_inconsistent", "invalid_samples")
            if initial_pair_age >= MAX_PAIR_AGE_MS:
                return fail("sample_stale", "stale_samples")

            # The native guards may have produced newer samples while the
            # provider observation was blocking.  Re-read the latest pair at
            # provider return for contemporaneous evidence.  Updated samples
            # must remain distinct, monotonic and verifiable; their original
            # collection timestamps are never refreshed.  Any bad sample fails
            # closed rather than falling back to the earlier pair.
            state_code = _check_monitor_state(manager, guards)
            update_failure: tuple[str, str | None] | None = None
            if state_code is not None:
                update_failure = (state_code, None)
            latest: dict[str, tuple[int, float, float]] = {}
            if update_failure is None:
                for name in ("android", "windows"):
                    code, kind, reading = _read_guard_sample(guards[name], name)
                    if code is not None:
                        update_failure = (code, kind)
                        break
                    assert reading is not None
                    seq, start_f, _age_now = reading
                    initial_seq, initial_start, _initial_age = readings[name]
                    if seq < initial_seq:
                        update_failure = ("seq_regression:" + name, "duplicate_samples")
                        break
                    if seq == initial_seq:
                        if start_f != initial_start:
                            update_failure = ("seq_not_advancing:" + name, "duplicate_samples")
                            break
                    elif start_f < initial_start:
                        update_failure = ("sample_time_regressed:" + name, "invalid_samples")
                        break
                    latest[name] = reading
            now_evidence = time.monotonic()

            code, kind = _validate_provider_observation(
                observation, baseline, previous_frame_seq
            )
            if code is not None:
                return fail(code, kind)

            if update_failure is not None:
                code, kind = update_failure
                return fail(code, kind)

            if baseline is None:
                extracted = _extract_baseline_without_authorization(observation)
                if extracted is None:
                    return fail("baseline_invalid", "watchdog_failures")
                baseline = extracted

            for name in ("android", "windows"):
                code, kind, maximum = _guard_collection_max(guards[name], manager, name)
                if maximum is not None:
                    collection_ms[name] = maximum if collection_ms[name] is None else max(
                        float(collection_ms[name]), maximum
                    )
                if code is not None:
                    return fail(code, kind)

            if len(latest) != 2:
                return fail("sample_missing", "invalid_samples")
            pair_age = max(
                (now_evidence - latest[name][1]) * 1000.0
                for name in ("android", "windows")
            )
            if pair_age < 0:
                return fail("sample_time_inconsistent", "invalid_samples")
            if pair_age >= MAX_PAIR_AGE_MS:
                return fail("sample_stale", "stale_samples")

            counts["provider_observations"] += 1
            previous_frame_seq = observation["android_frame"]["seq"]
            for name in ("android", "windows"):
                previous_seq[name] = latest[name][0]
                previous_poll[name] = (latest[name][0], latest[name][1])
            ages.append(pair_age)

        if time.monotonic() >= deadline:
            return fail("deadline_exceeded", "timeouts")
        code = _check_monitor_state(manager, guards)
        if code is not None:
            return fail(code)
        for name in ("android", "windows"):
            code, kind, maximum = _guard_collection_max(guards[name], manager, name)
            if maximum is not None:
                collection_ms[name] = maximum if collection_ms[name] is None else max(
                    float(collection_ms[name]), maximum
                )
            if code is not None:
                return fail(code, kind)

        p99 = _nearest_rank(ages, 99)
        if p99 is None or p99 > P99_AGE_LIMIT_MS:
            return fail("p99_exceeded")
        if max(ages) >= MAX_PAIR_AGE_MS:
            return fail("sample_stale", "stale_samples")
        return _build_report(True, [], counts, ages, collection_ms)
    except Exception:
        return fail("internal_error")
