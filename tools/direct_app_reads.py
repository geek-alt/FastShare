"""Optional AppStreams: PreservationStreams without the expensive app dumps.

The direct-lab Android app publishes one compact private JSON snapshot named
platform.json about every 100 ms.  Version 1 includes explicit service
activity ("active") alongside real UI visibility ("foreground") diagnostics.  AppStreams keeps the existing synchronized
USB shell streams for connectivity, Wi-Fi status, routes, per-UID routes, TCP
sessions and mobile counters, and replaces the package/window/location/thermal
shell reads with one persistent run-as shell loop that reads platform.json
using shell builtins only.

No command or path comes from sample data or callers.  Wrong UID/package,
malformed JSON, a regressing sequence, an over-100 ms collection, an older
than 250 ms frame, a future frame, or a duplicate that does not advance within
the existing 100 ms collection limit fails closed and closes the reader.
"""
from __future__ import annotations

import json
import shlex
import subprocess
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor, wait

from direct_android_transport import ANDROID_PACKAGE, validate_usb_serial
from direct_fast_monitor import (
    DEFAULT_CLOCK_UNCERTAINTY_MS,
    DEFAULT_TRANSPORT_LAG_ALLOWANCE_MS,
)
from direct_parallel_reads import PreservationStreams, validate_lab_uid

ANDROID_PLATFORM_REL = "files/direct-bridge/platform.json"
MAX_PLATFORM_COLLECTION_MS = 100
MAX_PLATFORM_AGE_MS = 250
PLATFORM_POLL_INTERVAL_S = 0.004
_HOST_COLLECTION_LIMIT_S = 0.1
_DUPLICATE_WAIT_MARGIN_S = 0.002
_MAX_PLATFORM_JSON_CHARS = 65536
_DROPPED_READS = ("package", "window", "location", "thermal")
_PLATFORM_FIELD_ORDER = (
    "version", "uid", "seq", "start_ms", "end_ms", "nearby", "local_network",
    "precise", "location", "location_mode", "foreground", "active", "thermal",
)
PLATFORM_KEYS = frozenset(_PLATFORM_FIELD_ORDER)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def android_platform_script():
    """Fixed run-as loop: shell builtins read the private platform.json only."""
    return ("while IFS= read -r trigger; do v=\"\"; "
            "IFS= read -r v < " + ANDROID_PLATFORM_REL + "; "
            "printf \"%s\\n\" \"$v\"; done")


def android_platform_args(adb_path, serial):
    """USB-only persistent run-as argv for the private platform snapshot."""
    if not isinstance(adb_path, str) or not adb_path.strip() or "\x00" in adb_path:
        raise ValueError("android_adb_path_invalid")
    validate_usb_serial(serial)
    return [
        adb_path, "-d", "-s", serial, "shell", "run-as", ANDROID_PACKAGE,
        "sh", "-c", shlex.quote(android_platform_script()),
    ]


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("platform_json_duplicate_key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("platform_json_invalid")


def parse_platform_json(text, expected_uid):
    """Validate the exact platform.json schema and bound UID; no defaults."""
    expected = validate_lab_uid(expected_uid)
    if not isinstance(text, str) or not text or len(text) > _MAX_PLATFORM_JSON_CHARS:
        raise ValueError("platform_json_invalid")
    try:
        value = json.loads(text, object_pairs_hook=_unique_object,
                           parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ValueError("platform_json_invalid") from None
    if type(value) is not dict or set(value) != PLATFORM_KEYS:
        raise ValueError("platform_schema_invalid")
    if not _is_int(value["version"]) or value["version"] != 1:
        raise ValueError("platform_version_invalid")
    uid = value["uid"]
    if not _is_int(uid):
        raise ValueError("platform_uid_invalid")
    try:
        platform_uid = validate_lab_uid(uid)
    except ValueError:
        raise ValueError("platform_uid_invalid") from None
    if platform_uid != expected:
        raise ValueError("platform_uid_mismatch")
    seq = value["seq"]
    if not _is_int(seq) or seq <= 0:
        raise ValueError("platform_seq_invalid")
    start_ms, end_ms = value["start_ms"], value["end_ms"]
    if (not _is_int(start_ms) or not _is_int(end_ms)
            or start_ms < 0 or end_ms < start_ms):
        raise ValueError("platform_time_invalid")
    if end_ms - start_ms > MAX_PLATFORM_COLLECTION_MS:
        raise ValueError("platform_collection_too_slow")
    for key in ("nearby", "local_network", "precise", "location", "foreground", "active"):
        if type(value[key]) is not bool:
            raise ValueError("platform_boolean_invalid")
    location_mode = value["location_mode"]
    if not _is_int(location_mode) or not (1 <= location_mode <= 3):
        raise ValueError("platform_location_mode_invalid")
    if value["location"] is not True:
        raise ValueError("platform_location_disabled")
    if not _is_int(value["thermal"]):
        raise ValueError("platform_thermal_invalid")
    return {key: value[key] for key in _PLATFORM_FIELD_ORDER}


def validate_platform_time(sample, *, offset_ms, now_ms, uncertainty_ms=DEFAULT_CLOCK_UNCERTAINTY_MS,
                           transport_lag_allowance_ms=DEFAULT_TRANSPORT_LAG_ALLOWANCE_MS):
    """Return conservative host start seconds for a fresh platform frame.

    offset_ms is the calibrated host-minus-device guard clock offset.  Clock
    uncertainty and transport-lag allowances are subtracted from the point
    estimate so age can only be over-estimated, never under-estimated.
    """
    if not isinstance(sample, Mapping):
        raise ValueError("platform_sample_invalid")
    if not _is_int(offset_ms) or not _is_int(now_ms):
        raise ValueError("platform_clock_invalid")
    if (not _is_int(uncertainty_ms) or uncertainty_ms < 0
            or not _is_int(transport_lag_allowance_ms) or transport_lag_allowance_ms < 0):
        raise ValueError("platform_clock_invalid")
    start_ms, end_ms = sample.get("start_ms"), sample.get("end_ms")
    if (not _is_int(start_ms) or not _is_int(end_ms)
            or start_ms < 0 or end_ms < start_ms):
        raise ValueError("platform_time_invalid")
    if end_ms - start_ms > MAX_PLATFORM_COLLECTION_MS:
        raise ValueError("platform_collection_too_slow")
    allowance_ms = uncertainty_ms + transport_lag_allowance_ms
    start_raw_host_ms = start_ms + offset_ms
    end_raw_host_ms = end_ms + offset_ms
    if (start_raw_host_ms - now_ms > allowance_ms
            or end_raw_host_ms - now_ms > allowance_ms):
        raise ValueError("platform_time_future")
    start_host_ms = start_raw_host_ms - allowance_ms
    age_ms = now_ms - start_host_ms
    if age_ms < 0:
        raise ValueError("platform_time_future")
    if age_ms >= MAX_PLATFORM_AGE_MS:
        raise ValueError("platform_stale")
    return start_host_ms / 1000.0


class AppStreams(PreservationStreams):
    """PreservationStreams with private app-published platform evidence."""

    def __init__(self, adb_path, serial, policy):
        if policy is None:
            raise ValueError("app_policy_required")
        validate_lab_uid(getattr(policy, "uid", None))
        guard = getattr(policy, "guard", None)
        if not _is_int(getattr(guard, "_clock_offset_ms", None)):
            raise ValueError("app_clock_uncalibrated")
        super().__init__(adb_path, serial, policy=policy)
        self.policy = policy
        for name in _DROPPED_READS:
            self.reads.pop(name, None)
        previous_pool = self.pool
        self.pool = ThreadPoolExecutor(max_workers=len(self.reads))
        previous_pool.shutdown(wait=False)
        self.platform_args = android_platform_args(adb_path, serial)
        self._platform_pool = ThreadPoolExecutor(max_workers=1,
                                                 thread_name_prefix="direct-app-platform")
        self.platform = None
        self._last_platform_seq = None
        self._last_platform_start_ms = None
        self._last_platform_frame = None

    def _verify_app_package(self):
        shell = self.prefix[:-1]
        try:
            uid = subprocess.check_output(
                shell + ["run-as", ANDROID_PACKAGE, "id", "-u"],
                timeout=3, text=True, stderr=subprocess.DEVNULL).strip()
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("android_app_unavailable") from None
        if uid != self.uid:
            raise RuntimeError("android_app_uid_mismatch")
        try:
            package = subprocess.check_output(
                shell + ["cmd", "package", "list", "packages", "--user", "0", "-U",
                         ANDROID_PACKAGE],
                timeout=3, text=True, stderr=subprocess.DEVNULL).strip()
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("android_app_unavailable") from None
        if package != f"package:{ANDROID_PACKAGE} uid:{self.uid}":
            raise RuntimeError("android_app_package_mismatch")

    def __enter__(self):
        if self.closed:
            raise RuntimeError("android_reader_closed")
        try:
            super().__enter__()
            self._verify_app_package()
            self.platform = subprocess.Popen(
                self.platform_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="strict",
                bufsize=1)
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        platform = getattr(self, "platform", None)
        if platform is not None:
            self.platform = None
            try:
                if platform.poll() is None:
                    platform.terminate()
            except Exception:
                pass
            try:
                platform.wait(timeout=.3)
            except subprocess.TimeoutExpired:
                try:
                    platform.kill()
                except Exception:
                    pass
                try:
                    platform.wait(timeout=.3)
                except Exception:
                    pass
            except Exception:
                pass
            for name in ("stdin", "stdout"):
                try:
                    getattr(platform, name).close()
                except Exception:
                    pass
        platform_pool = getattr(self, "_platform_pool", None)
        if platform_pool is not None:
            self._platform_pool = None
            try:
                platform_pool.shutdown(wait=True, cancel_futures=True)
            except Exception:
                pass
        super().close()

    def _platform_send(self):
        process = self.platform
        if process is None or process.poll() is not None:
            raise RuntimeError("android_platform_unavailable")
        try:
            process.stdin.write("\n")
            process.stdin.flush()
        except (OSError, ValueError):
            raise RuntimeError("android_platform_unavailable") from None

    def _platform_read(self, deadline):
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            raise TimeoutError("android_platform_timeout")
        process = self.platform
        if process is None:
            raise RuntimeError("android_platform_unavailable")
        future = self._platform_pool.submit(process.stdout.readline)
        done, _ = wait([future], timeout=remaining)
        if not done:
            raise TimeoutError("android_platform_timeout")
        try:
            line = future.result()
        except Exception:
            raise RuntimeError("android_platform_unavailable") from None
        if not isinstance(line, str) or line == "":
            raise RuntimeError("android_platform_unavailable")
        return line.rstrip("\r\n")

    def _platform_clock(self):
        guard = getattr(self.policy, "guard", None)
        offset_ms = getattr(guard, "_clock_offset_ms", None)
        if not _is_int(offset_ms):
            raise RuntimeError("android_platform_clock_uncalibrated")
        guard_policy = getattr(guard, "policy", None)
        uncertainty_ms = getattr(guard_policy, "clock_uncertainty_ms",
                                 DEFAULT_CLOCK_UNCERTAINTY_MS)
        lag_ms = getattr(guard_policy, "transport_lag_allowance_ms",
                         DEFAULT_TRANSPORT_LAG_ALLOWANCE_MS)
        if (not _is_int(uncertainty_ms) or uncertainty_ms < 0
                or not _is_int(lag_ms) or lag_ms < 0):
            raise RuntimeError("android_platform_clock_invalid")
        return offset_ms, uncertainty_ms, lag_ms

    def _receive_platform(self, wait_deadline):
        while True:
            line = self._platform_read(wait_deadline)
            try:
                raw = parse_platform_json(line, self.uid)
            except ValueError as exc:
                raise RuntimeError("android_" + str(exc)) from None
            seq = raw["seq"]
            if self._last_platform_seq is not None:
                if seq < self._last_platform_seq:
                    raise RuntimeError("android_platform_seq_regression")
                if seq == self._last_platform_seq:
                    if raw != self._last_platform_frame:
                        raise RuntimeError("android_platform_seq_mismatch")
                    remaining = wait_deadline - time.perf_counter()
                    if remaining <= 0:
                        raise RuntimeError("android_platform_duplicate_timeout")
                    time.sleep(min(PLATFORM_POLL_INTERVAL_S, remaining))
                    if time.perf_counter() >= wait_deadline:
                        raise RuntimeError("android_platform_duplicate_timeout")
                    self._platform_send()
                    continue
                if (self._last_platform_start_ms is not None
                        and raw["start_ms"] <= self._last_platform_start_ms):
                    raise RuntimeError("android_platform_time_regression")
            offset_ms, uncertainty_ms, lag_ms = self._platform_clock()
            now_ms = int(time.monotonic() * 1000.0)
            try:
                start_host = validate_platform_time(
                    raw, offset_ms=offset_ms, now_ms=now_ms,
                    uncertainty_ms=uncertainty_ms,
                    transport_lag_allowance_ms=lag_ms)
            except ValueError as exc:
                raise RuntimeError("android_" + str(exc)) from None
            result = dict(raw)
            result["start_host"] = start_host
            return result, raw

    def read_idle_tcp(self):
        """Use only the existing TCP stream during pre-qualification warm-up."""
        with self.lock:
            if self.closed:
                raise RuntimeError("android_reader_closed")
            try:
                begin = time.perf_counter()
                stream = self.streams["tcp_ss"]
                stream.stdin.write("\n")
                stream.stdin.flush()
                start, end, text = self.pool.submit(self._read, stream).result(timeout=.1)
                if start <= self.last or end-start > .100001 or time.perf_counter()-begin > .1:
                    raise RuntimeError("android_collection_too_slow")
                self.last = start
                return text
            except BaseException:
                self.close()
                raise

    def __call__(self):
        with self.lock:
            if self.closed:
                raise RuntimeError("android_reader_closed")
            if self.platform is None:
                raise RuntimeError("android_platform_unavailable")
            try:
                begin = time.perf_counter()
                hard_deadline = begin + _HOST_COLLECTION_LIMIT_S
                wait_deadline = hard_deadline - _DUPLICATE_WAIT_MARGIN_S
                for stream in self.streams.values():
                    stream.stdin.write("\n")
                    stream.stdin.flush()
                self._platform_send()
                # Let duplicate platform frames advance while the six shell
                # streams drain. All reads share the original host deadline.
                jobs = {k: self.pool.submit(self._read, p) for k, p in self.streams.items()}
                platform, raw = self._receive_platform(wait_deadline)
                remaining = hard_deadline - time.perf_counter()
                if remaining <= 0 or wait(jobs.values(), timeout=remaining).not_done:
                    raise TimeoutError("android_stream_timeout")
                frame = {k: job.result() for k, job in jobs.items()}
                if set(frame) != set(self.reads):
                    raise RuntimeError("android_stream_unavailable")
                start = min(v[0] for v in frame.values())
                end = max(v[1] for v in frame.values())
                if start <= self.last or end - start > .100001:
                    raise RuntimeError("android_collection_too_slow")
                if time.monotonic() - platform["start_host"] >= MAX_PLATFORM_AGE_MS / 1000:
                    raise RuntimeError("android_platform_stale")
                if time.perf_counter() - begin > _HOST_COLLECTION_LIMIT_S:
                    raise RuntimeError("android_collection_too_slow")
                self.last = start
                self._last_platform_seq = raw["seq"]
                self._last_platform_start_ms = raw["start_ms"]
                self._last_platform_frame = raw
                data = {key: value[2] for key, value in frame.items()}
                data["net_dev_1"], data["net_dev_2"] = data.pop("mobile").split("\n@second\n")
                data["_platform"] = platform
                return data
            except BaseException:
                self.close()
                raise
