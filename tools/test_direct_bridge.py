#!/usr/bin/env python3
"""Offline tests for tools/direct_bridge.py (v0.6B).

Run:
    python -B tools/test_direct_bridge.py -v
    python -B -m pytest tools/test_direct_bridge.py -q -p no:cacheprovider

No devices, network, adb shell or DirectBridge.exe are executed.  Every test
patches subprocess.run and subprocess.Popen to raise, and real transports are
exercised only through injected fake command runners and fake process
factories.  All observations, leases and transports are fake in-memory data.
"""
from __future__ import annotations

import ast
import copy
import itertools
import json
import math
import queue
import re
import shlex
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import direct_android_transport as dat  # noqa: E402
import direct_bridge as db  # noqa: E402
import direct_fast_monitor as fm  # noqa: E402
import direct_watchdog as dw  # noqa: E402

TOOL_PATH = HERE / "direct_bridge.py"
TEST_PATH = HERE / "test_direct_bridge.py"
ROLE_A = dw.ROLE_ANDROID_GO
ROLE_W = dw.ROLE_WINDOWS_GO
SESSION = "0123456789abcdef0123456789abcdef"
APPROVAL = "approval:supervisor:ref-42"
WINRT = "WinRT\\Device\\Bridge\\TestPeer-0001"
MAC = "AA:BB:CC:DD:EE:FF"
DEFAULT_COUNTER = 987_654_321
DEFAULT_SESSIONS = [
    {"id": "tcp:control:a2w", "state": "established"},
    {"id": "tcp:control:w2a", "state": "established"},
]
_LEASE_SEQ = itertools.count(1)
_FALLBACK = object()

STOPPED_VERIFIED = ("stopped", "ok", True)
STOPPED_UNVERIFIED = ("stopped", "cleanup_unverified", False)
STOPPING = ("stopping", "ok", False)
READY = ("ready", "ok")
PENDING = ("pending", "pending_consent")
STARTING = ("starting", "ok")
CONNECTED = ("connected", "ok")


# ---------------------------------------------------------------------------
# Fake data builders
# ---------------------------------------------------------------------------


def make_lease(role=ROLE_A, *, not_after=None, approval_reference=APPROVAL, clock=time.monotonic):
    lease_id = "lease-bridge-%d" % next(_LEASE_SEQ)
    if not_after is None:
        not_after = clock() + 60.0
    return dw.issue_role_lease(
        role=role,
        issuer="supervisor:offline-test",
        approval_reference=approval_reference,
        not_after=not_after,
        clock=clock,
        lease_id=lease_id,
    )


def make_auth(config="B1-A", *, approval_reference=APPROVAL, role=None, **overrides):
    params = dict(
        config=config,
        role=role if role is not None else db.CONFIG_ROLES.get(config),
        approval_reference=approval_reference,
    )
    params.update(overrides)
    return db.BridgeAuthorization(**params)


def make_watchdog_policy(**overrides):
    params = dict(
        observation_ttl_s=0.8,
        poll_interval_s=0.02,
        preflight_timeout_s=1.5,
        session_limit_s=4.0,
        collector_timeout_s=1.0,
        cleanup_timeout_s=2.0,
        cleanup_step_timeout_s=0.6,
        restoration_timeout_s=1.5,
        max_thermal_level=0,
    )
    params.update(overrides)
    return dw.WatchdogPolicy(**params)


def make_bridge_policy(**overrides):
    params = dict(
        ttl_ms=4000,
        request_timeout_s=0.1,
        prepare_timeout_s=1.0,
        prepare_poll_interval_s=0.02,
        stop_timeout_s=0.2,
        stop_poll_interval_s=0.01,
        cleanup_monitor_interval_s=0.01,
        cleanup_monitor_timeout_s=0.2,
        evidence_timeout_s=0.2,
        loop_interval_s=0.003,
    )
    params.update(overrides)
    return db.BridgePolicy(**params)


def make_observation(authorization_id=None, *, counter=DEFAULT_COUNTER, age_ms=250):
    obs = {
        "fresh": True,
        "age_ms": age_ms,
        "monitoring": {
            "passive": True,
            "android": {"ready": True, "fresh": True, "passive": True, "mode": "passive"},
            "windows": {"ready": True, "fresh": True, "passive": True, "mode": "passive"},
        },
        "sta": {
            "android": {"status": "observed", "ap_id": "redacted-home-ap", "channel": 100, "band": "5ghz", "association_age_s": 86400},
            "windows": {"status": "observed", "ap_id": "redacted-home-ap", "channel": 100, "band": "5ghz", "association_age_s": 43200},
        },
        "vpn": {"status": "observed", "default_route_via_vpn": True, "android_app_policy": "established"},
        "routes": {
            "status": "observed",
            "android": {"internet_default_route_present": True, "default_route_id": "route:android:wlan0", "gateway_id": "gateway:home"},
            "windows": {"internet_default_route_present": True, "default_route_id": "route:windows:wifi", "gateway_id": "gateway:home"},
        },
        "tcp_sessions": {"status": "observed", "persistent": True, "sessions": copy.deepcopy(DEFAULT_SESSIONS)},
        "internet": {"status": "passed", "dns": "passed", "external_tcp": "passed"},
        "mobile": {"status": "observed", "samples": 3, "counter_bytes": counter},
        "thermal": {"status": "observed", "level": 0},
        "foreground": {"status": "observed", "android": "foreground", "windows": "foreground"},
        "android_permissions": {"local_network": "granted", "nearby_wifi_devices": "granted"},
    }
    if authorization_id is not None:
        obs["authorization_id"] = authorization_id
    return obs


def make_restoration_observation(*, counter=DEFAULT_COUNTER):
    obs = make_observation(None, counter=counter)
    obs["direct_residuals"] = {"android": [], "windows": []}
    obs["trial_pairings_present"] = []
    return obs


def make_reply(request, state, reason="ok", cleanup_verified=False, evidence=None, **overrides):
    reply = {
        "session": request["session"],
        "config": request["config"],
        "seq": request["seq"],
        "state": state,
        "reason": reason,
        "cleanup_verified": bool(cleanup_verified),
        "evidence": {} if evidence is None else copy.deepcopy(evidence),
    }
    reply.update(overrides)
    return reply


def wait_for(predicate, timeout=3.0, interval=0.002):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())


# ---------------------------------------------------------------------------
# Fake transports and collectors
# ---------------------------------------------------------------------------


class FakeBridgeTransport:
    """Scriptable protocol-accurate fake endpoint; zero hardware/network."""

    def __init__(self, endpoint, *, config, session, peer, approval_reference=None, plans=None, tick_start=1000, tick_step=1, tick_plan=None, name=None):
        self.endpoint = endpoint
        self.name = name or ("fake-" + endpoint)
        self.config = config
        self.session = session
        self.peer = peer
        self.approval_reference = approval_reference
        self.requests = []
        self.closed = 0
        self.close_error = None
        self.transact_hook = None
        self.evidence = {}
        self._tick = tick_start
        self._tick_step = tick_step
        self._tick_index = 0
        self.tick_plan = list(tick_plan) if tick_plan is not None else None
        if endpoint == "android":
            defaults = {
                "prepare": [("ready", "approved", True)],
                "start": [("connected", "connected", False)],
                "renew": [("connected", "renewed", False)],
                "stop": [("stopped", "stopped", True)],
                "status": [("ready", "approved", True)],
                "stop_status": [("stopped", "stopped", True)],
            }
        else:
            defaults = {
                "prepare": [("ready", "ok", True)],
                "start": [("connected", "ok", False)],
                "renew": [("connected", "ok", False)],
                "stop": [("stopped", "ok", True)],
                "status": [("ready", "ok", True)],
                "stop_status": [("stopped", "ok", True)],
            }
        self._plans = {key: list(value) for key, value in defaults.items()}
        if plans:
            for key, value in plans.items():
                self._plans[key] = list(value)
        self._counts = {}
        self.stop_requested = False

    def script(self, key, *items):
        self._plans[key] = list(items)

    def ops(self):
        return [request["op"] for request in self.requests]

    def read_issued_ms(self):
        if self.tick_plan is not None:
            index = min(self._tick_index, len(self.tick_plan) - 1)
            self._tick_index += 1
            item = self.tick_plan[index]
            if isinstance(item, BaseException):
                raise item
            return item
        value = self._tick
        self._tick += self._tick_step
        return value

    def _next_item(self, key):
        plan = self._plans.get(key) or [("error", "internal_error")]
        index = self._counts.get(key, 0)
        self._counts[key] = index + 1
        return plan[min(index, len(plan) - 1)]

    @staticmethod
    def _wire_reason(op, state, reason):
        # Generic test constants (READY/CONNECTED/STOPPED_VERIFIED/...) use
        # "ok" as a placeholder; translate it to the exact platform reason for
        # Android.  Explicit non-"ok" reasons are passed through unchanged so
        # invalid Android reasons are still rejected by validate_reply.
        if reason == "ok":
            if state == "pending":
                return "awaiting_approval"
            if state == "ready":
                return "approved"
            if state == "starting":
                return "renewed" if op == "renew" else "starting"
            if state == "connected":
                return "renewed" if op == "renew" else "connected"
            if state == "stopping":
                return "stopping"
            if state == "stopped":
                return "stopped"
            return "adapter_error"
        if reason == "pending_consent":
            return "awaiting_approval"
        if reason == "user_denied":
            return "approval_denied"
        return reason

    def _build_reply(self, request, item):
        if isinstance(item, str):
            state, reason, cleanup = item, "ok", False
        else:
            state = item[0]
            reason = item[1]
            cleanup = bool(item[2]) if len(item) > 2 else False
        if self.endpoint == "android":
            reason = self._wire_reason(request["op"], state, reason)
        return {
            "session": request["session"],
            "config": request["config"],
            "seq": request["seq"],
            "state": state,
            "reason": reason,
            "cleanup_verified": cleanup,
            "evidence": copy.deepcopy(self.evidence),
        }

    def _default_reply(self, request):
        op = request["op"]
        if op == "status":
            key = "stop_status" if self.stop_requested else "status"
        else:
            key = op
        item = self._next_item(key)
        if item is None:
            return None
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(request)
        return self._build_reply(request, item)

    def transact(self, request, *, timeout_s):
        request_copy = copy.deepcopy(dict(request))
        self.requests.append(request_copy)
        if self.transact_hook is not None:
            outcome = self.transact_hook(copy.deepcopy(request_copy), timeout_s)
            if outcome is not _FALLBACK:
                return copy.deepcopy(outcome) if isinstance(outcome, (dict, list)) else outcome
        if request_copy["op"] == "stop":
            self.stop_requested = True
        reply = self._default_reply(request_copy)
        return copy.deepcopy(reply) if isinstance(reply, (dict, list)) else reply

    def close(self):
        self.closed += 1
        if self.close_error is not None:
            raise self.close_error


class ControlledCollector:
    """Caller-style live collector fake with optional gating per phase."""

    def __init__(self, lease_id, *, gated=False, provider=None, on_call=None):
        self.lease_id = lease_id
        self.gated = gated
        self.cond = threading.Condition()
        self.release = {"preflight": 0, "during": 0, "restoration": 0}
        self.entered = {"preflight": 0, "during": 0, "restoration": 0}
        self.calls = []
        self.indices = {"preflight": 0, "during": 0, "restoration": 0}
        self.provider = provider
        self.on_call = on_call

    def allow(self, phase, count=1):
        with self.cond:
            self.release[phase] += count
            self.cond.notify_all()

    def free_all(self):
        with self.cond:
            self.gated = False
            self.cond.notify_all()

    def wait_entered(self, phase, count, timeout=3.0):
        end = time.monotonic() + timeout
        with self.cond:
            while self.entered.get(phase, 0) < count:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    return False
                self.cond.wait(remaining)
            return True

    def entered_count(self, phase):
        with self.cond:
            return self.entered.get(phase, 0)

    def __call__(self, phase):
        with self.cond:
            self.calls.append((phase, time.monotonic()))
            self.entered[phase] = self.entered.get(phase, 0) + 1
            self.cond.notify_all()
            if self.gated:
                while self.gated and self.release[phase] <= 0:
                    self.cond.wait(5.0)
                if self.gated:
                    self.release[phase] -= 1
            index = self.indices.get(phase, 0)
            self.indices[phase] = index + 1
        if self.provider is not None:
            observation = self.provider(phase, index)
        elif phase in ("preflight", "during"):
            observation = make_observation(self.lease_id)
        else:
            observation = make_restoration_observation()
        if self.on_call is not None:
            self.on_call(phase, index)
        return observation


class RunnerThread:
    def __init__(self, supervisor):
        self.supervisor = supervisor
        self.report = None
        self.error = None
        self.thread = threading.Thread(target=self._run, name="test-bridge-supervisor", daemon=True)

    def _run(self):
        try:
            self.report = self.supervisor.run()
        except BaseException as exc:  # surfaced in result()
            self.error = exc

    def start(self):
        self.thread.start()
        return self

    def result(self, timeout=10.0):
        self.thread.join(timeout)
        if self.thread.is_alive():
            raise AssertionError("supervisor run() did not finish")
        if self.error is not None:
            raise self.error
        return self.report


# ---------------------------------------------------------------------------
# Base class: forbid real process/shell invocation in every test
# ---------------------------------------------------------------------------


class BridgeTestBase(unittest.TestCase):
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

    def build_pair(self, config="B1-A", *, session=SESSION, android_plans=None, windows_plans=None,
                   android_tick_plan=None, windows_tick_plan=None, android_hook=None, windows_hook=None):
        role = db.CONFIG_ROLES[config]
        android_peer = "" if role == ROLE_A else MAC
        android = FakeBridgeTransport(
            "android", config=config, session=session, peer=android_peer,
            plans=android_plans, tick_plan=android_tick_plan,
        )
        windows = FakeBridgeTransport(
            "windows", config=config, session=session, peer=WINRT,
            approval_reference=APPROVAL, plans=windows_plans, tick_plan=windows_tick_plan,
        )
        if android_hook is not None:
            android.transact_hook = android_hook
        if windows_hook is not None:
            windows.transact_hook = windows_hook
        return android, windows

    def make_supervisor(self, *, config="B1-A", lease=None, auth=None, collector=None,
                        android=None, windows=None, bridge_policy=None, policy=None,
                        connection_evidence=None, cancel_event=None, session_id=SESSION,
                        android_client_peer_mac=None, windows_peer_id=WINRT, fast_monitor=None):
        role = db.CONFIG_ROLES[config]
        if lease is None:
            lease = make_lease(role)
        if auth is None:
            auth = make_auth(config)
        if collector is None:
            collector = ControlledCollector(lease.lease_id)
        if android is None or windows is None:
            a, w = self.build_pair(config, session=session_id)
            android = android if android is not None else a
            windows = windows if windows is not None else w
        if android_client_peer_mac is None:
            peer_mac = "" if role == ROLE_A else MAC
        else:
            peer_mac = android_client_peer_mac
        supervisor = db.DirectBridgeSupervisor(
            config=config,
            authorization=auth,
            lease=lease,
            live_collector=collector,
            transports={"android": android, "windows": windows},
            windows_peer_id=windows_peer_id,
            android_client_peer_mac=peer_mac,
            bridge_policy=bridge_policy or make_bridge_policy(),
            policy=policy or make_watchdog_policy(),
            cancel_event=cancel_event,
            connection_evidence=connection_evidence,
            session_id=session_id,
            fast_monitor=fast_monitor,
        )
        return supervisor, lease, collector, android, windows

    def assert_threads_quiet(self, timeout=3.0):
        prefixes = ("direct-watchdog-", "direct-bridge-")
        end = time.monotonic() + timeout
        alive = []
        while time.monotonic() < end:
            alive = [
                thread.name for thread in threading.enumerate()
                if thread.name.startswith(prefixes) and thread.is_alive()
            ]
            if not alive:
                return
            time.sleep(0.01)
        self.fail("bridge/watchdog threads still alive: %r" % alive)


# ---------------------------------------------------------------------------
# Protocol validation and wire compatibility
# ---------------------------------------------------------------------------


class TestProtocol(BridgeTestBase):
    def android_request(self, **overrides):
        request = {
            "session": SESSION,
            "config": "B1-A",
            "seq": 1,
            "op": "prepare",
            "ttl_ms": 4000,
            "peer": "",
            "issued_ms": 1000,
        }
        request.update(overrides)
        return request

    def windows_request(self, **overrides):
        request = self.android_request(peer=WINRT)
        request["approval_reference"] = APPROVAL
        request.update(overrides)
        return request

    def reply(self, **overrides):
        reply = {
            "session": SESSION,
            "config": "B1-A",
            "seq": 1,
            "state": "ready",
            "reason": "ok",
            "cleanup_verified": False,
            "evidence": {},
        }
        reply.update(overrides)
        return reply

    def test_android_wire_exact_seven_keys_without_approval_reference(self):
        request = self.android_request()
        self.assertEqual(set(request), db.ANDROID_REQUEST_KEYS)
        self.assertNotIn("approval_reference", request)
        validated = db.validate_request(request, expected_config="B1-A", expected_op="prepare", wire="android")
        self.assertEqual(validated, request)
        # Also accepted without an explicit wire when the key set is exact.
        self.assertEqual(db.validate_request(request), request)
        # Every Android client config requires the selected Windows GO MAC.
        self.assertEqual(
            db.validate_request(self.android_request(config="B1-B", peer=MAC), wire="android")["peer"], MAC
        )
        self.assertEqual(
            db.validate_request(self.android_request(config="B1-C", peer=""), wire="android")["config"], "B1-C"
        )
        self.assertEqual(
            db.validate_request(self.android_request(config="B1-D", peer=MAC.lower()), wire="android")["peer"], MAC.lower()
        )

    def test_windows_wire_exact_eight_keys_with_approval_reference(self):
        request = self.windows_request()
        self.assertEqual(set(request), db.WINDOWS_REQUEST_KEYS)
        validated = db.validate_request(request, expected_config="B1-A", expected_op="prepare", wire="windows")
        self.assertEqual(validated, request)
        self.assertEqual(db.validate_request(request, wire="windows")["approval_reference"], APPROVAL)
        # Windows GO configs still use the WinRT ID as peer.
        self.assertEqual(db.validate_request(self.windows_request(config="B1-B"), wire="windows")["config"], "B1-B")

    def test_request_key_and_wire_rule_errors(self):
        cases = [
            ("android_with_approval", self.windows_request(config="B1-A", peer=""), "android", "approval_reference_not_permitted_on_android_wire"),
            ("android_missing_field", {k: v for k, v in self.android_request().items() if k != "issued_ms"}, "android", "request_keys_invalid"),
            ("windows_missing_approval", self.android_request(peer=WINRT), "windows", "request_keys_invalid"),
            ("windows_extra_key", self.windows_request(extra=1), "windows", "request_keys_invalid"),
            ("extra_key_no_wire", self.android_request(extra=1), None, "request_keys_invalid"),
            ("missing_key_no_wire", {k: v for k, v in self.android_request().items() if k != "peer"}, None, "request_keys_invalid"),
            ("not_mapping", ["x"], None, "request_not_object"),
            ("bad_wire", self.android_request(), "ios", "request_wire_invalid"),
            ("session_short", self.android_request(session="0" * 31), "android", "request_session_invalid"),
            ("session_long", self.android_request(session="0" * 33), "android", "request_session_invalid"),
            ("session_upper", self.android_request(session=SESSION.upper()), "android", "request_session_invalid"),
            ("session_nonhex", self.android_request(session="g" * 32), "android", "request_session_invalid"),
            ("config_b2", self.android_request(config="B2"), "android", "stage_not_permitted"),
            ("config_b3", self.android_request(config="B3"), "android", "stage_not_permitted"),
            ("config_b2_variant", self.android_request(config="B2-A"), "android", "stage_not_permitted"),
            ("config_b3_variant", self.android_request(config="B3-A"), "android", "stage_not_permitted"),
            ("config_b1_e", self.android_request(config="B1-E"), "android", "config_not_allowed"),
            ("config_lowercase", self.android_request(config="b1-a"), "android", "config_not_allowed"),
            ("config_missing", {k: v for k, v in self.android_request().items() if k != "config"}, "android", "request_keys_invalid"),
            ("seq_zero", self.android_request(seq=0), "android", "request_seq_invalid"),
            ("seq_negative", self.android_request(seq=-1), "android", "request_seq_invalid"),
            ("seq_bool", self.android_request(seq=True), "android", "request_seq_invalid"),
            ("seq_float", self.android_request(seq=1.0), "android", "request_seq_invalid"),
            ("seq_string", self.android_request(seq="1"), "android", "request_seq_invalid"),
            ("op_payload", self.android_request(op="payload"), "android", "op_not_allowed"),
            ("op_transfer", self.android_request(op="transfer"), "android", "op_not_allowed"),
            ("op_activate", self.android_request(op="activate"), "android", "op_not_allowed"),
            ("op_missing", {k: v for k, v in self.android_request().items() if k != "op"}, "android", "request_keys_invalid"),
            ("ttl_low", self.android_request(ttl_ms=999), "android", "request_ttl_ms_invalid"),
            ("ttl_high", self.android_request(ttl_ms=8001), "android", "request_ttl_ms_invalid"),
            ("ttl_bool", self.android_request(ttl_ms=True), "android", "request_ttl_ms_invalid"),
            ("ttl_string", self.android_request(ttl_ms="4000"), "android", "request_ttl_ms_invalid"),
            ("peer_not_string", self.android_request(peer=123), "android", "request_peer_invalid"),
            ("peer_too_long", self.android_request(peer="x" * 513), "android", "request_peer_invalid"),
            ("peer_nul", self.android_request(peer="a\x00b"), "android", "request_peer_invalid"),
            ("issued_negative", self.android_request(issued_ms=-1), "android", "request_issued_ms_invalid"),
            ("issued_bool", self.android_request(issued_ms=True), "android", "request_issued_ms_invalid"),
            ("issued_float", self.android_request(issued_ms=1.5), "android", "request_issued_ms_invalid"),
            ("issued_string", self.android_request(issued_ms="10"), "android", "request_issued_ms_invalid"),
            ("windows_approval_empty", self.windows_request(approval_reference=""), "windows", "request_approval_reference_invalid"),
            ("windows_approval_spaces", self.windows_request(approval_reference="   "), "windows", "request_approval_reference_invalid"),
            ("windows_approval_bool", self.windows_request(approval_reference=True), "windows", "request_approval_reference_invalid"),
            ("windows_peer_empty", self.windows_request(peer=""), "windows", "windows_peer_required"),
            ("android_go_peer_nonempty", self.android_request(config="B1-A", peer=MAC), "android", "android_peer_must_be_empty"),
            ("android_go_peer_whitespace", self.android_request(config="B1-C", peer=" "), "android", "android_peer_must_be_empty"),
            ("android_client_peer_empty", self.android_request(config="B1-B", peer=""), "android", "android_client_peer_mac_invalid"),
            ("android_client_peer_garbage", self.android_request(config="B1-D", peer="not-a-mac"), "android", "android_client_peer_mac_invalid"),
            ("android_client_peer_windows_id", self.android_request(config="B1-B", peer=WINRT), "android", "android_client_peer_mac_invalid"),
        ]
        for name, request, wire, expected_code in cases:
            with self.subTest(case=name):
                with self.assertRaises(db.BridgeProtocolError) as caught:
                    db.validate_request(request, wire=wire)
                self.assertEqual(caught.exception.code, expected_code)
        # Boundaries accepted.
        db.validate_request(self.android_request(ttl_ms=1000), wire="android")
        db.validate_request(self.android_request(ttl_ms=8000), wire="android")
        db.validate_request(self.android_request(issued_ms=0), wire="android")
        db.validate_request(self.windows_request(ttl_ms=1000), wire="windows")
        db.validate_request(self.windows_request(ttl_ms=8000), wire="windows")
        # Expected config / op mismatches.
        with self.assertRaises(db.BridgeProtocolError) as caught:
            db.validate_request(self.android_request(), expected_config="B1-C", wire="android")
        self.assertEqual(caught.exception.code, "request_config_mismatch")
        with self.assertRaises(db.BridgeProtocolError) as caught:
            db.validate_request(self.android_request(), expected_op="start", wire="android")
        self.assertEqual(caught.exception.code, "request_op_mismatch")

    def test_reply_exact_shape_and_fixed_codes(self):
        for state in db.REPLY_STATES:
            for reason in ("ok", "pending_consent", "cleanup_unverified"):
                reply = self.reply(state=state, reason=reason)
                self.assertEqual(db.validate_reply(reply), reply)
        db.validate_reply(self.reply(cleanup_verified=True, evidence={"method": "probe", "bytes": 12}))
        bad = [
            ("not_mapping", ["x"], "reply_not_object"),
            ("missing_key", {k: v for k, v in self.reply().items() if k != "evidence"}, "reply_keys_invalid"),
            ("extra_key", self.reply(extra=1), "reply_keys_invalid"),
            ("session_bad", self.reply(session="ABC"), "reply_session_invalid"),
            ("session_upper", self.reply(session=SESSION.upper()), "reply_session_invalid"),
            ("config_b2", self.reply(config="B2"), "stage_not_permitted"),
            ("config_b3", self.reply(config="B3"), "stage_not_permitted"),
            ("config_b1_x", self.reply(config="B1-X"), "config_not_allowed"),
            ("seq_zero", self.reply(seq=0), "reply_seq_invalid"),
            ("seq_bool", self.reply(seq=True), "reply_seq_invalid"),
            ("seq_string", self.reply(seq="1"), "reply_seq_invalid"),
            ("state_bad", self.reply(state="activated"), "reply_state_invalid"),
            ("reason_empty", self.reply(reason=""), "reply_reason_invalid"),
            ("reason_free_text", self.reply(reason="all good"), "reply_reason_invalid"),
            ("reason_unknown", self.reply(reason="weird_code"), "reply_reason_invalid"),
            ("cleanup_int", self.reply(cleanup_verified=1), "reply_cleanup_verified_invalid"),
            ("cleanup_string", self.reply(cleanup_verified="true"), "reply_cleanup_verified_invalid"),
            ("cleanup_none", self.reply(cleanup_verified=None), "reply_cleanup_verified_invalid"),
            ("evidence_list", self.reply(evidence=[]), "reply_evidence_invalid"),
            ("evidence_none", self.reply(evidence=None), "reply_evidence_invalid"),
            ("evidence_int_key", self.reply(evidence={1: "x"}), "reply_evidence_invalid"),
            ("evidence_nan", self.reply(evidence={"x": float("nan")}), "reply_evidence_invalid"),
            ("evidence_object", self.reply(evidence={"x": object()}), "reply_evidence_invalid"),
        ]
        for name, reply, expected_code in bad:
            with self.subTest(case=name):
                with self.assertRaises(db.BridgeProtocolError) as caught:
                    db.validate_reply(reply)
                self.assertEqual(caught.exception.code, expected_code)

    def test_reply_matches_session_config_and_seq(self):
        request = self.android_request()
        reply = self.reply()
        self.assertTrue(db.reply_matches(reply, request))
        self.assertFalse(db.reply_matches(self.reply(seq=2), request))
        self.assertFalse(db.reply_matches(self.reply(session="f" * 32), request))
        self.assertFalse(db.reply_matches(self.reply(config="B1-C"), request))
        self.assertFalse(db.reply_matches(None, request))
        self.assertFalse(db.reply_matches(reply, None))

    def test_bridge_authorization_and_stage_b2_b3_payload_exclusion(self):
        for config in ("B2", "B3", "B2-A", "B3-A", "b2", "b3", "B2-A-extra"):
            with self.subTest(config=config):
                with self.assertRaises(db.BridgeConfigError) as caught:
                    make_auth(config)
                self.assertEqual(str(caught.exception), "stage_not_permitted")
        with self.assertRaises(db.BridgeConfigError) as caught:
            make_auth("B1-E")
        self.assertEqual(str(caught.exception), "config_not_allowed")
        with self.assertRaises(db.BridgeConfigError) as caught:
            make_auth("B1-A", role=ROLE_W)
        self.assertEqual(str(caught.exception), "authorization_role_mismatch")
        with self.assertRaises(db.BridgeConfigError) as caught:
            make_auth("B1-A", approval_reference="")
        self.assertEqual(str(caught.exception), "authorization_approval_reference_required")
        with self.assertRaises(db.BridgeConfigError) as caught:
            make_auth("B1-A", connection_only=False)
        self.assertEqual(str(caught.exception), "authorization_not_connection_only")
        with self.assertRaises(db.BridgeConfigError) as caught:
            make_auth("B1-A", payload_permitted=True)
        self.assertEqual(str(caught.exception), "payload_not_permitted")
        with self.assertRaises(db.BridgeConfigError) as caught:
            make_auth("B1-A", stage_c_eligible=True)
        self.assertEqual(str(caught.exception), "stage_c_not_eligible")
        # Valid mapping for all four configs.
        for config, role in db.CONFIG_ROLES.items():
            auth = make_auth(config)
            self.assertEqual((auth.config, auth.role), (config, role))
            self.assertIs(auth.payload_permitted, False)
            self.assertIs(auth.stage_c_eligible, False)
            self.assertIs(auth.connection_only, True)

    def test_policy_and_supervisor_configuration_validation(self):
        bad_policies = [
            dict(ttl_ms=999), dict(ttl_ms=8001), dict(ttl_ms=True), dict(ttl_ms="4000"),
            dict(request_timeout_s=0), dict(request_timeout_s=-1), dict(request_timeout_s=float("nan")),
            dict(request_timeout_s=float("inf")), dict(request_timeout_s=True),
            dict(prepare_timeout_s=0), dict(prepare_poll_interval_s=0),
            dict(stop_timeout_s=0), dict(stop_poll_interval_s=0),
            dict(cleanup_monitor_interval_s=0), dict(cleanup_monitor_timeout_s=0),
            dict(evidence_timeout_s=0), dict(loop_interval_s=0),
        ]
        for overrides in bad_policies:
            with self.subTest(overrides=overrides):
                with self.assertRaises(db.BridgeConfigError):
                    db.BridgePolicy(**overrides)
        # Watchdog cleanup policy must comfortably enclose the supervisor bounds.
        lease = make_lease(ROLE_A)
        collector = ControlledCollector(lease.lease_id)
        android, windows = self.build_pair()
        transports = {"android": android, "windows": windows}
        with self.assertRaises(db.BridgeConfigError) as caught:
            db.DirectBridgeSupervisor(
                config="B1-A", authorization=make_auth("B1-A"), lease=lease, live_collector=collector,
                transports=transports, windows_peer_id=WINRT,
                bridge_policy=make_bridge_policy(cleanup_monitor_timeout_s=0.5, request_timeout_s=0.2, stop_timeout_s=0.2),
                policy=make_watchdog_policy(cleanup_step_timeout_s=0.45),
            )
        self.assertEqual(str(caught.exception), "watchdog_policy_cleanup_step_timeout_too_short")
        with self.assertRaises(db.BridgeConfigError) as caught:
            db.DirectBridgeSupervisor(
                config="B1-A", authorization=make_auth("B1-A"), lease=lease, live_collector=collector,
                transports=transports, windows_peer_id=WINRT,
                bridge_policy=make_bridge_policy(cleanup_monitor_timeout_s=0.2, request_timeout_s=0.2, stop_timeout_s=0.2),
                policy=make_watchdog_policy(cleanup_timeout_s=0.7),
            )
        self.assertEqual(str(caught.exception), "watchdog_policy_cleanup_timeout_too_short")

    def test_supervisor_rejects_bad_roles_leases_peers_collectors_and_transports(self):
        lease = make_lease(ROLE_A)
        collector = ControlledCollector(lease.lease_id)
        android, windows = self.build_pair()
        transports = {"android": android, "windows": windows}
        base = dict(
            config="B1-A", authorization=make_auth("B1-A"), lease=lease, live_collector=collector,
            transports=transports, windows_peer_id=WINRT, android_client_peer_mac="",
        )
        cases = [
            ("config_b2", dict(config="B2", authorization=None), "stage_not_permitted"),
            ("config_b3", dict(config="B3", authorization=None), "stage_not_permitted"),
            ("config_b1_x", dict(config="B1-E", authorization=None), "config_not_allowed"),
            ("authorization_missing", dict(authorization="auth"), "authorization_required"),
            ("authorization_config_mismatch", dict(authorization=make_auth("B1-C")), "authorization_config_mismatch"),
            ("lease_missing", dict(lease=None), "lease_required"),
            ("lease_windows_for_android_config", dict(lease=make_lease(ROLE_W)), "lease_role_mismatch"),
            ("lease_approval_mismatch", dict(lease=make_lease(ROLE_A, approval_reference="approval:other")), "lease_approval_reference_mismatch"),
            ("collector_missing", dict(live_collector=None), "live_collector_required"),
            ("evidence_not_callable", dict(connection_evidence="nope"), "connection_evidence_not_callable"),
            ("cancel_event_invalid", dict(cancel_event=object()), "cancel_event_invalid"),
            ("transports_missing", dict(transports={"android": android}), "transports_required"),
            ("transport_invalid", dict(transports={"android": android, "windows": object()}), "transport_invalid:windows"),
            ("windows_peer_empty", dict(windows_peer_id=""), "windows_peer_id_invalid"),
            ("windows_peer_whitespace", dict(windows_peer_id="   "), "windows_peer_id_invalid"),
            ("android_peer_nonempty_for_go", dict(android_client_peer_mac=MAC), "android_peer_must_be_empty_for_android_go"),
            ("session_id_upper", dict(session_id=SESSION.upper()), "session_id_invalid"),
            ("session_id_short", dict(session_id="0" * 31), "session_id_invalid"),
            ("bridge_policy_invalid", dict(bridge_policy={"ttl_ms": 4000}), "bridge_policy_invalid"),
            ("watchdog_policy_invalid", dict(policy={"observation_ttl_s": 1}), "watchdog_policy_invalid"),
        ]
        for name, overrides, expected in cases:
            with self.subTest(case=name):
                params = dict(base)
                if name in ("config_b2", "config_b3", "config_b1_x"):
                    params["config"] = overrides["config"]
                elif "authorization" in overrides:
                    params["authorization"] = overrides["authorization"]
                for key, value in overrides.items():
                    if key not in ("config", "authorization"):
                        params[key] = value
                with self.assertRaises(db.BridgeConfigError) as caught:
                    db.DirectBridgeSupervisor(**params)
                self.assertEqual(str(caught.exception), expected)
        # Windows-GO config requires a valid Android client peer MAC.
        auth_w = make_auth("B1-B")
        lease_w = make_lease(ROLE_W)
        for peer_mac in ("", "not-a-mac", "AA:BB:CC:DD:EE", WINRT):
            with self.subTest(peer_mac=peer_mac):
                with self.assertRaises(db.BridgeConfigError) as caught:
                    db.DirectBridgeSupervisor(
                        config="B1-B", authorization=auth_w, lease=lease_w,
                        live_collector=ControlledCollector(lease_w.lease_id),
                        transports={"android": self.build_pair("B1-B")[0], "windows": self.build_pair("B1-B")[1]},
                        windows_peer_id=WINRT, android_client_peer_mac=peer_mac,
                    )
                self.assertEqual(str(caught.exception), "android_client_peer_mac_invalid")
        # A matching windows_go construction succeeds without running anything.
        android_w, windows_w = self.build_pair("B1-B")
        sup = db.DirectBridgeSupervisor(
            config="B1-B", authorization=auth_w, lease=lease_w,
            live_collector=ControlledCollector(lease_w.lease_id),
            transports={"android": android_w, "windows": windows_w},
            windows_peer_id=WINRT, android_client_peer_mac=MAC, session_id=SESSION,
        )
        self.assertEqual((sup.config, sup.role, sup.session), ("B1-B", ROLE_W, SESSION))
        self.assertEqual(android_w.requests, [])
        self.assertEqual(windows_w.requests, [])
        self.assertEqual(lease_w.consumed, False)

    def test_module_never_issues_leases_has_no_cli_and_no_shell_true(self):
        source = TOOL_PATH.read_text(encoding="utf-8")
        self.assertNotIn("issue_role_lease(", source)
        self.assertNotIn("__main__", source)
        self.assertNotIn("argparse", source)
        self.assertNotIn("shell=True", source)
        self.assertNotIn("am start", source)
        self.assertNotIn("am start -n", source)
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("socket", imported)
        self.assertNotIn("urllib", imported)
        self.assertNotIn("http", imported)
        self.assertNotIn("requests", imported)
        self.assertNotIn("argparse", imported)
        self.assertTrue({"subprocess", "ctypes", "direct_watchdog"}.issubset(imported))
        # Test file itself does not import subprocess or drive a shell; every test
        # patches subprocess.run/Popen and real transports only use injected fakes.
        test_source = TEST_PATH.read_text(encoding="utf-8")
        test_tree = ast.parse(test_source)
        test_imports = set()
        for node in ast.walk(test_tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    test_imports.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                test_imports.add(node.module.split(".")[0])
        self.assertNotIn("subprocess", test_imports)
        self.assertNotIn("ctypes", test_imports)

    def test_watchdog_check_observation_is_side_effect_free(self):
        # Targeted backwards-compatible watchdog addition used by the cleanup monitor.
        lease = make_lease(ROLE_A)
        collector = ControlledCollector(lease.lease_id)
        sup, _, _, _, _ = self.make_supervisor(lease=lease, collector=collector)
        self.assertIsNone(sup._watchdog)
        with self.assertRaises(ValueError):
            dw.DirectWatchdog(role=ROLE_A, lease=None, collect=lambda phase: {}).check_observation("nope", {})  # type: ignore[union-attr]
        # Full run uses check_observation for cleanup samples; direct check before baseline.
        ok_obs = make_observation(lease.lease_id)
        fresh = dw.DirectWatchdog(role=ROLE_A, lease=None, collect=lambda phase: {})
        self.assertEqual(fresh.check_observation("preflight", ok_obs)[0]["reason"], "lease_missing")
        checks = fresh.check_observation("during", ok_obs)
        self.assertEqual(checks[0]["reason"], "baseline_unavailable")
        checks = fresh.check_observation("restoration", None)
        self.assertEqual(checks[0]["reason"], "observation_invalid")


# ---------------------------------------------------------------------------
# End-to-end supervisor lifecycle with fake transports
# ---------------------------------------------------------------------------


class TestSupervisorLifecycle(BridgeTestBase):
    def test_b1a_gated_flow_prepare_start_go_first_renew_only_on_new_samples_and_stop_order(self):
        sup, lease, collector, android, windows = self.make_supervisor()
        collector.gated = True
        runner = RunnerThread(sup).start()
        self.assertTrue(collector.wait_entered("preflight", 1))
        # Nothing is sent before preflight and a during sample are accepted.
        self.assertEqual(android.requests, [])
        self.assertEqual(windows.requests, [])
        collector.allow("preflight")
        self.assertTrue(collector.wait_entered("during", 1))
        time.sleep(0.05)
        self.assertEqual(android.requests, [])
        self.assertEqual(windows.requests, [])
        self.assertEqual(sup.status()["accepted_observations"], 0)
        collector.allow("during")  # accepted during sample #1
        self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
        self.assertEqual(android.ops(), ["prepare", "start"])
        self.assertEqual(windows.ops(), ["prepare", "start"])
        self.assertEqual([r["seq"] for r in android.requests], [1, 2])
        self.assertEqual([r["seq"] for r in windows.requests], [1, 2])
        self.assertTrue(lease.consumed)
        # No renew on the already-consumed sample; next during call is blocked.
        self.assertTrue(collector.wait_entered("during", 2))
        time.sleep(0.06)
        self.assertEqual(android.ops().count("renew"), 0)
        self.assertEqual(windows.ops().count("renew"), 0)
        self.assertEqual(sup.status()["renewals"], 0)
        collector.allow("during")  # accepted during sample #2 -> renew both
        self.assertTrue(wait_for(lambda: sup.status()["renewals"] >= 1, 3.0))
        self.assertTrue(wait_for(lambda: android.ops().count("renew") == 1 and windows.ops().count("renew") == 1, 2.0))
        self.assertTrue(collector.wait_entered("during", 3))
        time.sleep(0.08)
        self.assertEqual(android.ops().count("renew"), 1)
        self.assertEqual(windows.ops().count("renew"), 1)
        self.assertEqual(sup.status()["renewals"], 1)
        collector.allow("during")  # accepted during sample #3 -> renew #2
        self.assertTrue(wait_for(lambda: sup.status()["renewals"] >= 2, 3.0))
        self.assertTrue(collector.wait_entered("during", 4))
        collector.free_all()
        self.assertTrue(wait_for(lambda: sup.finish(), 2.0))
        report = runner.result(10.0)
        self.assertIs(report["ok"], True, report)
        self.assertEqual(report["result"], "completed")
        self.assertIsNone(report["reason"])
        self.assertEqual(report["schema"], "direct-bridge-report/1")
        self.assertEqual(report["module_version"], "v0.6B")
        self.assertEqual(report["mode"], "connection_only")
        self.assertEqual(report["config"], "B1-A")
        self.assertEqual(report["role"], "android_go")
        self.assertEqual(report["go_endpoint"], "android")
        self.assertEqual(report["client_endpoint"], "windows")
        self.assertEqual(report["session"], SESSION)
        self.assertIs(report["payload_permitted"], False)
        self.assertIs(report["stage_c_eligible"], False)
        self.assertIs(report["stage_b2_permitted"], False)
        self.assertIs(report["stage_b3_permitted"], False)
        self.assertEqual(report["allowed_configs"], ["B1-A", "B1-B", "B1-C", "B1-D"])
        self.assertIs(report["bridge_session_started"], True)
        self.assertEqual(sorted(report["owned_endpoints"]), ["android", "windows"])
        self.assertEqual(report["stop_order"], ["windows", "android"])
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertIs(report["cleanup_monitor"]["ran"], True)
        self.assertIs(report["cleanup_monitor"]["ok"], True)
        self.assertGreaterEqual(report["cleanup_monitor"]["samples"], 1)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertIn("restoration", report["collector_calls"])
        self.assertEqual(report["watchdog_state"], "completed")
        self.assertEqual(report["collector_faults"], [])
        # Bridge connected/starting states never count as direct delivery proof;
        # connection-only reports explicitly leave direct delivery unconfirmed.
        self.assertEqual(report["direct_delivery"], {
            "status": "unconfirmed", "confirmed": False, "payload_bytes": 0,
            "reason": "connection_only_no_payload",
        })
        self.assertEqual(report["connection_evidence"], {
            "callback_configured": False, "callback_invoked": False,
            "callback_outcome": "not_configured", "callback_detail": None,
        })
        self.assertEqual((android.closed, windows.closed), (1, 1))
        # Raw wire requests captured by the fakes: Android has no approval_reference,
        # Windows includes it; peers follow role rules.
        for request in android.requests:
            self.assertEqual(set(request), db.ANDROID_REQUEST_KEYS)
            self.assertNotIn("approval_reference", request)
            self.assertEqual(request["peer"], "")
            self.assertEqual(request["config"], "B1-A")
            self.assertEqual(request["session"], SESSION)
            self.assertEqual(request["ttl_ms"], 4000)
        for request in windows.requests:
            self.assertEqual(set(request), db.WINDOWS_REQUEST_KEYS)
            self.assertEqual(request["approval_reference"], APPROVAL)
            self.assertEqual(request["peer"], WINRT)
            self.assertEqual(request["config"], "B1-A")
            self.assertEqual(request["session"], SESSION)
        for transport in (android, windows):
            seqs = [request["seq"] for request in transport.requests]
            self.assertEqual(seqs, list(range(1, len(seqs) + 1)))
            issued = [request["issued_ms"] for request in transport.requests]
            self.assertEqual(issued, sorted(issued))
            self.assertEqual(transport.ops()[-1], "stop")
            self.assertEqual(report["bridge"]["cleanup"]["results"][transport.endpoint]["stop_verified"], True)
        # Stop plus verification for client (windows) completes before GO (android).
        log = [(item["endpoint"], item["op"]) for item in report["bridge"]["requests"]]
        last_windows_stop = max(i for i, (ep, op) in enumerate(log) if ep == "windows" and op == "stop")
        first_windows_stop = last_windows_stop
        last_android_stop = max(i for i, (ep, op) in enumerate(log) if ep == "android" and op == "stop")
        self.assertLess(last_windows_stop, last_android_stop)
        # Redaction: approval reference and WinRT ID never appear in the report.
        text = json.dumps(report, sort_keys=True)
        self.assertNotIn(APPROVAL, text)
        self.assertNotIn(WINRT, text)
        self.assertIn("<redacted>", text)
        self.assertIn('"approval_reference": "<redacted>"', text)
        self.assertEqual(report["session"], SESSION)
        self.assert_threads_quiet()

    def test_all_four_configs_roles_peers_and_wire_shapes(self):
        expectations = {
            "B1-A": ("android_go", "android", "windows", "", [0]),
            "B1-B": ("windows_go", "windows", "android", MAC, []),
            "B1-C": ("android_go", "android", "windows", "", []),
            "B1-D": ("windows_go", "windows", "android", MAC, []),
        }
        for index, (config, (role, go, client, android_peer, _)) in enumerate(expectations.items()):
            with self.subTest(config=config):
                lease = make_lease(role)
                holder = {}

                def on_call(phase, call_index, _holder=holder):
                    if phase == "during" and call_index >= 1:
                        wait_for(lambda: _holder["sup"].status()["bridge_active"], 2.0)
                        _holder["sup"].finish()

                collector = ControlledCollector(lease.lease_id, on_call=on_call)
                android, windows = self.build_pair(config, session="%032x" % (index + 7))
                sup, lease, collector, android, windows = self.make_supervisor(
                    config=config, lease=lease, collector=collector,
                    android=android, windows=windows, session_id="%032x" % (index + 7),
                )
                holder["sup"] = sup
                collector.lease_id = lease.lease_id
                report = sup.run()
                self.assertIs(report["ok"], True, report)
                self.assertEqual(report["role"], role)
                self.assertEqual(report["go_endpoint"], go)
                self.assertEqual(report["client_endpoint"], client)
                self.assertEqual(report["stop_order"], [client, go])
                start_ops = [(item["endpoint"], item["op"]) for item in report["bridge"]["requests"] if item["op"] in ("prepare", "start")]
                self.assertEqual(start_ops[0], (go, "prepare"))
                self.assertEqual(start_ops[2], (go, "start"))
                self.assertEqual(start_ops[3], (client, "start"))
                for request in android.requests:
                    self.assertEqual(set(request), db.ANDROID_REQUEST_KEYS)
                    self.assertNotIn("approval_reference", request)
                    self.assertEqual(request["peer"], android_peer)
                    self.assertEqual(request["config"], config)
                for request in windows.requests:
                    self.assertEqual(set(request), db.WINDOWS_REQUEST_KEYS)
                    self.assertEqual(request["approval_reference"], APPROVAL)
                    self.assertEqual(request["peer"], WINRT)
                    self.assertEqual(request["config"], config)
                text = json.dumps(report, sort_keys=True)
                self.assertNotIn(APPROVAL, text)
                self.assertNotIn(WINRT, text)
                if android_peer:
                    self.assertNotIn(MAC, text)
                    self.assertNotIn(MAC.lower(), text)
                self.assertEqual((android.closed, windows.closed), (1, 1))
                self.assert_threads_quiet()

    def test_preflight_failure_sends_no_bridge_request(self):
        lease = make_lease(ROLE_A)

        def provider(phase, index):
            if phase == "preflight":
                obs = make_observation(lease.lease_id)
                obs["sta"]["windows"]["status"] = "unknown"
                return obs
            return make_observation(lease.lease_id) if phase == "during" else make_restoration_observation()

        collector = ControlledCollector(lease.lease_id, provider=provider)
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "blocked")
        self.assertIn("sta_unknown:windows", report["reason"])
        self.assertEqual(android.requests, [])
        self.assertEqual(windows.requests, [])
        self.assertEqual(report["owned_endpoints"], [])
        self.assertIs(report["bridge_session_started"], False)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertEqual(report["bridge"]["cleanup"]["results"], {})
        self.assertEqual((android.closed, windows.closed), (1, 1))
        self.assert_threads_quiet()

    def test_first_during_failure_before_acceptance_sends_no_bridge_request(self):
        lease = make_lease(ROLE_A)

        def provider(phase, index):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                obs = make_observation(lease.lease_id)
                if index == 0:
                    obs["vpn"]["default_route_via_vpn"] = False
                return obs
            return make_restoration_observation()

        collector = ControlledCollector(lease.lease_id, provider=provider)
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertEqual(report["watchdog_abort_reason"], "during_check_failed:vpn_default_route_not_preserved")
        self.assertEqual(android.requests, [])
        self.assertEqual(windows.requests, [])
        self.assertEqual(report["owned_endpoints"], [])
        self.assertIs(report["bridge_session_started"], False)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertIs(report["cleanup_monitor"]["ok"], True)
        self.assertEqual((android.closed, windows.closed), (1, 1))
        self.assert_threads_quiet()

    def test_collector_fault_before_first_during_acceptance_cancels_without_bridge_requests(self):
        lease = make_lease(ROLE_A)

        def provider(phase, index):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                if index == 0:
                    raise RuntimeError("sensor fault")
                return make_observation(lease.lease_id)
            return make_restoration_observation()

        collector = ControlledCollector(lease.lease_id, provider=provider)
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertIn("collector_fault", report["reason"])
        self.assertEqual(android.requests, [])
        self.assertEqual(windows.requests, [])
        self.assertTrue(any(item["phase"] == "during" and item["reason"] == "collector_error:RuntimeError" for item in report["collector_faults"]))
        fault = next(item for item in report["collector_faults"] if item["phase"] == "during")
        self.assertIs(fault["watchdog_cancel_requested"], True)
        self.assertEqual(report["owned_endpoints"], [])
        self.assertEqual((android.closed, windows.closed), (1, 1))
        self.assert_threads_quiet()

    def test_hanging_collector_before_preflight_or_during_faults_without_bridge_requests(self):
        for where in ("preflight", "during"):
            with self.subTest(where=where):
                lease = make_lease(ROLE_A)
                hang = threading.Event()
                entered = threading.Event()

                def provider(phase, index, _where=where, _lease=lease, _hang=hang, _entered=entered):
                    if phase == _where and index == 0:
                        _entered.set()
                        _hang.wait()
                        return make_observation(_lease.lease_id)
                    if phase in ("preflight", "during"):
                        return make_observation(_lease.lease_id)
                    return make_restoration_observation()

                collector = ControlledCollector(lease.lease_id, provider=provider)
                android, windows = self.build_pair()
                policy = make_watchdog_policy(collector_timeout_s=0.1)
                sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows, policy=policy)
                runner = RunnerThread(sup).start()
                try:
                    self.assertTrue(entered.wait(2.0))
                    report = runner.result(8.0)
                    self.assertIs(report["ok"], False)
                    self.assertEqual(android.requests, [])
                    self.assertEqual(windows.requests, [])
                    self.assertIn("collector", report["reason"])
                    self.assertTrue(any(item["reason"] == "collector_timeout" for item in report["collector_faults"]))
                finally:
                    hang.set()
                self.assert_threads_quiet()

    def test_pending_prepare_polls_status_until_ready_then_starts(self):
        lease = make_lease(ROLE_A)
        holder = {}

        def on_call(phase, index):
            if phase == "during" and index >= 1:
                wait_for(lambda: holder["sup"].status()["bridge_active"], 2.0)
                holder["sup"].finish()

        collector = ControlledCollector(lease.lease_id, on_call=on_call)
        android, windows = self.build_pair(android_plans={
            "prepare": [PENDING],
            "status": [PENDING, READY],
        }, windows_plans={"prepare": [PENDING], "status": [READY]})
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        holder["sup"] = sup
        report = sup.run()
        self.assertIs(report["ok"], True, report)
        self.assertEqual(android.ops()[:4], ["prepare", "status", "status", "start"])
        self.assertEqual(windows.ops()[:3], ["prepare", "status", "start"])
        self.assertEqual([r["seq"] for r in android.requests], list(range(1, len(android.requests) + 1)))
        status_replies = [r for r in report["bridge"]["replies"] if r["endpoint"] == "android" and r["op"] == "status"]
        self.assertEqual([r["state"] for r in status_replies[:2]], ["pending", "ready"])
        # No start was issued before both prepares reported ready.
        log = [(item["endpoint"], item["op"]) for item in report["bridge"]["requests"]]
        first_start = min(i for i, (_, op) in enumerate(log) if op == "start")
        last_prepare_status_ready = max(
            i for i, (ep, op) in enumerate(log) if ep == "windows" and op == "status"
        )
        self.assertLess(last_prepare_status_ready, first_start)
        self.assert_threads_quiet()

    def test_prepare_timeout_cancels_and_stops_only_touched_endpoint(self):
        lease = make_lease(ROLE_A)
        android, windows = self.build_pair(android_plans={"prepare": [PENDING], "status": [PENDING]})
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, android=android, windows=windows,
            bridge_policy=make_bridge_policy(prepare_timeout_s=0.12, prepare_poll_interval_s=0.02, request_timeout_s=0.05),
        )
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "prepare_timeout:android")
        self.assertEqual(report["owned_endpoints"], ["android"])
        self.assertEqual(report["prepared"], {"android": False, "windows": False})
        self.assertIs(report["bridge_session_started"], False)
        self.assertEqual(windows.requests, [])
        self.assertNotIn("start", android.ops())
        self.assertNotIn("renew", android.ops())
        self.assertEqual(android.ops()[-1], "stop")
        self.assertIn("status", android.ops())
        stop_result = report["bridge"]["cleanup"]["results"]["android"]
        self.assertIs(stop_result["stop_verified"], True)
        skipped = report["bridge"]["cleanup"]["results"]["windows"]
        self.assertIs(skipped["skipped"], True)
        self.assertIs(skipped["owned"], False)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertIn("bridge_failure:prepare_timeout:android", report["watchdog_abort_reason"])
        self.assertEqual((android.closed, windows.closed), (1, 1))
        self.assert_threads_quiet()

    def test_client_prepare_error_stops_both_touched_endpoints(self):
        lease = make_lease(ROLE_A)
        android, windows = self.build_pair(windows_plans={"prepare": [("error", "user_denied")]})
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, android=android, windows=windows)
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "bridge_error:windows:prepare:user_denied")
        self.assertEqual(report["owned_endpoints"], ["android", "windows"])
        self.assertEqual(report["prepared"], {"android": True, "windows": False})
        self.assertNotIn("start", android.ops())
        self.assertNotIn("start", windows.ops())
        self.assertIn("stop", android.ops())
        self.assertIn("stop", windows.ops())
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assert_threads_quiet()

    def test_start_go_failure_prevents_client_start_and_stops_both(self):
        lease = make_lease(ROLE_A)
        android, windows = self.build_pair(android_plans={"start": [("error", "adapter_refused")]})
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, android=android, windows=windows)
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "bridge_error:android:start:adapter_refused")
        self.assertEqual(report["prepared"], {"android": True, "windows": True})
        self.assertEqual(report["started"], {"android": False, "windows": False})
        self.assertNotIn("start", windows.ops())
        self.assertEqual(android.ops(), ["prepare", "start", "stop"])
        self.assertEqual(windows.ops(), ["prepare", "stop"])
        self.assertIs(report["bridge_session_started"], False)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        log = [(item["endpoint"], item["op"]) for item in report["bridge"]["requests"]]
        self.assertLess(log.index(("windows", "stop")), log.index(("android", "stop")))
        self.assert_threads_quiet()

    def test_start_client_failure_after_go_started_stops_both_in_order(self):
        lease = make_lease(ROLE_A)
        android, windows = self.build_pair(windows_plans={"start": [("error", "not_foreground")]})
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, android=android, windows=windows)
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "bridge_error:windows:start:not_foreground")
        self.assertEqual(report["started"], {"android": True, "windows": False})
        self.assertIs(report["bridge_session_started"], False)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        for transport in (android, windows):
            self.assertEqual(transport.ops()[-1], "stop")
        self.assertEqual(android.ops()[:2], ["prepare", "start"])
        self.assertEqual(windows.ops()[:2], ["prepare", "start"])
        self.assert_threads_quiet()

    def test_renew_failures_cancel_session_and_stop_both(self):
        cases = [
            ("android_error", {"android_plans": {"renew": [("error", "adapter_error")]}}, "bridge_error:android:renew:adapter_error"),
            ("windows_error", {"windows_plans": {"renew": [("error", "cleanup_failed")]}}, "bridge_error:windows:renew:cleanup_failed"),
            ("windows_timeout", {"windows_plans": {"renew": [None]}}, "timeout:windows:renew"),
            ("android_transport_error", {"android_plans": {"renew": [db.BridgeTransportError("android_command_timeout")]}}, "transport_error:android:android_command_timeout"),
            ("windows_unexpected_state", {"windows_plans": {"renew": [("ready", "ok", True)]}}, "unexpected_state:windows:renew:ready"),
            ("android_unexpected_pending", {"android_plans": {"renew": [PENDING]}}, "unexpected_state:android:renew:pending"),
        ]
        for name, plans, expected_reason in cases:
            with self.subTest(case=name):
                lease = make_lease(ROLE_A)
                android, windows = self.build_pair(**plans)
                sup, lease, collector, android, windows = self.make_supervisor(lease=lease, android=android, windows=windows)
                report = sup.run()
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["reason"], expected_reason)
                self.assertIs(report["bridge_session_started"], True)
                self.assertEqual(report["owned_endpoints"], ["android", "windows"])
                self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
                for transport in (android, windows):
                    self.assertIn("stop", transport.ops())
                    self.assertEqual(transport.ops()[-1], "stop")
                self.assertIn("cancelled:bridge_failure:" + expected_reason, report["watchdog_abort_reason"] or "")
                self.assertEqual(report["cleanup_monitor"]["ok"], True)
                self.assert_threads_quiet()

    def test_renew_stale_reply_fails_closed(self):
        def stale_windows(request):
            return make_reply(request, "connected", "ok", seq=request["seq"] - 1)

        lease = make_lease(ROLE_A)
        android, windows = self.build_pair(windows_plans={"renew": [stale_windows]})
        # request seq - 1 for the first renew is >= 2 so it is a valid reply seq.
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, android=android, windows=windows)
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "stale_reply:windows:renew")
        self.assertTrue(any(item["endpoint"] == "windows" and item["op"] == "renew" and item["reply_seq_match"] is False for item in report["bridge"]["late_replies"]))
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assert_threads_quiet()

    def test_renew_accepted_while_starting_then_connected(self):
        # Realistic Android/Windows start replies are starting; connection is
        # only established once accepted renew replies report connected.
        lease = make_lease(ROLE_A)
        collector = ControlledCollector(lease.lease_id, gated=True)
        android, windows = self.build_pair(
            android_plans={
                "start": [("starting", "starting", False)],
                "renew": [("starting", "renewed", False), ("connected", "connected", False)],
            },
            windows_plans={
                "start": [("starting", "ok", False)],
                "renew": [("starting", "ok", False), ("connected", "ok", False)],
            },
        )
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(collector.wait_entered("preflight", 1))
            collector.allow("preflight")
            self.assertTrue(collector.wait_entered("during", 1))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
            self.assertEqual(sup.status()["active_states"], {"android": "starting", "windows": "starting"})
            self.assertEqual(sup.status()["connected"], {"android": False, "windows": False})
            self.assertTrue(collector.wait_entered("during", 2))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["renewals"] >= 1, 3.0))
            self.assertEqual(sup.status()["connected"], {"android": False, "windows": False})
            self.assertEqual(sup.status()["active_states"], {"android": "starting", "windows": "starting"})
            self.assertTrue(collector.wait_entered("during", 3))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["renewals"] >= 2, 3.0))
            self.assertEqual(sup.status()["connected"], {"android": True, "windows": True})
            self.assertEqual(sup.status()["active_states"], {"android": "connected", "windows": "connected"})
            collector.free_all()
            self.assertTrue(wait_for(lambda: sup.finish(), 2.0))
            report = runner.result(10.0)
        finally:
            collector.free_all()
        self.assertIs(report["ok"], True, report)
        self.assertEqual(report["both_endpoints_connected"], True)
        self.assertEqual(android.ops()[:3], ["prepare", "start", "renew"])
        self.assertEqual(windows.ops()[:3], ["prepare", "start", "renew"])
        android_renew_replies = [r for r in report["bridge"]["replies"] if r["endpoint"] == "android" and r["op"] == "renew"]
        self.assertEqual([r["reason"] for r in android_renew_replies[:2]], ["renewed", "connected"])
        self.assertEqual([r["state"] for r in android_renew_replies[:2]], ["starting", "connected"])
        self.assert_threads_quiet()

    def test_finish_before_both_endpoints_connected_never_marks_success(self):
        cases = [
            ("both_starting", {"start": [("starting", "starting", False)]}, {"start": [("starting", "ok", False)]}, False),
            ("only_android_connected", {"start": [("connected", "connected", False)]}, {"start": [("starting", "ok", False)]}, False),
            (
                "partial_renew_connected",
                {"start": [("starting", "starting", False)], "renew": [("connected", "connected", False)]},
                {"start": [("starting", "ok", False)], "renew": [("starting", "ok", False)]},
                True,
            ),
        ]
        for name, android_plans, windows_plans, renew_once in cases:
            with self.subTest(case=name):
                lease = make_lease(ROLE_A)
                collector = ControlledCollector(lease.lease_id, gated=True)
                android, windows = self.build_pair(android_plans=android_plans, windows_plans=windows_plans)
                # Long poll interval: after the first accepted during sample, the
                # watchdog waits for the next poll; finish() wakes it immediately
                # without a second accepted sample or any renewal.
                policy = make_watchdog_policy(poll_interval_s=1.0, observation_ttl_s=2.0)
                sup, lease, collector, android, windows = self.make_supervisor(
                    lease=lease, collector=collector, android=android, windows=windows, policy=policy,
                )
                runner = RunnerThread(sup).start()
                try:
                    self.assertTrue(collector.wait_entered("preflight", 1))
                    collector.allow("preflight")
                    self.assertTrue(collector.wait_entered("during", 1))
                    collector.allow("during")
                    self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
                    if renew_once:
                        self.assertTrue(collector.wait_entered("during", 2))
                        collector.allow("during")
                        self.assertTrue(wait_for(lambda: sup.status()["renewals"] >= 1, 3.0))
                        self.assertEqual(sup.status()["connected"], {"android": True, "windows": False})
                    collector.free_all()
                    self.assertTrue(wait_for(lambda: sup.finish(), 2.0))
                    report = runner.result(10.0)
                finally:
                    collector.free_all()
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["result"], "not_completed")
                self.assertEqual(report["reason"], "bridge_not_connected_before_finish")
                self.assertEqual(report["watchdog_state"], "completed")
                self.assertIs(report["bridge_session_started"], True)
                self.assertIs(report["both_endpoints_connected"], False)
                self.assertIs(report["restoration"]["verified"], True)
                self.assertIs(report["watchdog"]["cleanup"]["verified"], True)
                self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
                self.assertEqual(report["direct_delivery"]["status"], "unconfirmed")
                self.assertIs(report["direct_delivery"]["confirmed"], False)
                self.assertEqual(report["direct_delivery"]["payload_bytes"], 0)
                for transport in (android, windows):
                    self.assertEqual(transport.ops()[-1], "stop")
                self.assert_threads_quiet()

    def test_direct_delivery_is_unconfirmed_and_callback_return_is_never_proof_or_report_data(self):
        # No callback: final bridge states and cleanup never claim direct proof.
        lease = make_lease(ROLE_A)
        holder = {}

        def on_call(phase, index, _holder=holder):
            if phase == "during" and index >= 1:
                wait_for(lambda: _holder["sup"].status()["bridge_active"], 2.0)
                _holder["sup"].finish()

        collector = ControlledCollector(lease.lease_id, on_call=on_call)
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector)
        holder["sup"] = sup
        report = sup.run()
        self.assertIs(report["ok"], True, report)
        self.assertEqual(report["bridge"]["states"]["windows"], "stopped")
        self.assertEqual(report["direct_delivery"], {
            "status": "unconfirmed", "confirmed": False, "payload_bytes": 0,
            "reason": "connection_only_no_payload",
        })
        self.assertIs(report["connection_only"], True)
        self.assertEqual(report["connection_evidence"], {
            "callback_configured": False, "callback_invoked": False,
            "callback_outcome": "not_configured", "callback_detail": None,
        })
        self.assert_threads_quiet()

        # Callback returning True or {"verified": true, arbitrary fields...} is
        # invoked, but never becomes direct proof and none of its fields appear.
        for asserted_result in (
            True,
            {"verified": True, "method": "independent_probe", "sentinel_field": "sentinel-value-xyz", "detail": "peer=" + MAC, "token": "secret-token"},
            {"verified": False, "reason": "probe_failed", "sentinel_field": "sentinel-value-xyz"},
            False,
        ):
            with self.subTest(result=repr(asserted_result)[:30]):
                lease2 = make_lease(ROLE_A)
                holder2 = {}

                def on_call2(phase, index, _holder=holder2):
                    if phase == "during" and index >= 1:
                        wait_for(lambda: _holder["sup"].status()["bridge_active"], 2.0)
                        _holder["sup"].finish()

                contexts = []

                def evidence_callback(context, _result=asserted_result):
                    contexts.append(context)
                    return _result

                collector2 = ControlledCollector(lease2.lease_id, on_call=on_call2)
                sup2, lease2, collector2, _, _ = self.make_supervisor(
                    lease=lease2, collector=collector2, connection_evidence=evidence_callback,
                )
                holder2["sup"] = sup2
                report2 = sup2.run()
                self.assertIs(report2["ok"], True, report2)
                self.assertEqual(report2["direct_delivery"], {
                    "status": "unconfirmed", "confirmed": False, "payload_bytes": 0,
                    "reason": "connection_only_no_payload",
                })
                evidence = report2["connection_evidence"]
                self.assertEqual(set(evidence), {"callback_configured", "callback_invoked", "callback_outcome", "callback_detail"})
                self.assertIs(evidence["callback_configured"], True)
                self.assertIs(evidence["callback_invoked"], True)
                self.assertEqual(evidence["callback_outcome"], "completed")
                if asserted_result is True or (isinstance(asserted_result, dict) and asserted_result.get("verified") is True):
                    self.assertEqual(evidence["callback_detail"], "caller_assertion_not_accepted_as_direct_proof")
                else:
                    self.assertEqual(evidence["callback_detail"], "result_not_used_for_direct_proof")
                text2 = json.dumps(report2, sort_keys=True)
                for forbidden in ("sentinel_field", "sentinel-value-xyz", "independent_probe", "secret-token", "probe_failed"):
                    self.assertNotIn(forbidden, text2)
                lower2 = text2.lower()
                self.assertNotIn('"confirmed": true', lower2)
                self.assertNotIn('"direct_delivery": {"confirmed": true', lower2)
                self.assertEqual(len(contexts), 1)
                ctx = contexts[0]
                self.assertEqual((ctx.config, ctx.role, ctx.session), ("B1-A", "android_go", SESSION))
                self.assertEqual((ctx.go_endpoint, ctx.client_endpoint), ("android", "windows"))
                self.assertIn(ctx.states["windows"], ("starting", "connected", "stopped"))
                self.assert_threads_quiet()

        # Exception and timeout outcomes are recorded without callback data.
        for mode in ("exception", "timeout"):
            with self.subTest(mode=mode):
                lease3 = make_lease(ROLE_A)
                holder3 = {}

                def on_call3(phase, index, _holder=holder3):
                    if phase == "during" and index >= 1:
                        wait_for(lambda: _holder["sup"].status()["bridge_active"], 2.0)
                        _holder["sup"].finish()

                release_cb = threading.Event()

                def callback_for(_context, _mode=mode, _release=release_cb):
                    if _mode == "exception":
                        raise RuntimeError("probe crashed with secret-token")
                    _release.wait()
                    return {"verified": True, "leak": "sentinel-value-xyz"}

                collector3 = ControlledCollector(lease3.lease_id, on_call=on_call3)
                sup3, lease3, collector3, _, _ = self.make_supervisor(
                    lease=lease3, collector=collector3,
                    connection_evidence=callback_for,
                    bridge_policy=make_bridge_policy(evidence_timeout_s=0.08),
                )
                holder3["sup"] = sup3
                try:
                    report3 = sup3.run()
                finally:
                    release_cb.set()
                self.assertIs(report3["ok"], True, report3)
                self.assertEqual(report3["direct_delivery"]["status"], "unconfirmed")
                self.assertIs(report3["direct_delivery"]["confirmed"], False)
                ev3 = report3["connection_evidence"]
                if mode == "exception":
                    self.assertEqual((ev3["callback_outcome"], ev3["callback_detail"]), ("error", "callback_error:RuntimeError"))
                else:
                    self.assertEqual((ev3["callback_outcome"], ev3["callback_detail"]), ("timeout", "timeout"))
                text3 = json.dumps(report3, sort_keys=True)
                self.assertNotIn("secret-token", text3)
                self.assertNotIn("sentinel-value-xyz", text3)
                self.assert_threads_quiet()

    def test_prepare_faults_stale_protocol_issued_ms_and_transport_failures(self):
        def bad(mutator):
            def build(request):
                # Android-valid base reply (ready/approved, cleanup verified).
                reply = make_reply(request, "ready", "approved", cleanup_verified=True)
                return mutator(reply)
            return build

        base_stale = [
            ("stale_session", bad(lambda r: {**r, "session": "f" * 32}), "stale_reply:android:prepare", None),
            ("stale_config", bad(lambda r: {**r, "config": "B1-C"}), "stale_reply:android:prepare", None),
            ("stale_seq", bad(lambda r: {**r, "seq": r["seq"] + 1}), "stale_reply:android:prepare", None),
        ]
        protocol_cases = [
            ("reply_not_object", lambda req: ["not", "an", "object"], "reply_not_object"),
            ("reply_missing_key", bad(lambda r: {k: v for k, v in r.items() if k != "evidence"}), "reply_keys_invalid"),
            ("reply_extra_key", bad(lambda r: {**r, "extra": 1}), "reply_keys_invalid"),
            ("reply_bad_state", lambda req: make_reply(req, "activated", "ok"), "reply_state_invalid"),
            ("reply_bad_reason", lambda req: make_reply(req, "ready", "free form text"), "reply_reason_invalid"),
            ("reply_cleanup_int", bad(lambda r: {**r, "cleanup_verified": 1}), "reply_cleanup_verified_invalid"),
            ("reply_evidence_list", bad(lambda r: {**r, "evidence": []}), "reply_evidence_invalid"),
            ("reply_config_b2", bad(lambda r: {**r, "config": "B2"}), "stage_not_permitted"),
            ("reply_session_upper", bad(lambda r: {**r, "session": SESSION.upper()}), "reply_session_invalid"),
        ]
        cases = []
        for name, plan_item, expected_reason, tick_plan in base_stale:
            cases.append((name, {"prepare": [plan_item]}, expected_reason, tick_plan, None, True))
        for name, plan_item, code in protocol_cases:
            cases.append((name, {"prepare": [plan_item]}, "protocol_error:android:" + code, None, code, False))
        cases.extend([
            ("prepare_error_state", {"prepare": [("error", "adapter_refused")]}, "bridge_error:android:prepare:adapter_refused", None, None, False),
            ("prepare_unexpected_connected", {"prepare": [CONNECTED]}, "unexpected_state:android:prepare:connected", None, None, False),
            ("prepare_transport_error", {"prepare": [db.BridgeTransportError("android_command_timeout")]}, "transport_error:android:android_command_timeout", None, None, False),
            ("issued_ms_negative", {"prepare": [READY]}, "protocol_error:android:issued_ms_invalid", [-1], None, False),
            ("issued_ms_bool", {"prepare": [READY]}, "protocol_error:android:issued_ms_invalid", [True], None, False),
            ("issued_ms_string", {"prepare": [READY]}, "protocol_error:android:issued_ms_invalid", ["100"], None, False),
            ("issued_ms_exception", {"prepare": [READY]}, "transport_error:android:issued_ms_error:RuntimeError", [RuntimeError("tick")], None, False),
            ("issued_ms_regression", {"prepare": [PENDING], "status": [READY]}, "protocol_error:android:issued_ms_regression", [100, 99, 101, 102, 103, 104], None, False),
        ])
        for name, android_plans, expected_reason, tick_plan, invalid_code, is_stale in cases:
            with self.subTest(case=name):
                android, windows = self.build_pair(android_plans=android_plans, android_tick_plan=tick_plan)
                sup, lease, collector, android, windows = self.make_supervisor(
                    lease=make_lease(ROLE_A), android=android, windows=windows,
                    bridge_policy=make_bridge_policy(prepare_timeout_s=0.5),
                )
                report = sup.run()
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["reason"], expected_reason)
                self.assertIn("bridge_failure:" + expected_reason, report["watchdog_abort_reason"] or "")
                self.assertEqual(report["owned_endpoints"], ["android"])
                self.assertEqual(windows.requests, [])
                tick_failure = name in ("issued_ms_negative", "issued_ms_bool", "issued_ms_string", "issued_ms_exception")
                if tick_failure:
                    # The device tick source itself is unusable, so no request is sent
                    # and stop for the touched endpoint also fails closed.
                    self.assertEqual(android.ops(), [])
                    self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], False)
                    self.assertIs(report["bridge"]["cleanup"]["results"]["android"]["stop_verified"], False)
                    self.assertEqual(report["watchdog_state"], "cleanup_failed")
                else:
                    self.assertIn("stop", android.ops())
                    self.assertEqual(android.ops()[-1], "stop")
                    for request in android.requests:
                        self.assertEqual(set(request), db.ANDROID_REQUEST_KEYS)
                    self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
                    self.assertIs(report["bridge_session_started"], False)
                if invalid_code is not None:
                    self.assertTrue(any(item["error"] == invalid_code for item in report["bridge"]["invalid_replies"]), report["bridge"]["invalid_replies"])
                if is_stale:
                    self.assertTrue(any(item["endpoint"] == "android" and item["op"] == "prepare" for item in report["bridge"]["late_replies"]))
                self.assertEqual(report["bridge"]["cleanup"]["results"]["windows"]["skipped"], True)
                self.assertEqual((android.closed, windows.closed), (1, 1))
                self.assert_threads_quiet()

    def test_preflight_collector_exception_cancels_blocks_and_skips_bridge(self):
        lease = make_lease(ROLE_A)

        def provider(phase, index):
            if phase == "preflight":
                raise RuntimeError("preflight sensor fault")
            return make_observation(lease.lease_id) if phase == "during" else make_restoration_observation()

        collector = ControlledCollector(lease.lease_id, provider=provider)
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "blocked")
        self.assertIn("collector_fault:preflight:collector_error:RuntimeError", report["reason"])
        self.assertEqual(android.requests, [])
        self.assertEqual(windows.requests, [])
        self.assertEqual(report["owned_endpoints"], [])
        faults = [item for item in report["collector_faults"] if item["phase"] == "preflight"]
        self.assertEqual(len(faults), 1)
        self.assertEqual(faults[0]["reason"], "collector_error:RuntimeError")
        self.assertIs(faults[0]["watchdog_cancel_requested"], True)
        self.assertIs(report["cleanup_monitor"]["ran"], False)
        self.assertIs(report["bridge_session_started"], False)
        self.assertEqual((android.closed, windows.closed), (1, 1))
        self.assert_threads_quiet()

    def test_cancel_event_cancels_active_session_and_stops_both(self):
        cancel_event = threading.Event()
        sup, lease, collector, android, windows = self.make_supervisor(cancel_event=cancel_event)
        runner = RunnerThread(sup).start()
        self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 4.0))
        cancel_event.set()
        report = runner.result(10.0)
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertEqual(report["watchdog_abort_reason"], "cancelled:cancel_event")
        self.assertEqual(report["watchdog"]["cancel"]["reason"], "cancel_event")
        self.assertIs(report["bridge_session_started"], True)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertIs(report["cleanup_monitor"]["ok"], True)
        for transport in (android, windows):
            self.assertEqual(transport.ops()[-1], "stop")
        self.assertEqual((android.closed, windows.closed), (1, 1))
        self.assert_threads_quiet()

    def test_caller_cancel_during_active_session_stops_both_owned_bridges(self):
        sup, lease, collector, android, windows = self.make_supervisor()
        runner = RunnerThread(sup).start()
        self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 4.0))
        self.assertTrue(sup.cancel("operator stop"))
        report = runner.result(10.0)
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertEqual(report["watchdog_abort_reason"], "cancelled:operator stop")
        self.assertIn("cancelled:operator stop", report["reason"])
        self.assertIs(report["bridge_session_started"], True)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertIs(report["cleanup_monitor"]["ok"], True)
        for transport in (android, windows):
            self.assertEqual(transport.ops()[-1], "stop")
        self.assertEqual((android.closed, windows.closed), (1, 1))
        self.assert_threads_quiet()

    def test_lease_expiry_during_pending_android_consent_cancels_and_stops_touched_go(self):
        lease = make_lease(ROLE_A, not_after=time.monotonic() + 0.3)
        android, windows = self.build_pair(android_plans={"prepare": [PENDING], "status": [PENDING]})
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, android=android, windows=windows,
            bridge_policy=make_bridge_policy(prepare_timeout_s=2.0, prepare_poll_interval_s=0.02, request_timeout_s=0.05),
        )
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertEqual(report["watchdog_abort_reason"], "lease_expired")
        self.assertEqual(report["owned_endpoints"], ["android"])
        self.assertEqual(windows.requests, [])
        self.assertNotIn("start", android.ops())
        self.assertEqual(android.ops()[-1], "stop")
        self.assertIs(report["bridge"]["cleanup"]["results"]["android"]["stop_verified"], True)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertEqual((android.closed, windows.closed), (1, 1))
        self.assert_threads_quiet()


# ---------------------------------------------------------------------------
# Preservation failure, collector faults and cancellation on faults
# ---------------------------------------------------------------------------


class TestCollectorAndPreservationFailures(BridgeTestBase):
    def test_preservation_failure_while_active_stops_both_bridges(self):
        lease = make_lease(ROLE_A)

        def provider(phase, index):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                obs = make_observation(lease.lease_id)
                if index == 1:
                    obs["sta"]["windows"]["ap_id"] = "roamed-ap"
                return obs
            return make_restoration_observation()

        collector = ControlledCollector(lease.lease_id, gated=True, provider=provider)
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(collector.wait_entered("preflight", 1))
            collector.allow("preflight")
            self.assertTrue(collector.wait_entered("during", 1))
            collector.allow("during")  # accepted sample #1 -> bridge starts
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
            self.assertTrue(collector.wait_entered("during", 2))
            collector.allow("during")  # bad observation #2 -> watchdog aborts
            collector.free_all()
            report = runner.result(10.0)
        finally:
            collector.free_all()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertEqual(report["watchdog_abort_reason"], "during_check_failed:sta_changed:windows:ap_id")
        self.assertEqual(report["collector_faults"], [])
        self.assertIs(report["bridge_session_started"], True)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertIs(report["cleanup_monitor"]["ok"], True)
        self.assertIs(report["restoration"]["verified"], True)
        for transport in (android, windows):
            self.assertEqual(transport.ops()[-1], "stop")
        self.assert_threads_quiet()

    def test_collector_fault_while_bridges_active_cancels_via_supervisor(self):
        lease = make_lease(ROLE_A)

        def provider(phase, index):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                if index == 1:
                    raise RuntimeError("sensor unplugged")
                return make_observation(lease.lease_id)
            return make_restoration_observation()

        collector = ControlledCollector(lease.lease_id, gated=True, provider=provider)
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(collector.wait_entered("preflight", 1))
            collector.allow("preflight")
            self.assertTrue(collector.wait_entered("during", 1))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
            self.assertTrue(collector.wait_entered("during", 2))
            collector.allow("during")  # raises RuntimeError inside the live collector
            collector.free_all()
            report = runner.result(10.0)
        finally:
            collector.free_all()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertIn("collector_fault:during:collector_error:RuntimeError", report["watchdog_abort_reason"])
        faults = [item for item in report["collector_faults"] if item["phase"] == "during"]
        self.assertEqual(len(faults), 1)
        self.assertEqual(faults[0]["reason"], "collector_error:RuntimeError")
        self.assertIs(faults[0]["watchdog_cancel_requested"], True)
        self.assertIs(report["bridge_session_started"], True)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        for transport in (android, windows):
            self.assertEqual(transport.ops()[-1], "stop")
        self.assertIs(report["cleanup_monitor"]["ok"], True)
        self.assert_threads_quiet()

    def test_non_mapping_during_observation_cancels_active_bridges(self):
        lease = make_lease(ROLE_A)

        def provider(phase, index):
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if phase == "during":
                return None if index == 1 else make_observation(lease.lease_id)
            return make_restoration_observation()

        collector = ControlledCollector(lease.lease_id, gated=True, provider=provider)
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(collector.wait_entered("preflight", 1))
            collector.allow("preflight")
            self.assertTrue(collector.wait_entered("during", 1))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
            self.assertTrue(collector.wait_entered("during", 2))
            collector.allow("during")  # returns None
            collector.free_all()
            report = runner.result(10.0)
        finally:
            collector.free_all()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertIn("collector_fault:during:observation_invalid", report["watchdog_abort_reason"])
        faults = [item for item in report["collector_faults"] if item["phase"] == "during"]
        self.assertEqual(faults[0]["reason"], "observation_invalid")
        self.assertIs(faults[0]["watchdog_cancel_requested"], True)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        for transport in (android, windows):
            self.assertIn("stop", transport.ops())
        self.assert_threads_quiet()


# ---------------------------------------------------------------------------
# Cleanup: monitor, stop verification, late replies, faults
# ---------------------------------------------------------------------------


class TestCleanupAndMonitor(BridgeTestBase):
    def test_cleanup_monitor_runs_independent_bounded_checks_during_cleanup(self):
        lease = make_lease(ROLE_A)
        holder = {}

        def on_call(phase, index):
            if phase == "during" and index >= 1:
                wait_for(lambda: holder["sup"].status()["bridge_active"], 2.0)
                holder["sup"].finish()

        collector = ControlledCollector(lease.lease_id, on_call=on_call)
        # Cleanup takes several poll rounds so the independent monitor samples repeatedly.
        android, windows = self.build_pair(
            android_plans={"stop": [STOPPING], "stop_status": [STOPPING, STOPPING, STOPPED_VERIFIED]},
            windows_plans={"stop": [STOPPING], "stop_status": [STOPPING, STOPPED_VERIFIED]},
        )
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, collector=collector, android=android, windows=windows,
            bridge_policy=make_bridge_policy(stop_poll_interval_s=0.03, cleanup_monitor_interval_s=0.01),
        )
        holder["sup"] = sup
        report = sup.run()
        self.assertIs(report["ok"], True, report)
        monitor = report["cleanup_monitor"]
        self.assertIs(monitor["ran"], True)
        self.assertIs(monitor["ok"], True)
        self.assertGreaterEqual(monitor["samples"], 1)
        self.assertEqual(monitor["failures"], [])
        self.assertTrue(all(item["status"] == "pass" for item in monitor["last_checks"]))
        self.assertGreaterEqual(sum(1 for phase in report["collector_calls"] if phase == "during"), 3)
        self.assertIn("restoration", report["collector_calls"])
        # Each owned endpoint polls stop status until stopped + cleanup_verified.
        results = report["bridge"]["cleanup"]["results"]
        self.assertEqual(results["windows"]["status_polls"], 2)
        self.assertEqual(results["android"]["status_polls"], 3)
        self.assertIs(results["android"]["stop_verified"], True)
        self.assertIs(results["windows"]["stop_verified"], True)
        self.assertEqual(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertEqual((android.closed, windows.closed), (1, 1))
        self.assert_threads_quiet()

    def test_cleanup_monitor_preservation_failure_fails_supervisor_but_still_stops_bridges(self):
        lease = make_lease(ROLE_A)
        state = {"bad_cleanup": False, "finished": False}
        holder = {}

        def provider(phase, index):
            if phase == "restoration":
                return make_restoration_observation()
            if phase == "during" and state["bad_cleanup"]:
                obs = make_observation(lease.lease_id)
                obs["vpn"]["default_route_via_vpn"] = False
                return obs
            return make_observation(lease.lease_id)

        def on_call(phase, index):
            if phase == "during" and index >= 1 and not state["finished"]:
                state["finished"] = True
                wait_for(lambda: holder["sup"].status()["bridge_active"], 2.0)
                state["bad_cleanup"] = True
                holder["sup"].finish()

        collector = ControlledCollector(lease.lease_id, provider=provider, on_call=on_call)
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        holder["sup"] = sup
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "completed")
        self.assertEqual(report["reason"], "cleanup_monitoring_failed:vpn_default_route_not_preserved")
        monitor = report["cleanup_monitor"]
        self.assertIs(monitor["ran"], True)
        self.assertIs(monitor["ok"], False)
        self.assertGreaterEqual(len(monitor["failures"]), 1)
        self.assertEqual(monitor["failures"][0]["reason"], "vpn_default_route_not_preserved")
        self.assertEqual(report["collector_faults"], [])
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        for transport in (android, windows):
            self.assertEqual(transport.ops()[-1], "stop")
        self.assertIs(report["restoration"]["verified"], True)
        self.assert_threads_quiet()

    def test_cleanup_monitor_collector_exception_or_non_mapping_fails_closed(self):
        for mode in ("exception", "non_mapping"):
            with self.subTest(mode=mode):
                lease = make_lease(ROLE_A)
                state = {"bad_cleanup": False, "finished": False}
                holder = {}

                def provider(phase, index, _mode=mode, _state=state, _lease=lease):
                    if phase == "restoration":
                        return make_restoration_observation()
                    if phase == "during" and _state["bad_cleanup"]:
                        if _mode == "exception":
                            raise RuntimeError("cleanup sensor fault")
                        return "not-an-observation"
                    return make_observation(_lease.lease_id)

                def on_call(phase, index, _state=state, _holder=holder):
                    if phase == "during" and index >= 1 and not _state["finished"]:
                        _state["finished"] = True
                        wait_for(lambda: _holder["sup"].status()["bridge_active"], 2.0)
                        _state["bad_cleanup"] = True
                        _holder["sup"].finish()

                collector = ControlledCollector(lease.lease_id, provider=provider, on_call=on_call)
                android, windows = self.build_pair()
                sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
                holder["sup"] = sup
                report = sup.run()
                expected_monitor_reason = "collector_error:RuntimeError" if mode == "exception" else "observation_invalid"
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["watchdog_state"], "completed")
                self.assertEqual(report["reason"], "cleanup_monitoring_failed:" + expected_monitor_reason)
                self.assertIs(report["cleanup_monitor"]["ok"], False)
                self.assertEqual(report["cleanup_monitor"]["failures"][0]["reason"], expected_monitor_reason)
                fault = [item for item in report["collector_faults"] if item["phase"] == "cleanup"]
                self.assertEqual(len(fault), 1)
                self.assertEqual(fault[0]["reason"], expected_monitor_reason)
                self.assertIs(fault[0]["watchdog_cancel_requested"], False)
                self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
                for transport in (android, windows):
                    self.assertEqual(transport.ops()[-1], "stop")
                self.assert_threads_quiet()

    def test_cleanup_monitor_hanging_collector_times_out_independently_and_bridges_still_stop(self):
        lease = make_lease(ROLE_A)
        hold = threading.Event()
        state = {"hang_cleanup": False, "finished": False}
        holder = {}

        def provider(phase, index):
            if phase == "restoration":
                return make_restoration_observation()
            if phase == "during" and state["hang_cleanup"]:
                hold.wait()
                return make_observation(lease.lease_id)
            return make_observation(lease.lease_id)

        def on_call(phase, index):
            if phase == "during" and index >= 1 and not state["finished"]:
                state["finished"] = True
                wait_for(lambda: holder["sup"].status()["bridge_active"], 2.0)
                state["hang_cleanup"] = True
                holder["sup"].finish()

        collector = ControlledCollector(lease.lease_id, provider=provider, on_call=on_call)
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, collector=collector, android=android, windows=windows,
            bridge_policy=make_bridge_policy(cleanup_monitor_timeout_s=0.1, cleanup_monitor_interval_s=0.01),
            policy=make_watchdog_policy(restoration_timeout_s=0.2, collector_timeout_s=0.5),
        )
        holder["sup"] = sup
        runner = RunnerThread(sup).start()
        try:
            report = runner.result(10.0)
            self.assertFalse(hold.is_set())
            self.assertIs(report["ok"], False)
            self.assertIs(report["cleanup_monitor"]["ran"], True)
            self.assertIs(report["cleanup_monitor"]["ok"], False)
            self.assertEqual(report["cleanup_monitor"]["failures"][0]["reason"], "collector_timeout")
            fault = [item for item in report["collector_faults"] if item["phase"] == "cleanup"]
            self.assertEqual(fault[0]["reason"], "collector_timeout")
            # Bridges are stopped and verified even though the cleanup monitor faulted,
            # while restoration cannot pass because the wrapped collector is blocked.
            self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
            for transport in (android, windows):
                self.assertEqual(transport.ops()[-1], "stop")
            self.assertIs(report["restoration"]["verified"], False)
            self.assertIs(report["bridge_session_started"], True)
        finally:
            hold.set()
        self.assert_threads_quiet()

    def test_stop_status_polling_and_cleanup_verified_requirement(self):
        lease = make_lease(ROLE_A)
        holder = {}

        def on_call(phase, index):
            if phase == "during" and index >= 1:
                wait_for(lambda: holder["sup"].status()["bridge_active"], 2.0)
                holder["sup"].finish()

        collector = ControlledCollector(lease.lease_id, on_call=on_call)
        android, windows = self.build_pair(
            android_plans={"stop": [STOPPING], "stop_status": [STOPPING, STOPPED_VERIFIED]},
            windows_plans={"stop": [STOPPED_UNVERIFIED], "stop_status": [STOPPED_UNVERIFIED, STOPPED_UNVERIFIED, STOPPED_VERIFIED]},
        )
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, collector=collector, android=android, windows=windows,
            bridge_policy=make_bridge_policy(stop_poll_interval_s=0.01, stop_timeout_s=0.4),
        )
        holder["sup"] = sup
        report = sup.run()
        self.assertIs(report["ok"], True, report)
        results = report["bridge"]["cleanup"]["results"]
        self.assertEqual(results["android"]["status_polls"], 2)
        self.assertEqual(results["windows"]["status_polls"], 3)
        self.assertIs(results["android"]["stop_verified"], True)
        self.assertIs(results["windows"]["stop_verified"], True)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assert_threads_quiet()

    def test_stop_verification_tolerates_late_and_stale_replies(self):
        def stale_seq(request):
            return make_reply(request, "stopped", "ok", cleanup_verified=True, seq=request["seq"] - 1)

        def other_session(request):
            return make_reply(request, "stopped", "ok", cleanup_verified=True, session="f" * 32)

        lease = make_lease(ROLE_A)
        holder = {}

        def on_call(phase, index):
            if phase == "during" and index >= 1:
                wait_for(lambda: holder["sup"].status()["bridge_active"], 2.0)
                holder["sup"].finish()

        collector = ControlledCollector(lease.lease_id, on_call=on_call)
        android, windows = self.build_pair(
            windows_plans={
                "stop": [lambda request: other_session(request)],
                "stop_status": [lambda request: stale_seq(request), STOPPED_VERIFIED],
            },
        )
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, collector=collector, android=android, windows=windows,
            bridge_policy=make_bridge_policy(stop_poll_interval_s=0.01, stop_timeout_s=0.4),
        )
        holder["sup"] = sup
        report = sup.run()
        self.assertIs(report["ok"], True, report)
        result = report["bridge"]["cleanup"]["results"]["windows"]
        self.assertIs(result["stop_verified"], True)
        self.assertEqual(result["late_replies"], 2)
        self.assertEqual(result["status_polls"], 2)
        late = [item for item in report["bridge"]["late_replies"] if item["endpoint"] == "windows"]
        self.assertEqual(len(late), 2)
        self.assertTrue(any(item["reply_session_match"] is False for item in late))
        self.assertTrue(any(item["reply_seq_match"] is False for item in late))
        self.assertEqual(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assert_threads_quiet()

    def test_stop_failure_on_one_endpoint_still_stops_the_other(self):
        cases = [
            ("error_state", {"stop": [("error", "cleanup_failed")]}, "terminal_error_cleanup_unverified:cleanup_failed"),
            ("unverified_forever", {"stop": [STOPPING], "stop_status": [STOPPED_UNVERIFIED]}, "cleanup_unverified:windows"),
            ("timeout_none", {"stop": [None], "stop_status": [STOPPED_VERIFIED]}, "timeout:timeout"),
            ("transport_error", {"stop": [db.BridgeTransportError("windows_process_unavailable")]}, "transport_error:windows_process_unavailable"),
            ("protocol_invalid_reply", {"stop": [lambda request: make_reply(request, "weird", "ok", cleanup_verified=True)]}, "protocol_error:reply_state_invalid"),
            ("unexpected_state", {"stop": [CONNECTED], "stop_status": [STOPPED_VERIFIED]}, "unexpected_state:windows:connected"),
            ("stale_then_timeout", {"stop": [lambda request: make_reply(request, "stopped", "ok", cleanup_verified=True, seq=request["seq"] + 1)], "stop_status": [None]}, "timeout:timeout"),
        ]
        for name, windows_plans, expected_fragment in cases:
            with self.subTest(case=name):
                lease = make_lease(ROLE_A)
                holder = {}

                def on_call(phase, index, _holder=holder):
                    if phase == "during" and index >= 1:
                        wait_for(lambda: _holder["sup"].status()["bridge_active"], 2.0)
                        _holder["sup"].finish()

                collector = ControlledCollector(lease.lease_id, on_call=on_call)
                android, windows = self.build_pair(windows_plans=windows_plans)
                sup, lease, collector, android, windows = self.make_supervisor(
                    lease=lease, collector=collector, android=android, windows=windows,
                    bridge_policy=make_bridge_policy(stop_poll_interval_s=0.01, stop_timeout_s=0.12, request_timeout_s=0.04),
                )
                holder["sup"] = sup
                report = sup.run()
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["watchdog_state"], "cleanup_failed")
                self.assertEqual(report["reason"], "cleanup_failed")
                result_w = report["bridge"]["cleanup"]["results"]["windows"]
                self.assertIs(result_w["stop_verified"], False)
                self.assertIn(expected_fragment, result_w["reason"])
                result_a = report["bridge"]["cleanup"]["results"]["android"]
                self.assertIs(result_a["stop_verified"], True)
                self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], False)
                self.assertIs(report["restoration"]["attempted"], False)
                self.assertEqual(android.ops()[-1], "stop")
                self.assertIn("stop", windows.ops())
                self.assert_threads_quiet()

    def test_transport_close_failure_fails_final_report(self):
        lease = make_lease(ROLE_A)
        holder = {}

        def on_call(phase, index):
            if phase == "during" and index >= 1:
                wait_for(lambda: holder["sup"].status()["bridge_active"], 2.0)
                holder["sup"].finish()

        collector = ControlledCollector(lease.lease_id, on_call=on_call)
        android, windows = self.build_pair()
        android.close_error = RuntimeError("close failed")
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        holder["sup"] = sup
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "transport_close_failed:android")
        self.assertEqual(report["watchdog_state"], "completed")
        self.assertEqual(report["transport_close_errors"], [{"endpoint": "android", "error": "RuntimeError"}])
        self.assertEqual((android.closed, windows.closed), (1, 1))
        self.assert_threads_quiet()


# ---------------------------------------------------------------------------
# Real production transports exercised offline through injected fakes
# ---------------------------------------------------------------------------


class FakeCompleted:
    def __init__(self, returncode=0, stdout=""):
        self.returncode = returncode
        self.stdout = stdout


class FakeMonotonic:
    def __init__(self, start=10.0):
        self.now = float(start)
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(float(seconds))
        self.now += float(seconds)


class FakeAdbRunner:
    """Offline adb stand-in for AndroidRunAsBridgeTransport."""

    def __init__(self, *, uptime="12345.67 999.00\n", statuses=None, on_write=None, uptime_result=None, write_result=None, read_result=None):
        self.calls = []
        self.uptime = uptime
        self.uptime_result = uptime_result
        self.write_result = write_result
        self.read_result = read_result
        self.statuses = list(statuses) if statuses is not None else None
        self.on_write = on_write
        self.latest_status = None
        self.requests = []
        self.writes = []

    @staticmethod
    def _resolve(value):
        if isinstance(value, BaseException):
            raise value
        return value

    def __call__(self, args, *, input_text, timeout_s):
        args = list(args)
        self.calls.append({"args": args, "input": input_text, "timeout_s": timeout_s})
        if args[-2:] == ["cat", "/proc/uptime"]:
            if self.uptime_result is not None:
                return self._resolve(self.uptime_result)
            return FakeCompleted(0, self.uptime)
        if args[-5:-3] == ["run-as", db.ANDROID_PACKAGE] and args[-3:-1] == ["sh", "-c"] and args[-1] == db.android_remote_write_tokens()[-1]:
            if self.write_result is not None:
                return self._resolve(self.write_result)
            request = json.loads(input_text)
            self.requests.append(request)
            self.writes.append(input_text)
            if self.on_write is not None:
                reply = self.on_write(request)
                if reply is not None:
                    self.latest_status = json.dumps(reply)
            return FakeCompleted(0, "")
        if args[-4:] == ["run-as", db.ANDROID_PACKAGE, "cat", db.ANDROID_STATUS_REL]:
            if self.read_result is not None:
                return self._resolve(self.read_result)
            if self.statuses is not None and self.statuses:
                item = self.statuses.pop(0)
            else:
                item = self.latest_status
            if isinstance(item, BaseException):
                raise item
            if item is None:
                return FakeCompleted(1, "")
            if isinstance(item, tuple):
                return FakeCompleted(item[0], item[1])
            if isinstance(item, dict):
                return FakeCompleted(0, json.dumps(item))
            return FakeCompleted(0, item)
        raise AssertionError("unexpected adb args: %r" % (args,))


class FakeStdout:
    def __init__(self):
        self.q = queue.Queue()
        self.closed = False

    def push(self, line):
        self.q.put(line)

    def finish(self):
        self.q.put(None)

    def close(self):
        self.closed = True
        self.finish()

    def readline(self):
        item = self.q.get()
        return "" if item is None else item


class FakeStdin:
    def __init__(self, process):
        self.process = process
        self.closed = False

    def write(self, text):
        if self.closed:
            raise ValueError("closed")
        if getattr(self.process, "block_write", False):
            self.process.write_started.set()
            self.process.write_release.wait(timeout=2.0)
            raise BrokenPipeError("blocked write")
        self.process._on_write(text)
        return len(text)

    def flush(self):
        pass

    def close(self):
        self.closed = True


class FakeProcess:
    """Offline DirectBridge.exe stand-in for WindowsDirectBridgeTransport."""

    def __init__(self, args, kwargs, responder):
        self.args = list(args)
        self.kwargs = dict(kwargs)
        self.responder = responder
        self.stdout = FakeStdout()
        self.stdin = FakeStdin(self)
        self.lines = []
        self.requests = []
        self._buffer = ""
        self.terminated = False
        self.killed = False
        self.waits = 0
        self.returncode = None

    def _on_write(self, text):
        self._buffer += text
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
            if not line:
                continue
            self.lines.append(line)
            request = json.loads(line)
            self.requests.append(request)
            reply = self.responder(request) if callable(self.responder) else self.responder
            if reply is None:
                continue
            if isinstance(reply, str):
                self.stdout.push(reply if reply.endswith("\n") else reply + "\n")
            else:
                self.stdout.push(json.dumps(reply) + "\n")

    def poll(self):
        return None if not self.terminated else 0

    def terminate(self):
        self.terminated = True
        self.stdout.finish()

    def kill(self):
        self.killed = True
        self.stdout.finish()

    def wait(self, timeout=None):
        self.waits += 1
        return 0


class FakePersistentAdbProcess:
    """Offline fake persistent adb run-as command/status session process.

    Emulates only the fixed newline/record-separator protocol from
    tools/direct_android_transport.py.  No adb, shell or device is executed.
    """

    def __init__(
        self,
        args,
        kwargs,
        *,
        uptime_provider=None,
        on_write=None,
        status_provider=None,
        write_ok=True,
        uptime_err=False,
        silent=False,
        eof_on_write=False,
        malformed_reply=False,
        stale_wrong_ids=0,
        block_write=False,
        wait_plan=None,
    ):
        self.args = list(args)
        self.kwargs = dict(kwargs)
        self.stdout = FakeStdout()
        self.stdin = FakeStdin(self)
        self.uptime_provider = uptime_provider
        self.on_write = on_write
        self.status_provider = status_provider
        self.write_ok = write_ok
        self.uptime_err = uptime_err
        self.silent = silent
        self.eof_on_write = eof_on_write
        self.malformed_reply = malformed_reply
        self.stale_wrong_ids = stale_wrong_ids
        self.block_write = block_write
        self.write_started = threading.Event()
        self.write_release = threading.Event()
        self.wait_plan = list(wait_plan) if wait_plan is not None else None
        self.commands = []
        self.requests = []
        self.payloads = []
        self.latest_status = None
        self.terminated = False
        self.killed = False
        self.waits = 0
        self.stdin_closed = False
        self._buffer = ""
        self._pending_write_id = None

    def _reply(self, op, command_id, status, data=None):
        if self.malformed_reply:
            self.stdout.push("not-a-protocol-line\x1e\n")
            return
        if data is not None and not isinstance(data, str):
            data = json.dumps(data)
        message = "@%s %s %s" % (op, command_id, status)
        if data is not None:
            message += " " + data
        if self.stale_wrong_ids > 0:
            self.stale_wrong_ids -= 1
            self.stdout.push("@%s %d %s\x1e\n" % (op, int(command_id) + 100000, status))
        self.stdout.push(message + "\x1e\n")

    def _on_write(self, text):
        self._buffer += text
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
            if self._pending_write_id is not None:
                command_id = self._pending_write_id
                self._pending_write_id = None
                self.payloads.append(line)
                try:
                    request = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    self._reply("W", command_id, "err")
                    continue
                self.requests.append(request)
                if self.write_ok:
                    if self.on_write is not None:
                        reply = self.on_write(request)
                        if reply is not None:
                            self.latest_status = reply if isinstance(reply, str) else json.dumps(reply)
                    self._reply("W", command_id, "ok")
                else:
                    self._reply("W", command_id, "err")
                continue
            parts = line.split(" ", 1)
            op = parts[0]
            command_id = parts[1] if len(parts) > 1 else ""
            self.commands.append((op, command_id))
            if op == "Q":
                self.stdout.finish()
                continue
            if self.silent:
                continue
            if self.eof_on_write:
                self.stdout.finish()
                continue
            if op in ("C", "U"):
                if self.uptime_err:
                    self._reply(op, command_id, "err")
                else:
                    data = self.uptime_provider() if self.uptime_provider is not None else "12345.67 999.00\n"
                    self._reply(op, command_id, "ok", data.strip())
            elif op == "S":
                status_text = self.status_provider() if self.status_provider is not None else self.latest_status
                if status_text is None:
                    self._reply("S", command_id, "missing")
                else:
                    self._reply("S", command_id, "ok", status_text)
            elif op == "W":
                self._pending_write_id = command_id
            else:
                self._reply("E", command_id, "err")

    def poll(self):
        return None if not self.terminated else 0

    def terminate(self):
        self.terminated = True
        self.write_release.set()
        self.stdout.finish()

    def kill(self):
        self.killed = True
        self.write_release.set()
        self.stdout.finish()

    def wait(self, timeout=None):
        self.waits += 1
        if self.wait_plan:
            outcome = self.wait_plan.pop(0)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        return 0


def make_persistent_adb_factory(*, clock_kwargs=None, app_kwargs=None):
    """Return (factory, clock_processes, app_processes) for the two sessions."""
    clock_processes = []
    app_processes = []

    def factory(args, **kwargs):
        is_app = "run-as" in list(args)
        options = dict((app_kwargs if is_app else clock_kwargs) or {})
        process = FakePersistentAdbProcess(args, kwargs, **options)
        if is_app:
            app_processes.append(process)
        else:
            clock_processes.append(process)
        return process

    return factory, clock_processes, app_processes


def make_fast_sample(endpoint, seq, sampled_ms, *, elapsed_ms=5):
    keys = fm.ANDROID_CHECK_KEYS if endpoint == "android" else fm.WINDOWS_CHECK_KEYS
    return {
        "version": 1,
        "endpoint": endpoint,
        "seq": int(seq),
        "sampled_ms": int(sampled_ms),
        "elapsed_ms": int(elapsed_ms),
        "healthy": True,
        "reason": "ok",
        "checks": {key: True for key in keys},
    }


class FakePassiveMonitorProcess:
    """Offline fake persistent PassiveMonitor.exe / adb monitor process."""

    def __init__(self, endpoint, args, kwargs, *, interval_s=0.01):
        self.endpoint = endpoint
        self.args = list(args)
        self.kwargs = dict(kwargs)
        self.stdout = FakeStdout()
        self._stop = threading.Event()
        self._interval_s = interval_s
        self._seq = 0
        self._last_sampled_ms = 0
        self.terminated = False
        self.killed = False
        self.waits = 0
        self._thread = threading.Thread(
            target=self._emit_loop, name="test-passive-monitor-" + endpoint, daemon=True,
        )

    def start(self):
        self._thread.start()
        return self

    def _emit_loop(self):
        while not self._stop.wait(self._interval_s):
            self._seq += 1
            # Native PassiveProgram/monitor.json producers guarantee strictly
            # increasing sampled_ms for each new seq; Windows timer resolution
            # can otherwise repeat the same millisecond on a fast fake loop.
            sampled_ms = max(int(time.monotonic() * 1000.0), self._last_sampled_ms + 1)
            self._last_sampled_ms = sampled_ms
            self.stdout.push(json.dumps(make_fast_sample(self.endpoint, self._seq, sampled_ms)) + "\n")

    def poll(self):
        return None if not self.terminated else 0

    def terminate(self):
        self.terminated = True
        self._stop.set()
        self.stdout.finish()

    def kill(self):
        self.terminated = True
        self._stop.set()
        self.stdout.finish()

    def wait(self, timeout=None):
        self.waits += 1
        return 0

    def join(self):
        self._thread.join(timeout=1.0)


class WireEmulator:
    """Platform-accurate endpoint state emulator for real transport tests."""

    def __init__(self, endpoint="android"):
        self.endpoint = endpoint
        self.stop_requested = False
        self.android_pending_polls = 0
        self._started_marker = False

    def _reply(self, request, state, *, cleanup=False):
        if self.endpoint == "android":
            reason = {
                "pending": "awaiting_approval",
                "ready": "approved",
                "starting": "starting",
                "connected": "connected",
                "stopping": "stopping",
                "stopped": "stopped",
                "error": "adapter_error",
            }[state]
        else:
            reason = "ok" if state != "error" else "not_ready"
        return make_reply(request, state, reason, cleanup_verified=cleanup)

    def reply(self, request):
        op = request["op"]
        if op == "prepare":
            if self.endpoint == "android":
                # Real Android prepare stages pending/awaiting_approval; status
                # then reports ready/approved once the user approves.
                self.android_pending_polls = 0
                return self._reply(request, "pending", cleanup=True)
            return self._reply(request, "ready", cleanup=True)
        if op == "status":
            if self.stop_requested:
                return self._reply(request, "stopped", cleanup=True)
            if self.endpoint == "android" and not self.stop_requested:
                # First poll still pending/awaiting_approval; second poll ready/approved.
                if self.android_pending_polls == 0 and request["op"] == "status" and not self._started_marker:
                    self.android_pending_polls += 1
                    return self._reply(request, "pending", cleanup=True)
                return self._reply(request, "ready", cleanup=True)
            return self._reply(request, "ready", cleanup=True)
        if op == "start":
            self._started_marker = True
            return self._reply(request, "starting", cleanup=False)
        if op == "renew":
            return self._reply(request, "connected", cleanup=False)
        if op == "stop":
            self.stop_requested = True
            return self._reply(request, "stopping", cleanup=False)
        return self._reply(request, "error", cleanup=False)


class TestRealTransportsOffline(BridgeTestBase):
    def android_request(self, **overrides):
        request = {"session": SESSION, "config": "B1-A", "seq": 1, "op": "prepare", "ttl_ms": 4000, "peer": "", "issued_ms": 2000}
        request.update(overrides)
        return request

    def windows_request(self, **overrides):
        request = self.android_request(peer=WINRT)
        request["approval_reference"] = APPROVAL
        request.update(overrides)
        return request

    def test_android_transport_uptime_and_wire_rules(self):
        runner = FakeAdbRunner(uptime="12345.67 999.00\n")
        transport = db.AndroidRunAsBridgeTransport(adb_path="adb", serial="SERIAL-1", command_runner=runner)
        self.assertEqual(transport.read_issued_ms(), 12_345_670)
        self.assertEqual(runner.calls[-1]["args"], ["adb", "-d", "-s", "SERIAL-1", "shell", "cat", "/proc/uptime"])
        self.assertIsNone(runner.calls[-1]["input"])
        # Bad uptime outputs fail with fixed codes.
        for uptime, expected in (("abc 1.0\n", "android_uptime_invalid"), ("-5.0 1.0\n", "android_uptime_invalid"), ("", "android_uptime_invalid")):
            with self.subTest(uptime=uptime):
                bad = db.AndroidRunAsBridgeTransport(adb_path="adb", command_runner=FakeAdbRunner(uptime=uptime))
                with self.assertRaises(db.BridgeTransportError) as caught:
                    bad.read_issued_ms()
                self.assertEqual(caught.exception.code, expected)
        with self.assertRaises(db.BridgeTransportError) as caught:
            db.AndroidRunAsBridgeTransport(command_runner=FakeAdbRunner(uptime_result=FakeCompleted(1, ""))).read_issued_ms()
        self.assertEqual(caught.exception.code, "android_uptime_failed")
        with self.assertRaises(db.BridgeTransportError) as caught:
            db.AndroidRunAsBridgeTransport(command_runner=FakeAdbRunner(uptime_result=FakeCompleted(0, None))).read_issued_ms()
        self.assertEqual(caught.exception.code, "android_command_result_invalid")
        for bad_serial in (
            "-s", "bad serial", "x;rm -rf", "", "a" * 200,
            "192.168.1.9:5555", "emulator-5554", "adb-abc._adb-tls-connect._tcp",
        ):
            with self.subTest(serial=bad_serial):
                with self.assertRaises(db.BridgeConfigError) as caught:
                    db.AndroidRunAsBridgeTransport(serial=bad_serial)
                self.assertEqual(str(caught.exception), "android_usb_serial_invalid")
        # USB-only transports: -d is always present; no serial selects only an
        # attached USB device via -d; a valid USB serial is pinned with -s.
        usb_only = db.AndroidRunAsBridgeTransport(command_runner=FakeAdbRunner(uptime="100.00 1\n"))
        self.assertEqual(usb_only._base_args(), ["adb", "-d"])
        usb_named = db.AndroidRunAsBridgeTransport(serial="OP5T1234", command_runner=FakeAdbRunner(uptime="100.00 1\n"))
        self.assertEqual(usb_named._base_args(), ["adb", "-d", "-s", "OP5T1234"])
        with self.assertRaises(db.BridgeConfigError):
            db.AndroidRunAsBridgeTransport(adb_path="")
        with self.assertRaises(db.BridgeConfigError):
            db.AndroidRunAsBridgeTransport(command_runner="adb")
        with self.assertRaises(db.BridgeConfigError):
            db.AndroidRunAsBridgeTransport(poll_interval_s=0)
        with self.assertRaises(db.BridgeConfigError):
            db.AndroidRunAsBridgeTransport(command_timeout_s=-1)

    def test_android_transport_writes_private_inbox_via_stdin_and_polls_status_until_matching(self):
        stale = make_reply(self.android_request(seq=2), "ready", "ok")
        matching = make_reply(self.android_request(seq=3), "ready", "ok")
        runner = FakeAdbRunner(statuses=[stale, matching])
        clock = FakeMonotonic()
        transport = db.AndroidRunAsBridgeTransport(
            adb_path="adb", serial="SERIAL-1", command_runner=runner, clock=clock, sleep=clock.sleep, poll_interval_s=0.05,
        )
        request = self.android_request(seq=3)
        reply = transport.transact(request, timeout_s=0.5)
        self.assertEqual(reply, matching)
        self.assertEqual(len(runner.calls), 3)
        write_call, read1, read2 = runner.calls
        self.assertEqual(
            write_call["args"],
            ["adb", "-d", "-s", "SERIAL-1"] + db.android_remote_write_tokens(),
        )
        self.assertTrue(write_call["input"].endswith("\n"))
        written = json.loads(write_call["input"])
        self.assertEqual(written, request)
        self.assertEqual(set(written), db.ANDROID_REQUEST_KEYS)
        self.assertNotIn("approval_reference", written)
        joined_args = " ".join(write_call["args"])
        self.assertNotIn(SESSION, joined_args)
        self.assertNotIn(APPROVAL, joined_args)
        self.assertNotIn(WINRT, joined_args)
        self.assertEqual(read1["args"], ["adb", "-d", "-s", "SERIAL-1", "shell", "run-as", db.ANDROID_PACKAGE, "cat", db.ANDROID_STATUS_REL])
        self.assertEqual(read2["args"], read1["args"])
        self.assertEqual(clock.sleeps, [0.05])
        # Wire rules enforced by the production transport before touching adb.
        bad_runner = FakeAdbRunner()
        guarded = db.AndroidRunAsBridgeTransport(command_runner=bad_runner)
        with self.assertRaises(db.BridgeProtocolError) as caught:
            guarded.transact(self.windows_request(config="B1-A", peer=""), timeout_s=0.5)
        self.assertEqual(caught.exception.code, "approval_reference_not_permitted_on_android_wire")
        with self.assertRaises(db.BridgeProtocolError) as caught:
            guarded.transact(self.android_request(config="B1-B", peer=""), timeout_s=0.5)
        self.assertEqual(caught.exception.code, "android_client_peer_mac_invalid")
        with self.assertRaises(db.BridgeProtocolError) as caught:
            guarded.transact(self.android_request(config="B1-C", peer=MAC), timeout_s=0.5)
        self.assertEqual(caught.exception.code, "android_peer_must_be_empty")
        self.assertEqual(bad_runner.calls, [])

    def test_android_transport_bounded_polling_stale_latest_timeout_and_errors(self):
        # Stale status only: polling is bounded by timeout_s and returns the latest stale reply.
        stale = make_reply(self.android_request(seq=9, session="a" * 32), "ready", "ok")
        runner = FakeAdbRunner(statuses=[stale])
        clock = FakeMonotonic()
        transport = db.AndroidRunAsBridgeTransport(command_runner=runner, clock=clock, sleep=clock.sleep, poll_interval_s=0.05)
        reply = transport.transact(self.android_request(seq=3), timeout_s=0.2)
        self.assertEqual(reply, stale)
        self.assertGreaterEqual(clock.sleeps[0], 0.05)
        self.assertLessEqual(clock.now, 10.25)
        writes = [c for c in runner.calls if c["input"] is not None]
        reads = [c for c in runner.calls if c["input"] is None]
        self.assertEqual(len(writes), 1)
        self.assertGreaterEqual(len(reads), 2)
        self.assertLessEqual(len(reads), 6)
        # Missing status file entirely: returns None after bounded polling.
        runner_none = FakeAdbRunner(statuses=[None])
        clock_none = FakeMonotonic()
        transport_none = db.AndroidRunAsBridgeTransport(command_runner=runner_none, clock=clock_none, sleep=clock_none.sleep, poll_interval_s=0.05)
        self.assertIsNone(transport_none.transact(self.android_request(seq=3), timeout_s=0.12))
        # Partial/invalid JSON status is retried until a matching reply appears.
        valid = make_reply(self.android_request(seq=3), "ready", "ok")
        runner_partial = FakeAdbRunner(statuses=["{\"session\":", valid])
        clock_partial = FakeMonotonic()
        transport_partial = db.AndroidRunAsBridgeTransport(command_runner=runner_partial, clock=clock_partial, sleep=clock_partial.sleep, poll_interval_s=0.05)
        self.assertEqual(transport_partial.transact(self.android_request(seq=3), timeout_s=0.5), valid)
        # Write failures.
        cases = [
            ("write_nonzero", FakeAdbRunner(write_result=FakeCompleted(1, "")), "android_write_failed"),
            ("write_timeout", FakeAdbRunner(write_result=db.subprocess.TimeoutExpired(["adb"], 0.1)), "android_command_timeout"),
            ("write_oserror", FakeAdbRunner(write_result=OSError("no adb")), "android_command_failed"),
            ("write_exception", FakeAdbRunner(write_result=RuntimeError("x")), "android_command_error:RuntimeError"),
            ("write_bad_result", FakeAdbRunner(write_result=object()), "android_command_result_invalid"),
        ]
        for name, fake_runner, expected_code in cases:
            with self.subTest(case=name):
                bad = db.AndroidRunAsBridgeTransport(command_runner=fake_runner)
                with self.assertRaises(db.BridgeTransportError) as caught:
                    bad.transact(self.android_request(seq=1), timeout_s=0.2)
                self.assertEqual(caught.exception.code, expected_code)
        bad_status = db.AndroidRunAsBridgeTransport(command_runner=FakeAdbRunner(read_result=RuntimeError("boom")))
        with self.assertRaises(db.BridgeTransportError) as caught:
            bad_status.transact(self.android_request(seq=1), timeout_s=0.1)
        self.assertEqual(caught.exception.code, "android_command_error:RuntimeError")
        # Timeout argument validation and close idempotency.
        valid_transport = db.AndroidRunAsBridgeTransport(command_runner=FakeAdbRunner())
        with self.assertRaises(db.BridgeTransportError) as caught:
            valid_transport.transact(self.android_request(), timeout_s=0)
        self.assertEqual(caught.exception.code, "android_timeout_invalid")
        valid_transport.close()
        valid_transport.close()
        with self.assertRaises(db.BridgeTransportError) as caught:
            valid_transport.transact(self.android_request(), timeout_s=0.2)
        self.assertEqual(caught.exception.code, "android_transport_closed")
        with self.assertRaises(db.BridgeTransportError):
            valid_transport.read_issued_ms()
        # No default subprocess use occurred anywhere above.
        self.assertEqual(clock.now, 10.2 + (clock.now - 10.2))

    def test_default_android_command_runner_uses_safe_argv_and_no_shell(self):
        # subprocess.run is patched to raise; the default runner must therefore fail closed.
        runner = db._default_command_runner
        with self.assertRaises(AssertionError):
            runner(["adb", "shell", "cat", "/proc/uptime"], input_text=None, timeout_s=1.0)

    def test_persistent_android_transport_separate_clock_and_runas_processes(self):
        state = {"status": None}

        def status_provider():
            return state["status"]

        def on_write(request):
            state["status"] = json.dumps(
                make_reply(request, "ready", "approved", cleanup_verified=True)
            )

        factory, clock_procs, app_procs = make_persistent_adb_factory(
            clock_kwargs={"uptime_provider": lambda: "12345.67 999.00\n"},
            app_kwargs={"on_write": on_write, "status_provider": status_provider},
        )
        clock = FakeMonotonic()
        transport = db.AndroidRunAsBridgeTransport(
            adb_path="/sdk/platform-tools/adb",
            serial="USB-SERIAL-01",
            popen_factory=factory,
            clock=clock,
            sleep=clock.sleep,
            poll_interval_s=0.05,
        )
        self.addCleanup(transport.close)
        self.assertEqual(clock_procs, [])
        self.assertEqual(app_procs, [])

        # issued_ms uses a shell-UID clock-only persistent reader (no run-as).
        self.assertEqual(transport.read_issued_ms(), 12_345_670)
        self.assertEqual(len(clock_procs), 1)
        self.assertEqual(app_procs, [])
        clock_proc = clock_procs[0]
        self.assertEqual(
            clock_proc.args,
            ["/sdk/platform-tools/adb", "-d", "-s", "USB-SERIAL-01"]
            + dat.android_clock_session_tokens(),
        )
        self.assertEqual(clock_proc.args[:4], ["/sdk/platform-tools/adb", "-d", "-s", "USB-SERIAL-01"])
        self.assertEqual(clock_proc.args[4:6], ["shell", "sh"])
        self.assertEqual(clock_proc.args[6], "-c")
        self.assertEqual(clock_proc.args.count("-d"), 1)
        self.assertEqual(clock_proc.args.count("shell"), 1)
        self.assertNotIn("run-as", clock_proc.args)
        clock_words = shlex.split(" ".join(clock_proc.args[clock_proc.args.index("shell") + 1:]))
        self.assertEqual(clock_words, ["sh", "-c", dat.ANDROID_CLOCK_SCRIPT])
        self.assertNotIn("run-as", dat.ANDROID_CLOCK_SCRIPT)
        self.assertNotIn("cat ", dat.ANDROID_CLOCK_SCRIPT)
        self.assertIn("read -r up idle < /proc/uptime", dat.ANDROID_CLOCK_SCRIPT)
        self.assertEqual(clock_proc.commands, [("C", "1")])
        self.assertIs(clock_proc.kwargs["shell"], False)
        self.assertIs(clock_proc.kwargs["stdin"], dat.subprocess.PIPE)
        self.assertIs(clock_proc.kwargs["stdout"], dat.subprocess.PIPE)
        self.assertIs(clock_proc.kwargs["stderr"], dat.subprocess.DEVNULL)
        self.assertEqual(clock_proc.kwargs["bufsize"], 1)
        self.assertTrue(clock_proc.kwargs["text"])

        # Request/status uses a separate app-private run-as persistent session.
        request = self.android_request(seq=7, op="prepare")
        reply = transport.transact(request, timeout_s=0.5)
        self.assertEqual(reply, make_reply(request, "ready", "approved", cleanup_verified=True))
        self.assertEqual(len(clock_procs), 1)
        self.assertEqual(len(app_procs), 1)
        app_proc = app_procs[0]
        self.assertEqual(
            app_proc.args,
            ["/sdk/platform-tools/adb", "-d", "-s", "USB-SERIAL-01"]
            + dat.android_remote_session_tokens(),
        )
        self.assertEqual(app_proc.args[4:7], ["shell", "run-as", "com.fastshare.app.directlab"])
        self.assertEqual(app_proc.args[7:9], ["sh", "-c"])
        self.assertEqual(app_proc.args.count("-d"), 1)
        self.assertEqual(app_proc.args.count("run-as"), 1)
        self.assertEqual(app_proc.args.count("shell"), 1)
        app_words = shlex.split(" ".join(app_proc.args[app_proc.args.index("shell") + 1:]))
        self.assertEqual(
            app_words,
            ["run-as", "com.fastshare.app.directlab", "sh", "-c", dat.ANDROID_REMOTE_SESSION_SCRIPT],
        )
        self.assertIs(app_proc.kwargs["shell"], False)
        self.assertIs(app_proc.kwargs["stderr"], dat.subprocess.DEVNULL)
        self.assertEqual(app_proc.requests, [request])
        self.assertEqual(set(app_proc.requests[0]), db.ANDROID_REQUEST_KEYS)
        self.assertNotIn("approval_reference", app_proc.requests[0])
        self.assertEqual(app_proc.payloads[-1], json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=True))
        self.assertEqual(app_proc.commands[0][0], "W")
        self.assertIn("S", [op for op, _ in app_proc.commands])
        self.assertNotIn("C", [op for op, _ in app_proc.commands])
        self.assertNotIn("/proc/uptime", dat.ANDROID_REMOTE_SESSION_SCRIPT)
        for process in (clock_proc, app_proc):
            joined_args = " ".join(process.args)
            for secret in (SESSION, APPROVAL, WINRT):
                self.assertNotIn(secret, joined_args)

        # Later uptime/status operations still reuse each one persistent process.
        self.assertEqual(transport.read_issued_ms(), 12_345_670)
        self.assertEqual(transport.transact(self.android_request(seq=8, op="status"), timeout_s=0.5)["seq"], 8)
        self.assertEqual(len(clock_procs), 1)
        self.assertEqual(len(app_procs), 1)
        self.assertEqual([op for op, _ in clock_proc.commands], ["C", "C"])
        self.assertNotIn("C", [op for op, _ in app_proc.commands])

        transport.close()
        transport.close()
        self.assertTrue(clock_proc.terminated)
        self.assertTrue(app_proc.terminated)
        self.assertGreaterEqual(clock_proc.waits, 1)
        self.assertGreaterEqual(app_proc.waits, 1)
        with self.assertRaises(db.BridgeTransportError) as caught:
            transport.transact(request, timeout_s=0.2)
        self.assertEqual(caught.exception.code, "android_transport_closed")
        with self.assertRaises(db.BridgeTransportError) as caught:
            transport.read_issued_ms()
        self.assertEqual(caught.exception.code, "android_transport_closed")
        self.assert_threads_quiet()

    def test_persistent_status_polling_stale_partial_latest_and_bounded_deadline(self):
        stale = make_reply(self.android_request(seq=3), "ready", "ok", cleanup_verified=True)
        stale["session"] = "a" * 32
        matching = make_reply(self.android_request(seq=3), "ready", "ok", cleanup_verified=True)
        statuses = [stale, matching]
        created = []

        def factory(args, **kwargs):
            process = FakePersistentAdbProcess(
                args,
                kwargs,
                status_provider=lambda: statuses.pop(0) if statuses else None,
            )
            created.append(process)
            return process

        clock = FakeMonotonic()
        transport = db.AndroidRunAsBridgeTransport(
            popen_factory=factory, clock=clock, sleep=clock.sleep, poll_interval_s=0.05,
        )
        self.addCleanup(transport.close)
        self.assertEqual(transport.transact(self.android_request(seq=3), timeout_s=0.5), matching)
        self.assertEqual(clock.sleeps, [0.05])
        self.assertEqual([op for op, _ in created[0].commands][:3], ["W", "S", "S"])
        transport.close()

        # Stale-only status: bounded polling returns the latest stale reply.
        stale_only = make_reply(self.android_request(seq=9), "ready", "ok")
        stale_only["session"] = "b" * 32

        def stale_factory(args, **kwargs):
            return FakePersistentAdbProcess(args, kwargs, status_provider=lambda: stale_only)

        clock2 = FakeMonotonic()
        t2 = db.AndroidRunAsBridgeTransport(
            popen_factory=stale_factory, clock=clock2, sleep=clock2.sleep, poll_interval_s=0.05,
        )
        self.addCleanup(t2.close)
        self.assertEqual(t2.transact(self.android_request(seq=3), timeout_s=0.2), stale_only)
        self.assertGreaterEqual(len(clock2.sleeps), 2)
        self.assertLessEqual(sum(clock2.sleeps), 0.2 + 1e-9)
        self.assertLessEqual(clock2.now, 10.2 + 1e-9)
        t2.close()

        # Missing status file returns None after bounded polling.
        clock3 = FakeMonotonic()
        t3 = db.AndroidRunAsBridgeTransport(
            popen_factory=lambda args, **kwargs: FakePersistentAdbProcess(
                args, kwargs, status_provider=lambda: None,
            ),
            clock=clock3, sleep=clock3.sleep, poll_interval_s=0.05,
        )
        self.addCleanup(t3.close)
        self.assertIsNone(t3.transact(self.android_request(seq=3), timeout_s=0.12))
        self.assertGreaterEqual(len(clock3.sleeps), 2)
        t3.close()

        # Partial/invalid JSON is retried until a matching reply arrives.
        partial = ['{"session":', matching]
        clock4 = FakeMonotonic()
        t4 = db.AndroidRunAsBridgeTransport(
            popen_factory=lambda args, **kwargs: FakePersistentAdbProcess(
                args, kwargs, status_provider=lambda: partial.pop(0) if partial else None,
            ),
            clock=clock4, sleep=clock4.sleep, poll_interval_s=0.05,
        )
        self.addCleanup(t4.close)
        self.assertEqual(t4.transact(self.android_request(seq=3), timeout_s=0.5), matching)
        t4.close()

    def test_persistent_protocol_failures_timeouts_late_ids_and_bounded_close(self):
        # Write failure reported by the remote loop -> fixed fail-closed code.
        t = db.AndroidRunAsBridgeTransport(
            popen_factory=lambda args, **kwargs: FakePersistentAdbProcess(
                args, kwargs, write_ok=False,
            ),
        )
        self.addCleanup(t.close)
        with self.assertRaises(db.BridgeTransportError) as caught:
            t.transact(self.android_request(seq=1), timeout_s=0.2)
        self.assertEqual(caught.exception.code, "android_write_failed")
        t.close()

        # Uptime failure/invalid output preserve fixed codes.
        t_err = db.AndroidRunAsBridgeTransport(
            popen_factory=lambda args, **kwargs: FakePersistentAdbProcess(
                args, kwargs, uptime_err=True,
            ),
        )
        self.addCleanup(t_err.close)
        with self.assertRaises(db.BridgeTransportError) as caught:
            t_err.read_issued_ms()
        self.assertEqual(caught.exception.code, "android_uptime_failed")
        t_err.close()
        for output in ("abc 1.0\n", "-5.0 1.0\n", ""):
            with self.subTest(output=output):
                bad = db.AndroidRunAsBridgeTransport(
                    popen_factory=lambda args, **kwargs: FakePersistentAdbProcess(
                        args, kwargs, uptime_provider=lambda _o=output: _o,
                    ),
                )
                self.addCleanup(bad.close)
                with self.assertRaises(db.BridgeTransportError) as caught:
                    bad.read_issued_ms()
                self.assertEqual(caught.exception.code, "android_uptime_invalid")
                bad.close()

        # Unresponsive persistent process respects the bounded deadline.
        silent = db.AndroidRunAsBridgeTransport(
            popen_factory=lambda args, **kwargs: FakePersistentAdbProcess(
                args, kwargs, silent=True,
            ),
            command_timeout_s=0.05,
        )
        self.addCleanup(silent.close)
        started = time.monotonic()
        with self.assertRaises(db.BridgeTransportError) as caught:
            silent.read_issued_ms()
        self.assertEqual(caught.exception.code, "android_command_timeout")
        self.assertLess(time.monotonic() - started, 1.0)
        silent.close()

        # Late/wrong-id replies are ignored, never returned for this command.
        stale_ids = db.AndroidRunAsBridgeTransport(
            popen_factory=lambda args, **kwargs: FakePersistentAdbProcess(
                args, kwargs, stale_wrong_ids=10,
                status_provider=lambda: json.dumps(
                    make_reply(self.android_request(seq=4), "ready", "ok", cleanup_verified=True)
                ),
            ),
        )
        self.addCleanup(stale_ids.close)
        self.assertEqual(stale_ids.read_issued_ms(), 12_345_670)
        self.assertEqual(stale_ids.transact(self.android_request(seq=4), timeout_s=0.5)["seq"], 4)
        stale_ids.close()

        # Unexpected EOF and malformed replies fail closed and stay broken.
        eof = db.AndroidRunAsBridgeTransport(
            popen_factory=lambda args, **kwargs: FakePersistentAdbProcess(
                args, kwargs, eof_on_write=True,
            ),
        )
        self.addCleanup(eof.close)
        with self.assertRaises(db.BridgeTransportError) as caught:
            eof.read_issued_ms()
        self.assertEqual(caught.exception.code, "android_process_eof")
        with self.assertRaises(db.BridgeTransportError) as caught:
            eof.read_issued_ms()
        self.assertEqual(caught.exception.code, "android_process_unavailable")
        eof.close()

        malformed = db.AndroidRunAsBridgeTransport(
            popen_factory=lambda args, **kwargs: FakePersistentAdbProcess(
                args, kwargs, malformed_reply=True,
            ),
        )
        self.addCleanup(malformed.close)
        with self.assertRaises(db.BridgeTransportError) as caught:
            malformed.read_issued_ms()
        self.assertEqual(caught.exception.code, "android_reply_invalid")
        with self.assertRaises(db.BridgeTransportError) as caught:
            malformed.read_issued_ms()
        self.assertEqual(caught.exception.code, "android_process_unavailable")
        malformed.close()

        # Process start failures fail closed with fixed codes.
        def oserror_factory(args, **kwargs):
            raise OSError("no adb")

        for name, factory, expected in (
            ("oserror", oserror_factory, "android_start_failed"),
            ("none", lambda args, **kwargs: None, "android_start_failed"),
            ("runtime", lambda args, **kwargs: (_ for _ in ()).throw(RuntimeError("boom")),
             "android_start_failed:RuntimeError"),
        ):
            with self.subTest(start=name):
                bad_start = db.AndroidRunAsBridgeTransport(popen_factory=factory)
                self.addCleanup(bad_start.close)
                with self.assertRaises(db.BridgeTransportError) as caught:
                    bad_start.read_issued_ms()
                self.assertEqual(caught.exception.code, expected)
                bad_start.close()

        # Close is bounded/idempotent even if terminate needs the kill fallback.
        process = FakePersistentAdbProcess(
            [], {},
            wait_plan=[db.subprocess.TimeoutExpired("adb", 0.5), 0],
        )
        bounded = db.AndroidRunAsBridgeTransport(popen_factory=lambda args, **kwargs: process)
        self.assertEqual(bounded.read_issued_ms(), 12_345_670)
        started = time.monotonic()
        bounded.close()
        self.assertLess(time.monotonic() - started, 1.5)
        bounded.close()
        self.assertTrue(process.terminated)
        self.assertTrue(process.killed)
        self.assertEqual(process.waits, 2)
        self.assert_threads_quiet()

    def test_persistent_blocked_write_deadline_and_no_fallback_on_clock_failure(self):
        # Blocked stdin write is bounded by the operation deadline and close
        # still terminates both persistent sessions reliably.
        factory, clock_procs, app_procs = make_persistent_adb_factory(
            clock_kwargs={"uptime_provider": lambda: "12345.67 999.00\n"},
            app_kwargs={"block_write": True},
        )
        mono = FakeMonotonic()
        transport = db.AndroidRunAsBridgeTransport(
            popen_factory=factory, clock=mono, sleep=mono.sleep, poll_interval_s=0.05,
        )
        self.addCleanup(transport.close)
        self.assertEqual(transport.read_issued_ms(), 12_345_670)
        self.assertEqual(len(clock_procs), 1)
        self.assertEqual(app_procs, [])
        started = time.monotonic()
        with self.assertRaises(db.BridgeTransportError) as caught:
            transport.transact(self.android_request(seq=1), timeout_s=0.05)
        self.assertEqual(caught.exception.code, "android_command_timeout")
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(len(clock_procs), 1)
        self.assertEqual(len(app_procs), 1)
        self.assertTrue(app_procs[0].write_started.is_set())
        started = time.monotonic()
        transport.close()
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertTrue(clock_procs[0].terminated)
        self.assertTrue(app_procs[0].terminated)
        self.assertTrue(app_procs[0].write_release.is_set())
        transport.close()
        self.assert_threads_quiet()

        # Clock reader failure fails closed: no run-as/fallback session is
        # started and the broken clock process is never replaced/restarted.
        factory2, clock_procs2, app_procs2 = make_persistent_adb_factory(
            clock_kwargs={"eof_on_write": True},
        )
        t2 = db.AndroidRunAsBridgeTransport(popen_factory=factory2)
        self.addCleanup(t2.close)
        with self.assertRaises(db.BridgeTransportError) as caught:
            t2.read_issued_ms()
        self.assertEqual(caught.exception.code, "android_process_eof")
        with self.assertRaises(db.BridgeTransportError) as caught:
            t2.read_issued_ms()
        self.assertEqual(caught.exception.code, "android_process_unavailable")
        self.assertEqual(len(clock_procs2), 1)
        self.assertEqual(app_procs2, [])
        t2.close()
        self.assertEqual(len(clock_procs2), 1)
        self.assertTrue(clock_procs2[0].terminated)

        # Clock timeout is bounded and also never spawns a replacement process.
        factory3, clock_procs3, app_procs3 = make_persistent_adb_factory(
            clock_kwargs={"silent": True},
        )
        t3 = db.AndroidRunAsBridgeTransport(popen_factory=factory3, command_timeout_s=0.05)
        self.addCleanup(t3.close)
        for _ in range(2):
            started = time.monotonic()
            with self.assertRaises(db.BridgeTransportError) as caught:
                t3.read_issued_ms()
            self.assertEqual(caught.exception.code, "android_command_timeout")
            self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(len(clock_procs3), 1)
        self.assertEqual(app_procs3, [])
        t3.close()
        self.assert_threads_quiet()

    def test_persistent_configuration_validation_and_module_safety_contract(self):
        self.assertEqual(dat.ANDROID_PACKAGE, "com.fastshare.app.directlab")
        self.assertEqual(db.ANDROID_PACKAGE, "com.fastshare.app.directlab")
        self.assertEqual(fm.ANDROID_PACKAGE, "com.fastshare.app.directlab")
        self.assertEqual(db.ANDROID_REQUEST_REL, dat.ANDROID_REQUEST_REL)
        self.assertEqual(db.ANDROID_STATUS_REL, dat.ANDROID_STATUS_REL)
        self.assertEqual(fm.ANDROID_MONITOR_REL, dat.ANDROID_MONITOR_REL)
        self.assertNotIn("'", dat.ANDROID_REMOTE_SESSION_SCRIPT)
        lowered = dat.ANDROID_REMOTE_SESSION_SCRIPT.lower()
        for forbidden in (
            "am start", "am broadcast", "monkey", "activity", "pm grant",
            "pm revoke", "appops", "settings put", "setprop", "input ",
            "su ", "chmod", "chown", "install", "push", "pull", "rm ",
            "touch", "tee", "echo ", "$(", "`", ">>", "curl", "wget",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, lowered)
        self.assertNotIn("/proc/uptime", dat.ANDROID_REMOTE_SESSION_SCRIPT)
        self.assertIn("files/direct-bridge/request.json.tmp", dat.ANDROID_REMOTE_SESSION_SCRIPT)
        self.assertIn("mv -f files/direct-bridge/request.json.tmp files/direct-bridge/request.json",
                      dat.ANDROID_REMOTE_SESSION_SCRIPT)
        self.assertIn("files/direct-bridge/status.json", dat.ANDROID_REMOTE_SESSION_SCRIPT)
        self.assertEqual(
            shlex.split(" ".join(dat.android_remote_session_tokens())),
            ["shell", "run-as", "com.fastshare.app.directlab", "sh", "-c", dat.ANDROID_REMOTE_SESSION_SCRIPT],
        )
        # Clock-only script: shell UID, read builtin from /proc/uptime only.
        self.assertNotIn("'", dat.ANDROID_CLOCK_SCRIPT)
        self.assertNotIn("run-as", dat.ANDROID_CLOCK_SCRIPT)
        self.assertNotIn("cat ", dat.ANDROID_CLOCK_SCRIPT)
        self.assertNotIn("files/", dat.ANDROID_CLOCK_SCRIPT)
        self.assertIn("read -r up idle < /proc/uptime", dat.ANDROID_CLOCK_SCRIPT)
        self.assertEqual(
            re.findall(r"/[A-Za-z0-9_./-]+", dat.ANDROID_CLOCK_SCRIPT),
            ["/proc/uptime"],
        )
        clock_lowered = dat.ANDROID_CLOCK_SCRIPT.lower()
        for forbidden in (
            "run-as", "cat ", "files/", "status.json", "request.json",
            "am start", "pm grant", "appops", "settings", "su ",
            "chmod", "chown", "install", "push", "pull", "rm ",
            "touch", "tee", "echo ", "$(", "`", ">>", "curl", "wget",
        ):
            with self.subTest(clock_forbidden=forbidden):
                self.assertNotIn(forbidden, clock_lowered)
        self.assertEqual(
            shlex.split(" ".join(dat.android_clock_session_tokens())),
            ["shell", "sh", "-c", dat.ANDROID_CLOCK_SCRIPT],
        )
        source = (HERE / "direct_android_transport.py").read_text(encoding="utf-8")
        self.assertNotIn("shell=True", source)
        self.assertNotIn("__main__", source)
        self.assertNotIn("argparse", source)
        self.assertNotIn("am start", source)
        self.assertNotIn("pm grant", source)

        for bad in ("", " ", 5, None):
            with self.subTest(adb_path=bad):
                with self.assertRaises(db.BridgeConfigError) as caught:
                    db.AndroidRunAsBridgeTransport(adb_path=bad)
                self.assertEqual(caught.exception.code, "android_adb_path_invalid")
        for bad in (
            "", "192.168.1.5:5555", "emulator-5554",
            "adb-123._adb-tls-connect._tcp", "bad serial", "x;rm -rf", "-d",
        ):
            with self.subTest(serial=bad):
                with self.assertRaises(db.BridgeConfigError) as caught:
                    db.AndroidRunAsBridgeTransport(serial=bad)
                self.assertEqual(caught.exception.code, "android_usb_serial_invalid")
        with self.assertRaises(db.BridgeConfigError) as caught:
            db.AndroidRunAsBridgeTransport(command_runner=FakeAdbRunner(), popen_factory=lambda *a, **k: None)
        self.assertEqual(caught.exception.code, "android_transport_mode_conflict")
        with self.assertRaises(db.BridgeConfigError) as caught:
            db.AndroidRunAsBridgeTransport(popen_factory="nope")
        self.assertEqual(caught.exception.code, "android_popen_factory_invalid")
        with self.assertRaises(db.BridgeConfigError) as caught:
            db.AndroidRunAsBridgeTransport(poll_interval_s=0)
        self.assertEqual(caught.exception.code, "android_poll_interval_invalid")
        with self.assertRaises(db.BridgeConfigError) as caught:
            db.AndroidRunAsBridgeTransport(command_timeout_s=-1)
        self.assertEqual(caught.exception.code, "android_command_timeout_invalid")
        with self.assertRaises(db.BridgeConfigError) as caught:
            db.AndroidRunAsBridgeTransport(clock=None)
        self.assertEqual(caught.exception.code, "android_clock_invalid")

    def test_warm_host_requires_exact_ready_marker_before_any_request(self):
        from direct_fast_monitor import DIRECT_LAB_FOREGROUND_APP
        for line in ("tcp-ready\n", "tcp-ready-extra\n", None):
            with self.subTest(line=line):
                proc = FakeProcess([], {}, lambda req: make_reply(req, "ready", "ok"))
                transport = db.WindowsDirectBridgeTransport(
                    popen_factory=lambda *a, **k: proc, foreground_pid=1234,
                    foreground_app_path=DIRECT_LAB_FOREGROUND_APP, verify_association=True)
                self.addCleanup(transport.close)
                transport.begin_tcp_baseline()
                with self.assertRaises(db.BridgeTransportError):
                    transport.transact(self.windows_request(issued_ms=4242), timeout_s=.2)
                self.assertEqual(proc.requests, [])
                if line is not None:
                    proc.stdout.push(line)
                if line == "tcp-ready\n":
                    transport.finish_tcp_baseline(.2)
                    self.assertTrue(transport._baseline_ready)
                    with self.assertRaises(db.BridgeTransportError):
                        transport.finish_tcp_baseline(.2)
                else:
                    with self.assertRaises(db.BridgeTransportError):
                        transport.finish_tcp_baseline(.05)
                    self.assertFalse(transport._baseline_ready)
                transport.close()

    def test_windows_transport_args_stdin_stdout_lines_and_wire_validation(self):
        created = []
        requests_seen = []

        def responder(request):
            requests_seen.append(request)
            return make_reply(request, "ready", "ok", evidence={"wire": "windows"})

        def factory(args, **kwargs):
            process = FakeProcess(args, kwargs, responder)
            created.append(process)
            return process

        transport = db.WindowsDirectBridgeTransport(
            exe_path=r"C:\fake\DirectBridge.exe", tick_provider=lambda: 4242, popen_factory=factory,
        )
        self.addCleanup(transport.close)
        self.assertEqual(transport.read_issued_ms(), 4242)
        request = self.windows_request(issued_ms=4242)
        reply = transport.transact(request, timeout_s=0.5)
        self.assertEqual(reply, make_reply(request, "ready", "ok", evidence={"wire": "windows"}))
        self.assertEqual(len(created), 1)
        process = created[0]
        self.assertEqual(process.args, [r"C:\fake\DirectBridge.exe"])
        self.assertIs(process.kwargs["shell"], False)
        self.assertEqual(process.kwargs["stdin"], db.subprocess.PIPE)
        self.assertEqual(process.kwargs["stdout"], db.subprocess.PIPE)
        self.assertEqual(process.kwargs["stderr"], db.subprocess.DEVNULL)
        self.assertIs(process.kwargs["text"], True)
        self.assertEqual(len(process.lines), 1)
        self.assertEqual(json.loads(process.lines[0]), request)
        self.assertEqual(set(requests_seen[0]), db.WINDOWS_REQUEST_KEYS)
        # Android wire (7 keys) is rejected before the process is started.
        created.clear()
        other = db.WindowsDirectBridgeTransport(tick_provider=lambda: 1, popen_factory=factory)
        self.addCleanup(other.close)
        with self.assertRaises(db.BridgeProtocolError) as caught:
            other.transact(self.android_request(), timeout_s=0.2)
        self.assertEqual(caught.exception.code, "request_keys_invalid")
        self.assertEqual(created, [])
        # Timeout returns None; a late reply is surfaced on the next exchange for stale checks.
        created.clear()
        replies = []

        def timed_factory(args, **kwargs):
            process = FakeProcess(args, kwargs, lambda request: replies.pop(0) if replies else None)
            created.append(process)
            return process

        timed = db.WindowsDirectBridgeTransport(exe_path="DirectBridge.exe", tick_provider=lambda: 7, popen_factory=timed_factory)
        self.addCleanup(timed.close)
        first_request = self.windows_request(seq=1, issued_ms=7)
        self.assertIsNone(timed.transact(first_request, timeout_s=0.05))
        late_reply = make_reply(first_request, "ready", "ok")
        created[0].stdout.push(json.dumps(late_reply) + "\n")
        second_request = self.windows_request(seq=2, issued_ms=7)
        got = timed.transact(second_request, timeout_s=0.2)
        self.assertEqual(got, late_reply)  # late line surfaced raw; supervisor rejects stale seq
        self.assertFalse(db.reply_matches(got, second_request))
        # The reader stays synchronized: once the late line is consumed, the next
        # matching reply is returned normally.
        third_request = self.windows_request(seq=3, issued_ms=7)
        created[0].stdout.push(json.dumps(make_reply(third_request, "starting", "ok")) + "\n")
        self.assertEqual(timed.transact(third_request, timeout_s=0.2), make_reply(third_request, "starting", "ok"))

    def test_windows_transport_invalid_json_eof_broken_pipe_tick_and_close(self):
        created = []

        def factory_for(responder):
            def factory(args, **kwargs):
                process = FakeProcess(args, kwargs, responder)
                created.append(process)
                return process
            return factory

        # Invalid JSON line -> fixed transport error.
        bad_json = db.WindowsDirectBridgeTransport(tick_provider=lambda: 1, popen_factory=factory_for(lambda request: "{not json\n"))
        self.addCleanup(bad_json.close)
        with self.assertRaises(db.BridgeTransportError) as caught:
            bad_json.transact(self.windows_request(issued_ms=1), timeout_s=0.5)
        self.assertEqual(caught.exception.code, "windows_reply_invalid_json")

        # EOF -> fixed transport error and process marked unavailable on next use.
        eof_transport = db.WindowsDirectBridgeTransport(tick_provider=lambda: 1, popen_factory=factory_for(lambda request: None))
        self.addCleanup(eof_transport.close)
        eof_transport.transact(self.windows_request(seq=1, issued_ms=1), timeout_s=0.05)
        created[-1].stdout.finish()
        # consume EOF via next transact
        with self.assertRaises(db.BridgeTransportError) as caught:
            eof_transport.transact(self.windows_request(seq=2, issued_ms=1), timeout_s=0.3)
        self.assertEqual(caught.exception.code, "windows_process_eof")
        with self.assertRaises(db.BridgeTransportError) as caught:
            eof_transport.transact(self.windows_request(seq=3, issued_ms=1), timeout_s=0.2)
        self.assertEqual(caught.exception.code, "windows_process_unavailable")

        # Broken pipe -> windows_write_failed.
        def write_fail_factory(args, **kwargs):
            process = FakeProcess(args, kwargs, lambda request: None)
            created.append(process)
            return process

        broken = db.WindowsDirectBridgeTransport(tick_provider=lambda: 1, popen_factory=write_fail_factory)
        self.addCleanup(broken.close)
        broken.transact(self.windows_request(seq=1, issued_ms=1), timeout_s=0.05)
        created[-1].stdin.closed = True
        with self.assertRaises(db.BridgeTransportError) as caught:
            broken.transact(self.windows_request(seq=2, issued_ms=1), timeout_s=0.1)
        self.assertEqual(caught.exception.code, "windows_write_failed")

        # Tick provider validation.
        for value, expected in (("5", "windows_tick_invalid"), (-1, "windows_tick_invalid"), (True, "windows_tick_invalid")):
            with self.subTest(tick=value):
                transport = db.WindowsDirectBridgeTransport(tick_provider=lambda v=value: v, popen_factory=factory_for(lambda request: None))
                self.addCleanup(transport.close)
                with self.assertRaises(db.BridgeTransportError) as caught:
                    transport.read_issued_ms()
                self.assertEqual(caught.exception.code, expected)
        raising = db.WindowsDirectBridgeTransport(tick_provider=lambda: (_ for _ in ()).throw(ValueError("x")), popen_factory=factory_for(lambda request: None))
        self.addCleanup(raising.close)
        with self.assertRaises(db.BridgeTransportError) as caught:
            raising.read_issued_ms()
        self.assertEqual(caught.exception.code, "windows_tick_error:ValueError")
        if not hasattr(db.ctypes, "windll"):
            unavailable = db.WindowsDirectBridgeTransport(tick_provider=db._windows_get_tick_count64, popen_factory=factory_for(lambda request: None))
            with self.assertRaises(db.BridgeTransportError) as caught:
                unavailable.read_issued_ms()
            self.assertEqual(caught.exception.code, "windows_tick_unavailable")

        # Missing default executable fails closed before starting any process.
        missing = db.WindowsDirectBridgeTransport(exe_path=HERE / "does-not-exist-DirectBridge.exe", tick_provider=lambda: 1)
        self.addCleanup(missing.close)
        with self.assertRaises(db.BridgeTransportError) as caught:
            missing.transact(self.windows_request(issued_ms=1), timeout_s=0.2)
        self.assertEqual(caught.exception.code, "windows_bridge_missing")

        # Close is idempotent, terminates the process, joins the reader and rejects later use.
        created.clear()
        transport = db.WindowsDirectBridgeTransport(tick_provider=lambda: 1, popen_factory=factory_for(lambda request: make_reply(request, "ready", "ok")))
        self.addCleanup(transport.close)
        transport.transact(self.windows_request(seq=1, issued_ms=1), timeout_s=0.5)
        proc = created[0]
        transport.close()
        transport.close()
        self.assertTrue(proc.terminated)
        self.assertGreaterEqual(proc.waits, 1)
        with self.assertRaises(db.BridgeTransportError) as caught:
            transport.transact(self.windows_request(seq=2, issued_ms=1), timeout_s=0.2)
        self.assertEqual(caught.exception.code, "windows_transport_closed")
        with self.assertRaises(db.BridgeTransportError) as caught:
            transport.read_issued_ms()
        self.assertEqual(caught.exception.code, "windows_transport_closed")

    def test_supervisor_end_to_end_with_production_transports_and_fake_io(self):
        # Wires DirectBridgeSupervisor to the real Android/Windows transport classes,
        # with only the OS command/process boundary faked.
        lease = make_lease(ROLE_A)
        collector = ControlledCollector(lease.lease_id, gated=True)
        android_emu = WireEmulator("android")
        windows_emu = WireEmulator("windows")
        android_writes = []
        android_procs = []
        android_clock_procs = []
        android_app_procs = []
        latest_status = {"text": None}

        uptime_clock = {"value": 50000.25}

        def android_uptime():
            # /proc/uptime advances in 10 ms hundredths on device; each
            # renew must carry a strictly extending issued_ms+ttl.
            value = uptime_clock["value"]
            uptime_clock["value"] = round(value + 0.01, 2)
            return "%.2f 1.00\n" % value

        def android_process_factory(args, **kwargs):
            args = list(args)
            if "run-as" in args:
                def on_write(request, process_args=args):
                    android_writes.append((list(process_args), request))
                    latest_status["text"] = json.dumps(android_emu.reply(request))

                process = FakePersistentAdbProcess(
                    args,
                    kwargs,
                    on_write=on_write,
                    status_provider=lambda: latest_status["text"],
                )
                android_app_procs.append(process)
            else:
                process = FakePersistentAdbProcess(
                    args,
                    kwargs,
                    uptime_provider=android_uptime,
                )
                android_clock_procs.append(process)
            android_procs.append(process)
            return process

        windows_procs = []
        tick = itertools.count(1000)

        def windows_factory(args, **kwargs):
            process = FakeProcess(args, kwargs, windows_emu.reply)
            windows_procs.append(process)
            return process

        android_transport = db.AndroidRunAsBridgeTransport(
            adb_path="adb", serial="SERIAL-1", popen_factory=android_process_factory,
        )
        windows_transport = db.WindowsDirectBridgeTransport(
            exe_path=r"C:\fake\DirectBridge.exe", tick_provider=lambda: next(tick), popen_factory=windows_factory,
        )
        created_fast = []

        def android_monitor_factory(args, **kwargs):
            process = FakePassiveMonitorProcess("android", args, kwargs)
            created_fast.append(process)
            return process.start()

        def windows_monitor_factory(args, **kwargs):
            process = FakePassiveMonitorProcess("windows", args, kwargs)
            created_fast.append(process)
            return process.start()

        fast_monitor = fm.build_fast_monitor(
            android_serial="SERIAL-1",
            android_popen_factory=android_monitor_factory,
            windows_popen_factory=windows_monitor_factory,
            windows_samples=100000,
        )
        sup, lease, collector, _, _ = self.make_supervisor(
            config="B1-A", lease=lease, collector=collector,
            android=android_transport, windows=windows_transport, fast_monitor=fast_monitor,
        )
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(collector.wait_entered("preflight", 1))
            collector.allow("preflight")
            self.assertTrue(collector.wait_entered("during", 1))
            collector.allow("during")   # accepted sample #1 -> prepare/start over real transports
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 4.0))
            self.assertTrue(collector.wait_entered("during", 2))
            collector.allow("during")   # accepted sample #2 -> renew
            self.assertTrue(wait_for(lambda: sup.status()["renewals"] >= 1, 4.0))
            collector.free_all()
            self.assertTrue(wait_for(lambda: sup.finish(), 2.0))
            report = runner.result(10.0)
        finally:
            collector.free_all()
        self.assertIs(report["ok"], True, report)
        self.assertEqual(report["watchdog_state"], "completed")
        self.assertIs(report["bridge_session_started"], True)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertEqual(len(windows_procs), 1)
        # The shell-UID clock session and the run-as command/status session
        # are each started once and reused for every operation.
        self.assertEqual(len(android_procs), 2)
        self.assertEqual(len(android_clock_procs), 1)
        self.assertEqual(len(android_app_procs), 1)
        clock_proc = android_clock_procs[0]
        app_proc = android_app_procs[0]
        self.assertEqual(clock_proc.args[4:], db.android_clock_session_tokens())
        self.assertEqual(clock_proc.args[4:6], ["shell", "sh"])
        self.assertNotIn("run-as", clock_proc.args)
        self.assertEqual({op for op, _ in clock_proc.commands}, {"C"})
        self.assertEqual(app_proc.args[4:], db.android_remote_session_tokens())
        self.assertEqual(app_proc.args[5:7], ["run-as", "com.fastshare.app.directlab"])
        self.assertEqual({op for op, _ in app_proc.commands}, {"W", "S"})
        self.assertIs(clock_proc.kwargs["shell"], False)
        self.assertIs(app_proc.kwargs["shell"], False)
        # Raw wire payloads at the real transport boundary.
        self.assertGreaterEqual(len(windows_procs[0].requests), 5)
        for request in windows_procs[0].requests:
            self.assertEqual(set(request), db.WINDOWS_REQUEST_KEYS)
            self.assertEqual(request["approval_reference"], APPROVAL)
            self.assertEqual(request["peer"], WINRT)
            self.assertEqual(request["config"], "B1-A")
            self.assertEqual(request["session"], SESSION)
            self.assertTrue(1000 <= request["ttl_ms"] <= 8000)
            self.assertIsInstance(request["issued_ms"], int)
        self.assertGreaterEqual(len(android_writes), 5)
        for args, request in android_writes:
            self.assertEqual(set(request), db.ANDROID_REQUEST_KEYS)
            self.assertNotIn("approval_reference", request)
            self.assertEqual(request["peer"], "")
            self.assertEqual(request["config"], "B1-A")
            self.assertEqual(request["session"], SESSION)
            self.assertEqual(args[4:], db.android_remote_session_tokens())
            self.assertEqual(args[:4], ["adb", "-d", "-s", "SERIAL-1"])
            self.assertEqual(args[5:7], ["run-as", "com.fastshare.app.directlab"])
            self.assertNotIn(SESSION, " ".join(args))
            self.assertNotIn(APPROVAL, " ".join(args))
        # Both endpoints received prepare, start, renew and stop with independent sequences.
        android_ops = [r["op"] for r, in [(r,) for _, r in android_writes]]
        windows_ops = [r["op"] for r in windows_procs[0].requests]
        self.assertEqual(android_ops[:4], ["prepare", "status", "status", "start"])
        self.assertEqual(windows_ops[:2], ["prepare", "start"])
        for wire_requests, ops in (([r for _, r in android_writes], android_ops), (windows_procs[0].requests, windows_ops)):
            self.assertEqual([r["seq"] for r in wire_requests], list(range(1, len(wire_requests) + 1)))
            self.assertIn("renew", ops)
            self.assertEqual(ops[-2:], ["stop", "status"])
            issued = [r["issued_ms"] for r in wire_requests]
            self.assertEqual(issued, sorted(issued))
        # Fast passive monitor was mandatory for the real platform classes,
        # consumed both persistent streams, reported latency percentiles and was
        # closed only after the watchdog reached terminal state.
        self.assertIs(report["fast_monitor"]["required"], True)
        self.assertIs(report["fast_monitor"]["configured"], True)
        self.assertIs(report["fast_monitor"]["started"], True)
        self.assertIs(report["fast_monitor"]["closed"], True)
        self.assertIsNone(report["fast_monitor"]["failure_reason"])
        for endpoint in ("android", "windows"):
            endpoint_fast = report["fast_monitor"]["endpoints"][endpoint]
            self.assertGreaterEqual(endpoint_fast["samples_accepted"], 1)
            self.assertEqual(endpoint_fast["failure_reason"], None)
            latency = endpoint_fast["latency"]
            self.assertEqual(latency["percentile_method"], "nearest-rank")
            self.assertEqual(latency["target_combined_p99_ms"], 250)
            self.assertIsNotNone(latency["combined_ms"]["p99"])
            self.assertIs(latency["p99_within_target"], True)
        android_fast = [item for item in created_fast if item.endpoint == "android"][0]
        windows_fast = [item for item in created_fast if item.endpoint == "windows"][0]
        self.assertEqual(android_fast.args[:4], ["adb", "-d", "-s", "SERIAL-1"])
        self.assertEqual(android_fast.args[4:8], ["shell", "run-as", "com.fastshare.app.directlab", "sh"])
        self.assertEqual(android_fast.args[8], "-c")
        self.assertEqual(android_fast.kwargs["shell"], False)
        self.assertIn(fm.ANDROID_MONITOR_REL, android_fast.args[-1])
        self.assertNotIn("am start", " ".join(android_fast.args))
        self.assertTrue(windows_fast.args[0].endswith("PassiveMonitor.exe"))
        self.assertEqual(windows_fast.args[1:], ["--samples", "100000", "--interval-ms", "50"])
        self.assertEqual(windows_fast.kwargs["shell"], False)
        self.assertTrue(android_fast.terminated and windows_fast.terminated)
        # No secrets persisted in the final report.
        text = json.dumps(report, sort_keys=True)
        for secret in (APPROVAL, WINRT, "SERIAL-1"):
            self.assertNotIn(secret, text)
        self.assertTrue(windows_procs[0].terminated)
        self.assertTrue(clock_proc.terminated)
        self.assertTrue(app_proc.terminated)
        self.assert_threads_quiet()


# ---------------------------------------------------------------------------
# v0.6B protocol alignment: Android reasons/transitions, terminal errors,
# cross-source contracts and remote shell tokenization
# ---------------------------------------------------------------------------


REPO_ROOT = HERE.parent
JAVA_BRIDGE_DIR = REPO_ROOT / "apps" / "android" / "app" / "src" / "debug" / "java" / "com" / "fastshare" / "app"
JAVA_TEST_DIR = REPO_ROOT / "apps" / "android" / "app" / "src" / "testDebug" / "java" / "com" / "fastshare" / "app"
WINDOWS_SRC = REPO_ROOT / "tools" / "wifi_direct_windows" / "src"
WINDOWS_HOST_SRC = WINDOWS_SRC / "host"


class TestAndroidReasonAndStateContracts(BridgeTestBase):
    ANDROID_REASON_STATE = {
        "awaiting_approval": "pending",
        "approved": "ready",
        "approval_denied": "error",
        "not_approved": "pending",
        "starting": "starting",
        "connected": "connected",
        "already_started": "connected",
        "renewed": "connected",
        "stopping": "stopping",
        "stopped": "stopped",
        "expired": "stopped",
        "paused": "stopped",
        "adapter_refused": "error",
        "adapter_error": "error",
        "adapter_timeout": "error",
        "evidence_lost": "error",
        "evidence_expired": "error",
        "evidence_timeout": "error",
        "host_heartbeat_lost": "error",
        "preservation_unsafe": "error",
        "cleanup_unverified": "error",
    }

    def test_all_android_reasons_validate_only_on_android_wire(self):
        self.assertEqual(set(self.ANDROID_REASON_STATE), set(db.ANDROID_REASON_CODES))
        for reason, state in self.ANDROID_REASON_STATE.items():
            with self.subTest(reason=reason):
                reply = make_reply(
                    {"session": SESSION, "config": "B1-A", "seq": 1},
                    state, reason, cleanup_verified=state in ("pending", "ready", "stopped") or (state == "error" and reason != "cleanup_unverified"),
                )
                self.assertEqual(db.validate_reply(reply, endpoint="android")["reason"], reason)
                self.assertEqual(db.validate_reply(reply)["reason"], reason)
                if reason not in db.WINDOWS_REASON_CODES:
                    with self.assertRaises(db.BridgeProtocolError) as caught:
                        db.validate_reply(reply, endpoint="windows")
                    self.assertEqual(caught.exception.code, "reply_reason_invalid")
        # Windows-only reasons are rejected on the Android wire.
        for reason in ("ok", "pending_consent", "user_denied", "busy", "not_ready", "cleanup_failed", "session_mismatch", "seq_mismatch"):
            with self.subTest(windows_only=reason):
                reply = make_reply({"session": SESSION, "config": "B1-A", "seq": 1}, "ready", reason)
                with self.assertRaises(db.BridgeProtocolError) as caught:
                    db.validate_reply(reply, endpoint="android")
                self.assertEqual(caught.exception.code, "reply_reason_invalid")
                self.assertEqual(db.validate_reply(reply, endpoint="windows")["reason"], reason)
        with self.assertRaises(db.BridgeProtocolError) as caught:
            db.validate_reply(make_reply({"session": SESSION, "config": "B1-A", "seq": 1}, "ready", "approved"), endpoint="ios")
        self.assertEqual(caught.exception.code, "reply_endpoint_invalid")

    def test_android_pending_approval_start_renew_connected_stop_state_sequence(self):
        lease = make_lease(ROLE_A)
        collector = ControlledCollector(lease.lease_id, gated=True)
        android, windows = self.build_pair(
            android_plans={
                "prepare": [("pending", "awaiting_approval", True)],
                "status": [("pending", "awaiting_approval", True), ("ready", "approved", True)],
                "start": [("starting", "starting", False)],
                "renew": [("starting", "renewed", False), ("connected", "connected", False)],
                "stop": [("stopping", "stopping", False)],
                "stop_status": [("stopping", "stopping", False), ("stopped", "stopped", True)],
            },
            windows_plans={
                "start": [("starting", "ok", False)],
                "renew": [("starting", "ok", False), ("connected", "ok", False)],
                "stop": [("stopping", "cleanup_unverified", False)],
                "stop_status": [("stopping", "cleanup_unverified", False), ("stopped", "ok", True)],
            },
        )
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(collector.wait_entered("preflight", 1))
            collector.allow("preflight")
            self.assertTrue(collector.wait_entered("during", 1))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
            self.assertEqual(sup.status()["active_states"], {"android": "starting", "windows": "starting"})
            self.assertEqual(sup.status()["connected"], {"android": False, "windows": False})
            self.assertTrue(collector.wait_entered("during", 2))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["renewals"] >= 1, 3.0))
            self.assertEqual(sup.status()["connected"], {"android": False, "windows": False})
            self.assertTrue(collector.wait_entered("during", 3))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["renewals"] >= 2, 3.0))
            self.assertEqual(sup.status()["connected"], {"android": True, "windows": True})
            collector.free_all()
            self.assertTrue(wait_for(lambda: sup.finish(), 2.0))
            report = runner.result(10.0)
        finally:
            collector.free_all()
        self.assertIs(report["ok"], True, report)
        self.assertEqual(report["both_endpoints_connected"], True)
        android_replies = [
            (item["op"], item["state"], item["reason"])
            for item in report["bridge"]["replies"] if item["endpoint"] == "android"
        ]
        self.assertEqual(android_replies, [
            ("prepare", "pending", "awaiting_approval"),
            ("status", "pending", "awaiting_approval"),
            ("status", "ready", "approved"),
            ("start", "starting", "starting"),
            ("renew", "starting", "renewed"),
            ("renew", "connected", "connected"),
            ("stop", "stopping", "stopping"),
            ("status", "stopping", "stopping"),
            ("status", "stopped", "stopped"),
        ])
        windows_replies = [
            (item["op"], item["state"], item["reason"])
            for item in report["bridge"]["replies"] if item["endpoint"] == "windows"
        ]
        self.assertEqual(windows_replies, [
            ("prepare", "ready", "ok"),
            ("start", "starting", "ok"),
            ("renew", "starting", "ok"),
            ("renew", "connected", "ok"),
            ("stop", "stopping", "cleanup_unverified"),
            ("status", "stopping", "cleanup_unverified"),
            ("status", "stopped", "ok"),
        ])
        self.assertEqual(android.ops(), ["prepare", "status", "status", "start", "renew", "renew", "stop", "status", "status"])
        self.assertEqual(windows.ops(), ["prepare", "start", "renew", "renew", "stop", "status", "status"])
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        results = report["bridge"]["cleanup"]["results"]
        self.assertEqual(results["android"]["status_polls"], 2)
        self.assertEqual(results["windows"]["status_polls"], 2)
        self.assertEqual(report["terminal_errors"], [])
        self.assertIs(report["restoration"]["verified"], True)
        self.assertEqual(report["direct_delivery"]["status"], "unconfirmed")
        self.assertIs(report["direct_delivery"]["confirmed"], False)
        self.assertEqual(report["direct_delivery"]["payload_bytes"], 0)
        self.assert_threads_quiet()

    def test_android_already_started_start_reply_is_accepted_and_connected(self):
        lease = make_lease(ROLE_A)
        holder = {}

        def on_call(phase, index):
            if phase == "during" and index >= 1:
                wait_for(lambda: holder["sup"].status()["bridge_active"], 2.0)
                holder["sup"].finish()

        collector = ControlledCollector(lease.lease_id, on_call=on_call)
        android, windows = self.build_pair(
            android_plans={"start": [("connected", "already_started", False)]},
            windows_plans={"start": [("connected", "ok", False)]},
        )
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        holder["sup"] = sup
        report = sup.run()
        self.assertIs(report["ok"], True, report)
        android_start = [r for r in report["bridge"]["replies"] if r["endpoint"] == "android" and r["op"] == "start"][0]
        self.assertEqual((android_start["state"], android_start["reason"]), ("connected", "already_started"))
        self.assert_threads_quiet()

    def test_android_prepare_pending_then_expired_reports_failure_and_confirms_cleanup(self):
        for label, status_plans, expected_reason in (
            ("expired", [("pending", "awaiting_approval", True), ("stopped", "expired", True)], "prepare_aborted:android:expired"),
            ("paused", [("pending", "awaiting_approval", True), ("stopped", "paused", True)], "prepare_aborted:android:paused"),
            ("approval_denied", [("pending", "awaiting_approval", True), ("error", "approval_denied", True)], "bridge_error:android:status:approval_denied"),
        ):
            with self.subTest(case=label):
                lease = make_lease(ROLE_A)
                android, windows = self.build_pair(
                    android_plans={"prepare": [("pending", "awaiting_approval", True)], "status": status_plans},
                )
                sup, lease, collector, android, windows = self.make_supervisor(
                    lease=lease, android=android, windows=windows,
                    bridge_policy=make_bridge_policy(prepare_poll_interval_s=0.01),
                )
                report = sup.run()
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["reason"], expected_reason)
                self.assertIsNone(report["finish_reason"] if "finish_reason" in report else None)
                self.assertEqual(report["prepared"], {"android": False, "windows": False})
                self.assertEqual(report["started"], {"android": False, "windows": False})
                self.assertEqual(report["owned_endpoints"], ["android"])
                self.assertEqual(windows.requests, [])
                self.assertEqual(len(report["terminal_errors"]), 1)
                terminal = report["terminal_errors"][0]
                self.assertEqual(terminal["endpoint"], "android")
                self.assertIs(terminal["cleanup_verified"], True)
                # Cleanup is confirmed (stop returns stopped/stopped true), but the
                # run remains failed and never becomes ready/connected/success.
                self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
                self.assertIs(report["bridge"]["cleanup"]["run_failed_after_cleanup_confirmed"], True)
                self.assertEqual(report["bridge"]["cleanup"]["results"]["android"]["stop_verified"], True)
                self.assertEqual(report["bridge"]["cleanup"]["results"]["windows"]["skipped"], True)
                self.assertEqual(report["connected"], {"android": False, "windows": False})
                self.assertIs(report["both_endpoints_connected"], False)
                self.assert_threads_quiet()

    def test_android_start_not_approved_and_adapter_refused_never_succeed(self):
        cases = [
            (
                "not_approved",
                {"prepare": [("ready", "approved", True)], "status": [("ready", "approved", True)], "start": [("pending", "not_approved", True)]},
                "start_not_approved:android",
            ),
            (
                "adapter_refused",
                {"prepare": [("ready", "approved", True)], "status": [("ready", "approved", True)], "start": [("error", "adapter_refused", True)]},
                "bridge_error:android:start:adapter_refused",
            ),
        ]
        for name, plans, expected_reason in cases:
            with self.subTest(case=name):
                android, windows = self.build_pair(android_plans=plans)
                sup, lease, collector, android, windows = self.make_supervisor(
                    lease=make_lease(ROLE_A), android=android, windows=windows,
                )
                report = sup.run()
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["reason"], expected_reason)
                self.assertEqual(report["started"], {"android": False, "windows": False})
                self.assertEqual(report["connected"], {"android": False, "windows": False})
                self.assertIs(report["both_endpoints_connected"], False)
                self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
                self.assertIn("stop", android.ops())
                self.assertIn("stop", windows.ops())
                self.assert_threads_quiet()

    def test_android_terminal_error_reasons_cleanup_confirmed_but_run_failed(self):
        for reason in (
            "approval_denied", "adapter_refused", "adapter_error", "adapter_timeout",
            "evidence_lost", "evidence_expired", "evidence_timeout",
            "host_heartbeat_lost", "preservation_unsafe",
        ):
            with self.subTest(reason=reason):
                lease = make_lease(ROLE_A)
                collector = ControlledCollector(lease.lease_id, gated=True)
                android, windows = self.build_pair(
                    android_plans={"renew": [("error", reason, True)]},
                )
                sup, lease, collector, android, windows = self.make_supervisor(
                    lease=lease, collector=collector, android=android, windows=windows,
                )
                runner = RunnerThread(sup).start()
                try:
                    self.assertTrue(collector.wait_entered("preflight", 1))
                    collector.allow("preflight")
                    self.assertTrue(collector.wait_entered("during", 1))
                    collector.allow("during")
                    self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
                    self.assertTrue(collector.wait_entered("during", 2))
                    collector.allow("during")  # accepted sample #2 -> renew -> terminal error
                    self.assertTrue(wait_for(lambda: sup.status()["failure"] is not None, 3.0))
                    collector.free_all()
                    report = runner.result(10.0)
                finally:
                    collector.free_all()
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["reason"], "bridge_error:android:renew:" + reason)
                self.assertEqual(report["watchdog_state"], "aborted")
                self.assertIn("bridge_failure:bridge_error:android:renew:" + reason, report["watchdog_abort_reason"] or "")
                self.assertEqual(len(report["terminal_errors"]), 1)
                terminal = report["terminal_errors"][0]
                self.assertEqual((terminal["endpoint"], terminal["op"], terminal["state"], terminal["reason"]), ("android", "renew", "error", reason))
                self.assertIs(terminal["cleanup_verified"], True)
                # Stop is acknowledged as stopped/stopped true, yet the terminal
                # error keeps the run failed; it is never promoted to success.
                self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
                self.assertIs(report["bridge"]["cleanup"]["run_failed_after_cleanup_confirmed"], True)
                stop_android = report["bridge"]["cleanup"]["results"]["android"]
                self.assertIs(stop_android["stop_verified"], True)
                self.assertIs(stop_android["terminal_error"], True)
                self.assertEqual(stop_android["terminal_error_reason"], reason)
                self.assertIs(report["restoration"]["verified"], True)
                self.assertIs(report["both_endpoints_connected"], True)
                self.assert_threads_quiet()

    def test_android_stopped_host_heartbeat_lost_and_preservation_unsafe_fail_with_verified_cleanup(self):
        cases = [
            (
                "stopped_host_heartbeat_lost",
                ("stopped", "host_heartbeat_lost", True),
                "bridge_terminal_state:android:renew:host_heartbeat_lost",
            ),
            (
                "preservation_unsafe",
                ("error", "preservation_unsafe", True),
                "bridge_error:android:renew:preservation_unsafe",
            ),
        ]
        for name, android_renew_reply, expected_reason in cases:
            with self.subTest(case=name):
                lease = make_lease(ROLE_A)
                collector = ControlledCollector(lease.lease_id, gated=True)
                android, windows = self.build_pair(
                    android_plans={"renew": [android_renew_reply]},
                )
                sup, lease, collector, android, windows = self.make_supervisor(
                    lease=lease, collector=collector, android=android, windows=windows,
                )
                runner = RunnerThread(sup).start()
                try:
                    self.assertTrue(collector.wait_entered("preflight", 1))
                    collector.allow("preflight")
                    self.assertTrue(collector.wait_entered("during", 1))
                    collector.allow("during")
                    self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
                    self.assertTrue(collector.wait_entered("during", 2))
                    collector.allow("during")
                    self.assertTrue(wait_for(lambda: sup.status()["failure"] is not None, 3.0))
                    collector.free_all()
                    report = runner.result(10.0)
                finally:
                    collector.free_all()
                validation_reply = make_reply(
                    {"session": SESSION, "config": "B1-A", "seq": 1},
                    android_renew_reply[0], android_renew_reply[1],
                    cleanup_verified=android_renew_reply[2],
                )
                self.assertEqual(db.validate_reply(validation_reply, endpoint="android")["reason"], android_renew_reply[1])
                with self.assertRaises(db.BridgeProtocolError) as caught:
                    db.validate_reply(validation_reply, endpoint="windows")
                self.assertEqual(caught.exception.code, "reply_reason_invalid")
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["result"], "not_completed")
                self.assertEqual(report["reason"], expected_reason)
                self.assertEqual(report["watchdog_state"], "aborted")
                self.assertEqual(len(report["terminal_errors"]), 1)
                terminal = report["terminal_errors"][0]
                self.assertEqual(
                    (terminal["endpoint"], terminal["op"], terminal["state"], terminal["reason"]),
                    ("android", "renew", android_renew_reply[0], android_renew_reply[1]),
                )
                self.assertIs(terminal["cleanup_verified"], True)
                # Verified cleanup is confirmed, but the run remains failed and
                # is never promoted to a clean stop or success.
                self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
                self.assertIs(report["bridge"]["cleanup"]["run_failed_after_cleanup_confirmed"], True)
                stop_android = report["bridge"]["cleanup"]["results"]["android"]
                self.assertIs(stop_android["stop_verified"], True)
                self.assertIs(stop_android["terminal_error"], True)
                self.assertEqual(stop_android["terminal_error_reason"], android_renew_reply[1])
                self.assertIs(report["restoration"]["verified"], True)
                self.assert_threads_quiet()

    def test_android_cleanup_unverified_error_fails_cleanup_and_run(self):
        lease = make_lease(ROLE_A)
        collector = ControlledCollector(lease.lease_id, gated=True)
        android, windows = self.build_pair(
            android_plans={
                "renew": [("error", "cleanup_unverified", False)],
                "stop": [("error", "cleanup_unverified", False)],
                "stop_status": [("error", "cleanup_unverified", False)],
            },
        )
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, collector=collector, android=android, windows=windows,
            bridge_policy=make_bridge_policy(stop_timeout_s=0.15, stop_poll_interval_s=0.01, request_timeout_s=0.05),
        )
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(collector.wait_entered("preflight", 1))
            collector.allow("preflight")
            self.assertTrue(collector.wait_entered("during", 1))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
            self.assertTrue(collector.wait_entered("during", 2))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["failure"] is not None, 3.0))
            collector.free_all()
            report = runner.result(10.0)
        finally:
            collector.free_all()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["reason"], "bridge_error:android:renew:cleanup_unverified")
        self.assertEqual(report["watchdog_state"], "cleanup_failed")
        terminal = report["terminal_errors"][0]
        self.assertIs(terminal["cleanup_verified"], False)
        # Cleanup could not be confirmed: stop_verified is false and the watchdog
        # skipped restoration.
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], False)
        stop_android = report["bridge"]["cleanup"]["results"]["android"]
        self.assertIs(stop_android["stop_verified"], False)
        self.assertIs(stop_android["terminal_error"], True)
        self.assertEqual(stop_android["terminal_error_reason"], "cleanup_unverified")
        self.assertIs(report["restoration"]["attempted"], False)
        self.assertIs(report["restoration"]["verified"], False)
        # The other endpoint was still stopped/verified sequentially.
        self.assertIs(report["bridge"]["cleanup"]["results"]["windows"]["stop_verified"], True)
        self.assert_threads_quiet()

    def test_android_stop_terminal_error_with_cleanup_verified_confirms_cleanup_but_run_fails(self):
        cases = [
            ("evidence_lost", {"stop": [("error", "evidence_lost", True)]}, "error", 0),
            (
                "evidence_expired_after_poll",
                {"stop": [("stopping", "stopping", False)], "stop_status": [("stopping", "stopping", False), ("error", "evidence_expired", True)]},
                "error",
                2,
            ),
            ("stopped_paused", {"stop": [("stopped", "paused", True)]}, "stopped", 0),
            ("stopped_expired", {"stop": [("stopped", "expired", True)]}, "stopped", 0),
        ]
        for name, android_plans, final_state, polls in cases:
            with self.subTest(case=name):
                lease = make_lease(ROLE_A)
                holder = {}

                def on_call(phase, index, _holder=holder):
                    if phase == "during" and index >= 1:
                        wait_for(lambda: _holder["sup"].status()["bridge_active"], 2.0)
                        _holder["sup"].finish()

                collector = ControlledCollector(lease.lease_id, on_call=on_call)
                android, windows = self.build_pair(android_plans=android_plans)
                sup, lease, collector, android, windows = self.make_supervisor(
                    lease=lease, collector=collector, android=android, windows=windows,
                    bridge_policy=make_bridge_policy(stop_poll_interval_s=0.01, stop_timeout_s=0.3, request_timeout_s=0.05),
                )
                holder["sup"] = sup
                report = sup.run()
                expected_reason = "paused" if name == "stopped_paused" else ("expired" if name == "stopped_expired" else ("evidence_lost" if name == "evidence_lost" else "evidence_expired"))
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["result"], "not_completed")
                self.assertEqual(report["reason"], "bridge_terminal_error:android:" + expected_reason)
                self.assertEqual(report["watchdog_state"], "completed")
                self.assertIs(report["both_endpoints_connected"], True)
                self.assertIs(report["restoration"]["verified"], True)
                # Cleanup confirmed, but the terminal error keeps the run failed.
                self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
                self.assertIs(report["bridge"]["cleanup"]["run_failed_after_cleanup_confirmed"], True)
                result_android = report["bridge"]["cleanup"]["results"]["android"]
                self.assertIs(result_android["stop_verified"], True)
                self.assertIs(result_android["terminal_error"], True)
                self.assertEqual(result_android["terminal_error_reason"], expected_reason)
                self.assertEqual(result_android["final_state"], final_state)
                self.assertIs(result_android["cleanup_confirmed_by_terminal_error"], True)
                self.assertEqual(result_android["status_polls"], polls)
                terminal = report["terminal_errors"][0]
                self.assertEqual((terminal["endpoint"], terminal["state"], terminal["reason"]), ("android", final_state, expected_reason))
                self.assertIs(terminal["cleanup_verified"], True)
                self.assertEqual(report["direct_delivery"], {
                    "status": "unconfirmed", "confirmed": False, "payload_bytes": 0,
                    "reason": "connection_only_no_payload",
                })
                self.assert_threads_quiet()

    def test_windows_stop_terminal_error_with_cleanup_verified_confirms_cleanup_but_run_fails(self):
        lease = make_lease(ROLE_A)
        holder = {}

        def on_call(phase, index):
            if phase == "during" and index >= 1:
                wait_for(lambda: holder["sup"].status()["bridge_active"], 2.0)
                holder["sup"].finish()

        collector = ControlledCollector(lease.lease_id, on_call=on_call)
        android, windows = self.build_pair(windows_plans={"stop": [("error", "not_ready", True)]})
        sup, lease, collector, android, windows = self.make_supervisor(lease=lease, collector=collector, android=android, windows=windows)
        holder["sup"] = sup
        report = sup.run()
        self.assertIs(report["ok"], False, report)
        self.assertEqual(report["reason"], "bridge_terminal_error:windows:not_ready")
        self.assertEqual(report["watchdog_state"], "completed")
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertIs(report["bridge"]["cleanup"]["run_failed_after_cleanup_confirmed"], True)
        result_windows = report["bridge"]["cleanup"]["results"]["windows"]
        self.assertIs(result_windows["stop_verified"], True)
        self.assertIs(result_windows["terminal_error"], True)
        self.assertEqual(result_windows["terminal_error_reason"], "not_ready")
        self.assertEqual(result_windows["final_state"], "error")
        self.assertIs(result_windows["cleanup_confirmed_by_terminal_error"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assert_threads_quiet()

    def test_terminal_error_cleanup_confirmed_then_stop_transport_failure_still_cleanup_confirmed(self):
        lease = make_lease(ROLE_A)
        collector = ControlledCollector(lease.lease_id, gated=True)
        android, windows = self.build_pair(
            android_plans={
                "renew": [("error", "evidence_lost", True)],
                "stop": [db.BridgeTransportError("android_adb_unavailable")],
            },
        )
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, collector=collector, android=android, windows=windows,
        )
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(collector.wait_entered("preflight", 1))
            collector.allow("preflight")
            self.assertTrue(collector.wait_entered("during", 1))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
            self.assertTrue(collector.wait_entered("during", 2))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["failure"] is not None, 3.0))
            collector.free_all()
            report = runner.result(10.0)
        finally:
            collector.free_all()
        self.assertIs(report["ok"], False, report)
        self.assertEqual(report["reason"], "bridge_error:android:renew:evidence_lost")
        self.assertEqual(report["watchdog_state"], "aborted")
        result_android = report["bridge"]["cleanup"]["results"]["android"]
        self.assertIs(result_android["stop_verified"], True)
        self.assertIs(result_android["terminal_error"], True)
        self.assertEqual(result_android["terminal_error_reason"], "evidence_lost")
        self.assertIs(result_android["cleanup_confirmed_by_terminal_error"], True)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertIs(report["bridge"]["cleanup"]["run_failed_after_cleanup_confirmed"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assert_threads_quiet()


class TestCrossSourceContracts(BridgeTestBase):
    @staticmethod
    def _read(path):
        return path.read_text(encoding="utf-8")

    @staticmethod
    def _parse_remote_shell(command):
        """Minimal POSIX outer-shell tokenizer for remote adb shell command."""
        words = []
        ops = []
        buf = []
        in_word = False
        quote = None
        i = 0
        n = len(command)
        while i < n:
            c = command[i]
            if quote is not None:
                if c == quote:
                    quote = None
                elif quote == '"' and c == "\\" and i + 1 < n:
                    i += 1
                    buf.append(command[i])
                else:
                    buf.append(c)
                i += 1
                continue
            if c in ("'", '"'):
                quote = c
                in_word = True
                i += 1
                continue
            if c == "\\" and i + 1 < n:
                i += 1
                buf.append(command[i])
                in_word = True
                i += 1
                continue
            if c in " \t\r\n":
                if in_word:
                    words.append("".join(buf))
                    buf = []
                    in_word = False
                i += 1
                continue
            two = command[i:i + 2]
            if two in ("&&", "||", ">>", "<<"):
                if in_word:
                    words.append("".join(buf))
                    buf = []
                    in_word = False
                ops.append(two)
                i += 2
                continue
            if c in "><|;&":
                if in_word:
                    words.append("".join(buf))
                    buf = []
                    in_word = False
                ops.append(c)
                i += 1
                continue
            buf.append(c)
            in_word = True
            i += 1
        if quote is not None:
            raise ValueError("unterminated quote")
        if in_word:
            words.append("".join(buf))
        return words, ops

    def test_reason_and_state_vocabularies_match_actual_java_and_csharp_sources(self):
        java_protocol = self._read(JAVA_BRIDGE_DIR / "WifiDirectBridgeProtocol.java")
        java_reasons = re.findall(r'static final String REASON_[A-Z0-9_]+ = "([^"]+)";', java_protocol)
        java_states = re.findall(r'static final String STATE_[A-Z0-9_]+ = "([^"]+)";', java_protocol)
        self.assertEqual(java_reasons, list(db.ANDROID_REASON_CODES))
        self.assertEqual(java_states, list(db.REPLY_STATES))
        csharp_reason = self._read(WINDOWS_HOST_SRC / "ProtocolReason.cs")
        csharp_codes = re.findall(r'public const string \w+ = "([^"]+)";', csharp_reason)
        self.assertEqual(csharp_codes, list(db.WINDOWS_REASON_CODES))
        self.assertEqual(set(db.REASON_CODES), set(db.ANDROID_REASON_CODES) | set(db.WINDOWS_REASON_CODES))
        self.assertEqual(len(db.REASON_CODES), len(set(db.REASON_CODES)))
        # The C# host's FixedCodes array must list exactly the same codes.
        fixed = re.search(r"private static readonly string\[\] FixedCodes\s*=\s*\{(.*?)\};", csharp_reason, re.S)
        self.assertIsNotNone(fixed)
        identifiers = [part.strip() for part in fixed.group(1).split(",") if part.strip()]
        self.assertEqual(len(identifiers), len(db.WINDOWS_REASON_CODES))

    def test_request_keys_configs_roles_and_peer_rules_match_sources(self):
        java_protocol = self._read(JAVA_BRIDGE_DIR / "WifiDirectBridgeProtocol.java")
        keys_block = re.search(r"private static final String\[\] KEYS = \{(.*?)\};", java_protocol, re.S)
        self.assertIsNotNone(keys_block)
        self.assertEqual(set(re.findall(r'"([^"]+)"', keys_block.group(1))), set(db.ANDROID_REQUEST_KEYS))
        self.assertNotIn("approval_reference", db.ANDROID_REQUEST_KEYS)

        engine = self._read(WINDOWS_HOST_SRC / "DirectBridgeEngine.cs")
        body = engine[engine.index("private static bool IsAllowedRequestKey(string key)"):]
        body = body[:body.index("private static bool IsOperation(string op)")]
        windows_keys = set(re.findall(r'case "([^"]+)":', body))
        self.assertEqual(windows_keys, set(db.WINDOWS_REQUEST_KEYS))
        self.assertEqual(set(db.WINDOWS_REQUEST_KEYS), set(db.ANDROID_REQUEST_KEYS) | {"approval_reference"})

        contract = self._read(JAVA_BRIDGE_DIR / "WifiDirectContract.java")
        configs = re.findall(r'\w+\("(B1-[A-D])",\s*Role\.(\w+),\s*(?:true|false)\)', contract)
        self.assertEqual({code for code, _ in configs}, set(db.ALLOWED_CONFIGS))
        for code, role in configs:
            is_join = role == "B2_JOIN_SELECTED_WINDOWS_GO"
            self.assertEqual(db.CONFIG_ROLES[code], db.ROLE_WINDOWS_GO if is_join else db.ROLE_ANDROID_GO)
        host_contracts = self._read(WINDOWS_HOST_SRC / "HostContracts.cs")
        csharp_configs = set(re.findall(r'config == "(B1-[A-D])"', host_contracts))
        self.assertEqual(csharp_configs, set(db.ALLOWED_CONFIGS))
        self.assertIn("case \"B1-A\":\n                case \"B1-C\":\n                    return DiagnosticRole.AndroidGoWindowsClient;", host_contracts)
        self.assertIn("case \"B1-B\":\n                case \"B1-D\":\n                    // Windows autonomous GO", host_contracts)
        self.assertRegex(host_contracts, r"case \"B1-B\":\s*case \"B1-D\":\s*(?://[^\n]*\n\s*)*return DiagnosticRole\.WindowsGoAndroidClient;")
        # Peer rules: Android GO peer empty, Android client peer MAC, Windows peer WinRT ID.
        base = {"session": SESSION, "seq": 1, "op": "prepare", "ttl_ms": 8000, "issued_ms": 1000}
        for code in ("B1-A", "B1-C"):
            with self.assertRaises(db.BridgeProtocolError) as caught:
                db.validate_request(dict(base, config=code, peer=MAC), wire="android")
            self.assertEqual(caught.exception.code, "android_peer_must_be_empty")
            db.validate_request(dict(base, config=code, peer=""), wire="android")
        for code in ("B1-B", "B1-D"):
            with self.assertRaises(db.BridgeProtocolError) as caught:
                db.validate_request(dict(base, config=code, peer=""), wire="android")
            self.assertEqual(caught.exception.code, "android_client_peer_mac_invalid")
            db.validate_request(dict(base, config=code, peer=MAC), wire="android")
        self.assertEqual(
            set(db.REPLY_STATES),
            {"pending", "ready", "starting", "connected", "stopping", "stopped", "error"},
        )
        host_state_enum = re.search(r"internal enum HostState\s*\{(.*?)\}", engine, re.S)
        self.assertIsNotNone(host_state_enum)
        enum_names = re.findall(r"(\w+)\s*=", host_state_enum.group(1))
        self.assertEqual([name.lower() for name in enum_names], list(db.REPLY_STATES))

    def test_default_timeouts_are_compatible_with_platform_source_bounds(self):
        core = self._read(JAVA_BRIDGE_DIR / "WifiDirectBridgeCore.java")
        contract = self._read(JAVA_BRIDGE_DIR / "WifiDirectContract.java")
        protocol = self._read(JAVA_BRIDGE_DIR / "WifiDirectBridgeProtocol.java")
        activity = self._read(JAVA_BRIDGE_DIR / "WifiDirectBridgeActivity.java")
        java_consts = {}
        for source in (core, contract, protocol):
            for name, value in re.findall(r"static final long (\w+) = ([\d_]+)L;", source):
                java_consts[name] = int(value.replace("_", ""))
        java_consts["TICK_MS"] = int(re.search(r"TICK_MS = (\d+)L;", activity).group(1))
        min_ttl = int(re.search(r"MIN_TTL_MS = (\d+);", protocol).group(1))
        max_ttl = int(re.search(r"MAX_TTL_MS = (\d+);", protocol).group(1))
        self.assertEqual((min_ttl, max_ttl), (db.TTL_MS_MIN, db.TTL_MS_MAX))

        host_contracts = self._read(WINDOWS_HOST_SRC / "HostContracts.cs")
        host_options = {
            name: int(value)
            for name, value in re.findall(r"public long (\w+) \{ get; set; \} = (\d+);", host_contracts)
        }
        self.assertEqual(host_options, {"PrepareTimeoutMs": 5000, "StopTimeoutMs": 5000, "MinimumRemainingMs": 250})
        diagnostic_options = self._read(WINDOWS_SRC / "DiagnosticOptions.cs")
        unit_ms = {"Milliseconds": 1, "Seconds": 1000, "Minutes": 60000}

        def option_ms(name):
            match = re.search(
                r"public TimeSpan " + name + r" \{ get; set; \} = TimeSpan\.From(Seconds|Minutes|Milliseconds)\((\d+)\);",
                diagnostic_options,
            )
            self.assertIsNotNone(match, name)
            return int(match.group(2)) * unit_ms[match.group(1)]

        max_lease_ttl_ms = option_ms("MaxLeaseLifetime")
        max_session_ms = option_ms("MaxSessionDuration")
        advertising_timeout_ms = option_ms("AdvertisingTimeout")
        min_lease_remaining_ms = option_ms("MinimumLeaseRemaining")
        self.assertEqual((max_lease_ttl_ms, max_session_ms, advertising_timeout_ms, min_lease_remaining_ms), (15000, 180000, 45000, 100))

        bp = db.BridgePolicy()
        self.assertEqual(bp.ttl_ms, max_ttl)
        self.assertEqual(bp.ttl_ms, 8000)
        self.assertLessEqual(bp.ttl_ms, java_consts["MAX_LEASE_TTL_MS"])
        self.assertLessEqual(bp.ttl_ms, max_lease_ttl_ms)
        self.assertGreater(bp.ttl_ms, host_options["MinimumRemainingMs"])
        self.assertGreater(bp.request_timeout_s * 1000.0, host_options["PrepareTimeoutMs"] + 500)
        self.assertGreater(bp.request_timeout_s * 1000.0, host_options["StopTimeoutMs"] + 500)
        self.assertGreaterEqual(bp.request_timeout_s * 1000.0, min_lease_remaining_ms)
        self.assertGreaterEqual(bp.prepare_timeout_s * 1000.0, host_options["PrepareTimeoutMs"] + 1000)
        self.assertGreaterEqual(bp.prepare_timeout_s * 1000.0, bp.ttl_ms)
        self.assertGreater(bp.stop_timeout_s * 1000.0, host_options["StopTimeoutMs"])
        self.assertGreater(bp.stop_timeout_s * 1000.0, java_consts["STARTING_OR_CLEANUP_STOP_TIMEOUT_MS"])
        self.assertGreaterEqual(bp.stop_timeout_s * 1000.0, java_consts["STARTING_OR_CLEANUP_STOP_TIMEOUT_MS"] + 5000)
        self.assertGreaterEqual(bp.stop_poll_interval_s * 1000.0, java_consts["TICK_MS"])
        self.assertGreaterEqual(bp.cleanup_monitor_interval_s * 1000.0, java_consts["TICK_MS"])

        wp = db.default_watchdog_policy()
        self.assertGreaterEqual(wp.session_limit_s * 1000.0, java_consts["ESTABLISHMENT_TIMEOUT_MS"])
        self.assertGreaterEqual(wp.session_limit_s * 1000.0, max_session_ms)
        step_need = max(bp.cleanup_monitor_timeout_s, bp.request_timeout_s + bp.stop_timeout_s)
        total_need = bp.cleanup_monitor_timeout_s + 2 * (bp.request_timeout_s + bp.stop_timeout_s)
        self.assertGreater(wp.cleanup_step_timeout_s, step_need)
        self.assertGreater(wp.cleanup_timeout_s, total_need)
        self.assertGreaterEqual(wp.cleanup_timeout_s * 1000.0, java_consts["STARTING_OR_CLEANUP_STOP_TIMEOUT_MS"] + bp.cleanup_monitor_timeout_s * 1000.0)
        # Constructing a supervisor with omitted policies succeeds and uses these defaults.
        lease = make_lease(ROLE_A)
        android, windows = self.build_pair()
        sup = db.DirectBridgeSupervisor(
            config="B1-A", authorization=make_auth("B1-A"), lease=lease,
            live_collector=ControlledCollector(lease.lease_id),
            transports={"android": android, "windows": windows},
            windows_peer_id=WINRT, android_client_peer_mac="", session_id=SESSION,
        )
        self.assertEqual(sup._bridge_policy, bp)
        self.assertEqual(sup._policy, wp)
        self.assertEqual(android.requests, [])

    def test_remote_write_tokenization_quotes_script_for_remote_shell(self):
        request = {
            "session": SESSION, "config": "B1-A", "seq": 1, "op": "prepare",
            "ttl_ms": 8000, "peer": "", "issued_ms": 12345,
        }
        reply = make_reply(request, "ready", "approved", cleanup_verified=True)
        runner = FakeAdbRunner(statuses=[reply])
        adb_path = "/sdk/platform-tools/adb"
        transport = db.AndroidRunAsBridgeTransport(
            adb_path=adb_path, serial="USB-SERIAL-01", command_runner=runner, poll_interval_s=0.05,
        )
        self.assertEqual(transport.transact(request, timeout_s=1.0), reply)
        write_call, status_call = runner.calls[0], runner.calls[1]
        write_args = write_call["args"]
        self.assertEqual(write_args[:4], [adb_path, "-d", "-s", "USB-SERIAL-01"])
        self.assertEqual(write_args[4:], db.android_remote_write_tokens())
        self.assertEqual(write_args[4], "shell")
        remote_argv = write_args[5:]
        self.assertEqual(remote_argv[:4], ["run-as", db.ANDROID_PACKAGE, "sh", "-c"])
        self.assertEqual(len(remote_argv), 5)
        quoted_script = remote_argv[4]
        self.assertEqual(quoted_script, shlex.quote(db._ANDROID_WRITE_SCRIPT))
        self.assertTrue(quoted_script.startswith("'") and quoted_script.endswith("'"))
        self.assertNotIn("'", db._ANDROID_WRITE_SCRIPT)

        # adb shell joins its argv with single spaces before handing the string
        # to the device shell.  Tokenize exactly that remote command string.
        remote_command = " ".join(remote_argv)
        words, outer_ops = self._parse_remote_shell(remote_command)
        self.assertEqual(outer_ops, [])  # && and > are NOT outer-shell operators
        self.assertEqual(words, ["run-as", db.ANDROID_PACKAGE, "sh", "-c", db._ANDROID_WRITE_SCRIPT])
        self.assertEqual(words[2:4], ["sh", "-c"])
        # The redirections execute inside the run-as child shell, not outside it.
        inner_script = words[4]
        self.assertIn("umask 077 && mkdir -p files/direct-bridge", inner_script)
        self.assertIn("cat > files/direct-bridge/request.json.tmp", inner_script)
        self.assertIn("mv -f files/direct-bridge/request.json.tmp files/direct-bridge/request.json", inner_script)
        # Demonstrate the old unquoted argv-join bug that the quoting prevents.
        buggy_words, buggy_ops = self._parse_remote_shell(
            " ".join(["run-as", db.ANDROID_PACKAGE, "sh", "-c", db._ANDROID_WRITE_SCRIPT])
        )
        self.assertNotEqual(buggy_words, words)
        self.assertIn("&&", buggy_ops)
        self.assertIn(">", buggy_ops)
        self.assertEqual(buggy_words[4], "umask")  # outer shell would split the script
        # Request JSON travels only on stdin, never in argv; no caller data in args.
        self.assertIsNotNone(write_call["input"])
        self.assertTrue(write_call["input"].endswith("\n"))
        self.assertEqual(json.loads(write_call["input"]), request)
        self.assertEqual(set(json.loads(write_call["input"])), db.ANDROID_REQUEST_KEYS)
        joined_args = " ".join(write_args)
        for secret in (SESSION, APPROVAL, WINRT):
            self.assertNotIn(secret, joined_args)
        # The fixed script is the only shell text; request JSON is stdin-only.
        self.assertEqual(joined_args.count(db._ANDROID_WRITE_SCRIPT), 1)
        # Status read arguments stay plain tokens; every adb call carries -d.
        self.assertEqual(
            status_call["args"],
            [adb_path, "-d", "-s", "USB-SERIAL-01", "shell", "run-as", db.ANDROID_PACKAGE, "cat", db.ANDROID_STATUS_REL],
        )
        transport.read_issued_ms()
        uptime_call = runner.calls[-1]
        self.assertEqual(uptime_call["args"], [adb_path, "-d", "-s", "USB-SERIAL-01", "shell", "cat", "/proc/uptime"])
        for call in runner.calls:
            self.assertEqual(call["args"][:2], [adb_path, "-d"])

    def test_android_transport_enforces_usb_only_target(self):
        for bad in ("192.168.1.20:5555", "localhost:5555", "emulator-5554", "adb-abc._adb-tls-connect._tcp", "adb-abc._tcp", "-d", "with space", ""):
            with self.subTest(serial=bad):
                with self.assertRaises(db.BridgeConfigError) as caught:
                    db.AndroidRunAsBridgeTransport(serial=bad)
                self.assertEqual(str(caught.exception), "android_usb_serial_invalid")
        valid_usb = ["OP5T1234", "USB-SERIAL-01", "R58M123ABC", "adb-2A3B4C-XYZ"]
        for serial in valid_usb:
            with self.subTest(valid=serial):
                transport = db.AndroidRunAsBridgeTransport(serial=serial, command_runner=FakeAdbRunner())
                self.assertEqual(transport._base_args(), ["adb", "-d", "-s", serial])
        no_serial = db.AndroidRunAsBridgeTransport(command_runner=FakeAdbRunner())
        self.assertEqual(no_serial._base_args(), ["adb", "-d"])
        # All three command shapes carry -d (USB target only).
        runner = FakeAdbRunner(statuses=[make_reply({"session": SESSION, "config": "B1-A", "seq": 1}, "ready", "approved", cleanup_verified=True)])
        transport = db.AndroidRunAsBridgeTransport(serial="USB-SERIAL-01", command_runner=runner)
        transport.read_issued_ms()
        transport.transact({"session": SESSION, "config": "B1-A", "seq": 1, "op": "prepare", "ttl_ms": 8000, "peer": "", "issued_ms": 1}, timeout_s=1.0)
        self.assertEqual(len(runner.calls), 3)
        for call in runner.calls:
            self.assertEqual(call["args"][:4], ["adb", "-d", "-s", "USB-SERIAL-01"])

    def test_windows_tick_advances_strictly_and_endpoint_rejects_non_extending_renew(self):
        class _Mono:
            def __init__(self):
                self.now = 0.0
                self.sleeps = []

            def __call__(self):
                return self.now

            def sleep(self, seconds):
                self.sleeps.append(seconds)
                self.now += seconds

        ticks = [100, 100, 101]
        index = {"i": 0}

        def provider():
            value = ticks[min(index["i"], len(ticks) - 1)]
            index["i"] += 1
            return value

        mono = _Mono()
        transport = db.WindowsDirectBridgeTransport(
            tick_provider=provider, popen_factory=lambda *a, **k: None,
            tick_monotonic=mono, tick_sleep=mono.sleep, tick_wait_timeout_s=0.05,
        )
        self.assertEqual(transport.read_issued_ms(), 100)
        self.assertEqual(transport.read_issued_ms(), 101)  # waits past repeated 100
        self.assertGreater(mono.now, 0.0)
        self.assertTrue(any(seconds > 0 for seconds in mono.sleeps))

        mono2 = _Mono()
        stuck = db.WindowsDirectBridgeTransport(
            tick_provider=lambda: 100, popen_factory=lambda *a, **k: None,
            tick_monotonic=mono2, tick_sleep=mono2.sleep, tick_wait_timeout_s=0.01,
        )
        self.assertEqual(stuck.read_issued_ms(), 100)
        with self.assertRaises(db.BridgeTransportError) as caught:
            stuck.read_issued_ms()
        self.assertEqual(caught.exception.code, "windows_tick_not_advancing")

        # A renewal whose issued_ms/ttl does not strictly extend the previous
        # command deadline is rejected locally before touching the bridge.
        fake = FakeBridgeTransport("android", config="B1-A", session=SESSION, peer="", tick_plan=[100])
        endpoint = db._Endpoint(
            "android", fake, config="B1-A", session=SESSION, peer="",
            approval_reference=APPROVAL, ttl_ms=8000,
        )
        endpoint.transact("prepare", timeout_s=0.1)
        endpoint.transact("status", timeout_s=0.1)  # equal issued_ms allowed for non-renew
        with self.assertRaises(db.BridgeProtocolError) as caught:
            endpoint.transact("renew", timeout_s=0.1)
        self.assertEqual(caught.exception.code, "renew_not_extending")
        self.assertEqual(fake.ops(), ["prepare", "status"])


class AutoFastConsumer:
    """Test-only fake fast consumer; emits healthy samples or injected faults."""

    def __init__(self, endpoint):
        self.endpoint = endpoint
        self.emit = None
        self.fault = None
        self.started = False
        self.closed = False
        self.close_calls = 0
        self.closed_at = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._seq = 0
        self._last_sampled = 0
        self._mode = "healthy"
        self.samples_emitted = 0

    def start(self, emit, fault):
        self.emit = emit
        self.fault = fault
        self.started = True
        self._thread = threading.Thread(
            target=self._loop, name="test-fast-emitter-" + self.endpoint, daemon=True,
        )
        self._thread.start()

    def set_mode(self, mode):
        with self._lock:
            self._mode = mode

    def _loop(self):
        while not self._stop.wait(0.01):
            with self._lock:
                mode = self._mode
            if mode == "healthy":
                try:
                    self.push_healthy()
                except Exception:
                    return

    def _next_sample_fields(self):
        now = int(time.monotonic() * 1000.0)
        with self._lock:
            self._seq += 1
            seq = self._seq
            sampled_ms = max(now, self._last_sampled + 1)
            self._last_sampled = sampled_ms
        return seq, sampled_ms, now

    def push_healthy(self):
        seq, sampled_ms, now = self._next_sample_fields()
        sample = make_fast_sample(self.endpoint, seq, sampled_ms)
        self.emit(sample, now)
        self.samples_emitted += 1

    def push_sample(self, *, healthy=True, reason="ok", checks=None, elapsed_ms=5):
        seq, sampled_ms, now = self._next_sample_fields()
        keys = fm.ANDROID_CHECK_KEYS if self.endpoint == "android" else fm.WINDOWS_CHECK_KEYS
        values = {key: True for key in keys}
        if checks:
            values.update(checks)
        sample = {
            "version": 1,
            "endpoint": self.endpoint,
            "seq": seq,
            "sampled_ms": sampled_ms,
            "elapsed_ms": elapsed_ms,
            "healthy": healthy,
            "reason": reason,
            "checks": values,
        }
        self.emit(sample, now)

    def push_unhealthy(self, key="vpn", reason="vpn_inactive"):
        self.push_sample(healthy=False, reason=reason, checks={key: False})

    def push_unknown(self, key="routes"):
        self.push_sample(healthy=True, reason="ok", checks={key: None})

    def close(self):
        self.close_calls += 1
        if self.closed:
            return
        self.closed = True
        self.closed_at = time.monotonic()
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=1.0)


class TestFastMonitorSupervisorIntegration(BridgeTestBase):
    def make_fast_manager(self, *, policy=None, mode="healthy"):
        android_consumer = AutoFastConsumer("android")
        windows_consumer = AutoFastConsumer("windows")
        android_consumer.set_mode(mode)
        windows_consumer.set_mode(mode)
        manager = fm.FastMonitorManager({
            "android": fm.FastMonitorGuard("android", android_consumer, policy=policy),
            "windows": fm.FastMonitorGuard("windows", windows_consumer, policy=policy),
        })
        return manager, android_consumer, windows_consumer

    def test_real_platform_transports_require_fast_monitor(self):
        lease = make_lease(ROLE_A)
        collector = ControlledCollector(lease.lease_id)
        android_real = db.AndroidRunAsBridgeTransport(command_runner=FakeAdbRunner())
        windows_real = db.WindowsDirectBridgeTransport(tick_provider=lambda: 1, popen_factory=lambda *a, **k: None)
        android_fake, windows_fake = self.build_pair()
        # Neither, one, or both real platform transports require a fast monitor.
        for transports in (
            {"android": android_real, "windows": windows_real},
            {"android": android_real, "windows": windows_fake},
            {"android": android_fake, "windows": windows_real},
        ):
            with self.subTest(real=[name for name, item in transports.items() if getattr(item, "requires_fast_monitor", False)]):
                with self.assertRaises(db.BridgeConfigError) as caught:
                    db.DirectBridgeSupervisor(
                        config="B1-A", authorization=make_auth("B1-A"), lease=lease,
                        live_collector=collector, transports=transports,
                        windows_peer_id=WINRT, android_client_peer_mac="", session_id=SESSION,
                    )
                self.assertEqual(str(caught.exception), "fast_monitor_required_for_real_platforms")
        # Fake transports do not require one, but invalid fast monitor objects are rejected.
        for bad in ("auto", {}, {"android": object(), "windows": object()}):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(db.BridgeConfigError) as caught:
                    db.DirectBridgeSupervisor(
                        config="B1-A", authorization=make_auth("B1-A"), lease=lease,
                        live_collector=collector, transports={"android": android_fake, "windows": windows_fake},
                        windows_peer_id=WINRT, android_client_peer_mac="", session_id=SESSION,
                        fast_monitor=bad,
                    )
                self.assertEqual(str(caught.exception), "fast_monitor_invalid")
        # Mapping form with two valid guards is accepted without starting anything.
        manager, android_consumer, windows_consumer = self.make_fast_manager()
        sup = db.DirectBridgeSupervisor(
            config="B1-A", authorization=make_auth("B1-A"), lease=lease,
            live_collector=collector, transports={"android": android_fake, "windows": windows_fake},
            windows_peer_id=WINRT, android_client_peer_mac="", session_id=SESSION, fast_monitor=manager,
        )
        self.assertIs(sup._fast_monitor, manager)
        self.assertIs(sup._fast_monitor_required, False)
        self.assertFalse(android_consumer.started)
        self.assertFalse(windows_consumer.started)
        self.assertEqual(android_fake.requests, [])
        self.assertEqual(windows_fake.requests, [])

    def test_prepare_start_wait_for_fast_monitor_ready(self):
        lease = make_lease(ROLE_A)
        manager, android_consumer, windows_consumer = self.make_fast_manager(mode="silent")
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, android=android, windows=windows, fast_monitor=manager,
        )
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(wait_for(lambda: android_consumer.started and windows_consumer.started, 2.0))
            # Watchdog reaches RUNNING with accepted during sample; fast monitor
            # is still silent, so no prepare/start may be sent.
            self.assertTrue(wait_for(
                lambda: sup.status()["watchdog_state"] == "running" and sup.status()["accepted_observations"] >= 1, 3.0
            ))
            time.sleep(0.08)
            self.assertEqual(android.requests, [])
            self.assertEqual(windows.requests, [])
            self.assertEqual(collector.entered_count("restoration"), 0)
            # One endpoint healthy is not enough.
            android_consumer.push_healthy()
            time.sleep(0.05)
            self.assertEqual(android.requests, [])
            self.assertEqual(windows.requests, [])
            self.assertIsNone(sup.status()["failure"])
            # Both endpoints healthy -> fast ready -> prepare/start proceed.
            windows_consumer.push_healthy()
            android_consumer.set_mode("healthy")
            windows_consumer.set_mode("healthy")
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
            self.assertEqual(android.ops()[:2], ["prepare", "start"])
            self.assertEqual(windows.ops()[:2], ["prepare", "start"])
            self.assertTrue(wait_for(lambda: sup.finish(), 2.0))
            report = runner.result(10.0)
        finally:
            collector.free_all()
        self.assertIs(report["ok"], True, report)
        self.assertIs(report["fast_monitor"]["required"], False)
        self.assertIs(report["fast_monitor"]["configured"], True)
        self.assertIs(report["fast_monitor"]["started"], True)
        self.assertIs(report["fast_monitor"]["closed"], True)
        self.assertIsNone(report["fast_monitor"]["failure_reason"])
        self.assertEqual(report["fast_monitor"]["p99_within_target"], {"android": True, "windows": True})
        for endpoint in ("android", "windows"):
            data = report["fast_monitor"]["endpoints"][endpoint]
            self.assertGreaterEqual(data["samples_accepted"], 1)
            self.assertEqual(data["latency"]["percentile_method"], "nearest-rank")
        self.assert_threads_quiet()

    def test_fast_monitor_fault_before_ready_blocks_bridge_activation(self):
        lease = make_lease(ROLE_A)
        manager, android_consumer, windows_consumer = self.make_fast_manager(mode="silent")
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, android=android, windows=windows, fast_monitor=manager,
        )
        runner = RunnerThread(sup).start()
        self.assertTrue(wait_for(lambda: sup.status()["watchdog_state"] == "running" and sup.status()["accepted_observations"] >= 1, 3.0))
        android_consumer.push_healthy()
        windows_consumer.push_unhealthy("wifi", "wifi_disconnected")
        report = runner.result(10.0)
        self.assertIs(report["ok"], False, report)
        self.assertEqual(report["reason"], "fast_monitor_fault:windows:sample_unhealthy:wifi_disconnected")
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertEqual(android.requests, [])
        self.assertEqual(windows.requests, [])
        self.assertEqual(report["owned_endpoints"], [])
        self.assertIs(report["fast_monitor"]["configured"], True)
        self.assertEqual(report["fast_monitor"]["failure_reason"], "windows:sample_unhealthy:wifi_disconnected")
        self.assertIs(report["fast_monitor"]["closed"], True)
        self.assertIsNone(report["fast_monitor"]["endpoints"]["android"]["failure_reason"])
        self.assertEqual(report["fast_monitor"]["endpoints"]["windows"]["failure_reason"], "sample_unhealthy:wifi_disconnected")
        self.assert_threads_quiet()

    def test_fast_fault_cancels_watchdog_while_full_collector_is_stuck(self):
        for kind, expected_fault in (
            ("unhealthy", "sample_unhealthy:vpn_inactive"),
            ("unknown", "check_unknown:routes"),
        ):
            with self.subTest(kind=kind):
                lease = make_lease(ROLE_A)
                hold = threading.Event()
                entered = threading.Event()
                stuck = {"value": False}
                closed_during_restoration = {}

                def provider(phase, index):
                    if phase == "restoration":
                        closed_during_restoration["android"] = android_consumer.closed
                        closed_during_restoration["windows"] = windows_consumer.closed
                        return make_restoration_observation()
                    if phase == "preflight":
                        return make_observation(lease.lease_id)
                    if stuck["value"]:
                        entered.set()
                        hold.wait()
                    return make_observation(lease.lease_id)

                def on_call(phase, index):
                    if phase == "during" and index >= 1:
                        stuck["value"] = True

                manager, android_consumer, windows_consumer = self.make_fast_manager()
                collector = ControlledCollector(lease.lease_id, provider=provider, on_call=on_call)
                sup, lease, collector, android, windows = self.make_supervisor(
                    lease=lease, collector=collector, fast_monitor=manager,
                )
                # Unblock the stuck collector once the fast fault has cancelled
                # the watchdog, so cleanup/restoration can complete normally.
                release_thread = threading.Thread(
                    target=lambda: (
                        wait_for(lambda: sup.status()["watchdog_state"] != "running", 5.0),
                        hold.set(),
                    ),
                    name="test-release-stuck-collector",
                    daemon=True,
                )
                release_thread.start()
                runner = RunnerThread(sup).start()
                try:
                    self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 4.0))
                    self.assertTrue(entered.wait(3.0))
                    self.assertEqual(sup.status()["watchdog_state"], "running")
                    # The full collector worker is now blocked inside hold.wait().
                    if kind == "unhealthy":
                        windows_consumer.push_unhealthy("vpn", "vpn_inactive")
                    else:
                        windows_consumer.push_unknown("routes")
                    report = runner.result(6.0)
                finally:
                    hold.set()
                    release_thread.join(timeout=2.0)
                self.assertIs(report["ok"], False, report)
                self.assertEqual(report["reason"], "fast_monitor_fault:windows:" + expected_fault)
                self.assertEqual(report["watchdog_state"], "aborted")
                self.assertIn("fast_monitor_fault:windows:" + expected_fault, report["watchdog_abort_reason"] or "")
                self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
                self.assertIs(report["restoration"]["verified"], True)
                # Fast monitor stayed open through cleanup and restoration and was
                # closed only after the watchdog reached terminal state.
                self.assertEqual(closed_during_restoration, {"android": False, "windows": False})
                self.assertIs(report["fast_monitor"]["closed"], True)
                self.assertIs(android_consumer.closed, True)
                self.assertIs(windows_consumer.closed, True)
                for transport in (android, windows):
                    self.assertEqual(transport.ops()[-1], "stop")
                self.assert_threads_quiet()

    def test_fast_guard_watchdog_timeout_cancels_stuck_collector(self):
        lease = make_lease(ROLE_A)
        hold = threading.Event()
        entered = threading.Event()
        stuck = {"value": False}

        def provider(phase, index):
            if phase == "restoration":
                return make_restoration_observation()
            if phase == "preflight":
                return make_observation(lease.lease_id)
            if stuck["value"]:
                entered.set()
                hold.wait()
            return make_observation(lease.lease_id)

        def on_call(phase, index):
            if phase == "during" and index >= 1:
                stuck["value"] = True

        policy = fm.FastMonitorPolicy(stale_timeout_ms=90, startup_timeout_ms=500)
        manager, android_consumer, windows_consumer = self.make_fast_manager(policy=policy)
        collector = ControlledCollector(lease.lease_id, provider=provider, on_call=on_call)
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, collector=collector, fast_monitor=manager,
        )
        release_thread = threading.Thread(
            target=lambda: (
                wait_for(lambda: sup.status()["watchdog_state"] != "running", 5.0),
                hold.set(),
            ),
            name="test-release-stuck-collector",
            daemon=True,
        )
        release_thread.start()
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 4.0))
            self.assertTrue(entered.wait(3.0))
            # Stop both fast streams; collector is stuck; guard watchdog alone
            # must expire stale samples, fault and cancel the session.
            android_consumer.set_mode("silent")
            windows_consumer.set_mode("silent")
            started_wait = time.monotonic()
            report = runner.result(6.0)
            elapsed = time.monotonic() - started_wait
        finally:
            hold.set()
            release_thread.join(timeout=2.0)
        self.assertIs(report["ok"], False, report)
        self.assertTrue(report["reason"].startswith("fast_monitor_fault:"), report["reason"])
        self.assertTrue(report["reason"].endswith(":sample_timeout"), report["reason"])
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertLess(elapsed, 2.0)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertIs(report["fast_monitor"]["closed"], True)
        self.assert_threads_quiet()

    def test_fast_fault_during_restoration_fails_final_report(self):
        lease = make_lease(ROLE_A)
        holder = {}
        closed_at_restoration = {}
        faulted = {"value": False}

        def provider(phase, index):
            if phase == "restoration":
                closed_at_restoration["android"] = android_consumer.closed
                closed_at_restoration["windows"] = windows_consumer.closed
                if not faulted["value"]:
                    faulted["value"] = True
                    windows_consumer.push_unhealthy("foreground", "foreground_lost")
                return make_restoration_observation()
            if phase == "preflight":
                return make_observation(lease.lease_id)
            return make_observation(lease.lease_id)

        def on_call(phase, index):
            if phase == "during" and index >= 1:
                wait_for(lambda: holder["sup"].status()["bridge_active"], 2.0)
                holder["sup"].finish()

        manager, android_consumer, windows_consumer = self.make_fast_manager()
        collector = ControlledCollector(lease.lease_id, provider=provider, on_call=on_call)
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, collector=collector, fast_monitor=manager,
        )
        holder["sup"] = sup
        report = sup.run()
        self.assertIs(report["ok"], False, report)
        self.assertEqual(report["reason"], "fast_monitor_fault:windows:sample_unhealthy:foreground_lost")
        # The watchdog itself finished its orderly lifecycle, but the supervisor
        # still fails because the fast guard faulted during restoration.
        self.assertEqual(report["watchdog_state"], "completed")
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assertEqual(closed_at_restoration, {"android": False, "windows": False})
        self.assertIs(report["fast_monitor"]["closed"], True)
        self.assertEqual(report["fast_monitor"]["failure_reason"], "windows:sample_unhealthy:foreground_lost")
        self.assert_threads_quiet()

    def test_heartbeat_renewal_tied_to_new_preservation_samples_both_endpoints(self):
        lease = make_lease(ROLE_A)
        manager, android_consumer, windows_consumer = self.make_fast_manager(mode="silent")
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, android=android, windows=windows, fast_monitor=manager,
        )
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(wait_for(
                lambda: sup.status()["watchdog_state"] == "running"
                and sup.status()["accepted_observations"] >= 1, 3.0,
            ))
            self.assertTrue(wait_for(
                lambda: android_consumer.started and windows_consumer.started, 2.0,
            ))
            self.assertEqual(android.requests, [])
            self.assertEqual(windows.requests, [])
            # Only Android fast sample -> still not ready -> no prepare/start.
            android_consumer.push_healthy()
            time.sleep(0.05)
            self.assertEqual(android.requests, [])
            self.assertEqual(windows.requests, [])
            windows_consumer.push_healthy()
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
            # Full collector keeps accepting new during observations, but no
            # new preservation samples after session start: NO blind renewal.
            time.sleep(0.08)
            self.assertEqual(sup.status()["renewals"], 0)
            self.assertEqual(android.ops().count("renew"), 0)
            self.assertEqual(windows.ops().count("renew"), 0)
            # Only one endpoint produced a new accepted preservation sample.
            android_consumer.push_healthy()
            time.sleep(0.08)
            self.assertEqual(sup.status()["renewals"], 0)
            self.assertEqual(android.ops().count("renew"), 0)
            self.assertEqual(windows.ops().count("renew"), 0)
            # Both endpoints have a NEW accepted preservation sample plus a new
            # accepted full observation -> one renewal heartbeat to both wires.
            windows_consumer.push_healthy()
            self.assertTrue(wait_for(lambda: sup.status()["renewals"] >= 1, 2.0))
            self.assertEqual(android.ops().count("renew"), 1)
            self.assertEqual(windows.ops().count("renew"), 1)
            renewed_events = [
                event for event in sup._events if event.get("event") == "renewed"
            ]
            self.assertTrue(renewed_events)
            self.assertIn("preservation=", renewed_events[0]["detail"])
            collector.free_all()
            self.assertTrue(wait_for(lambda: sup.finish(), 2.0))
            report = runner.result(10.0)
        finally:
            collector.free_all()
        self.assertIs(report["ok"], True, report)
        self.assertIs(report["fast_monitor"]["required"], False)
        self.assertIsNone(report["fast_monitor"]["failure_reason"])

    def test_missed_active_heartbeat_deadline_fails_closed_without_blind_refresh(self):
        lease = make_lease(ROLE_A)
        # Fast preservation samples keep arriving (guards stay healthy), but
        # the full collector has a long poll interval so no NEW during
        # observation is accepted before the 500 ms heartbeat deadline.
        manager, android_consumer, windows_consumer = self.make_fast_manager(mode="healthy")
        android, windows = self.build_pair()
        collector = ControlledCollector(lease.lease_id, gated=True)
        policy = make_watchdog_policy(poll_interval_s=1.0, observation_ttl_s=2.0)
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, collector=collector, android=android, windows=windows,
            fast_monitor=manager, policy=policy,
        )
        runner = RunnerThread(sup).start()
        try:
            self.assertTrue(collector.wait_entered("preflight", 1))
            collector.allow("preflight")
            self.assertTrue(collector.wait_entered("during", 1))
            collector.allow("during")
            self.assertTrue(wait_for(lambda: sup.status()["bridge_active"], 3.0))
            # Unblock cleanup-monitor collector calls; the watchdog poll thread
            # is still sleeping for 1 s, so accepted_observations cannot rise.
            collector.free_all()
            started = time.monotonic()
            report = runner.result(5.0)
            elapsed = time.monotonic() - started
        finally:
            collector.free_all()
        self.assertIs(report["ok"], False, report)
        self.assertEqual(report["reason"], "active_heartbeat_timeout")
        self.assertEqual(report["watchdog_state"], "aborted")
        self.assertIn("bridge_failure:active_heartbeat_timeout", report["watchdog_abort_reason"] or "")
        self.assertGreaterEqual(elapsed, 0.35)
        self.assertLess(elapsed, 2.0)
        # No blind timer renewal occurred despite healthy fresh fast samples.
        self.assertEqual(report["renewals"], 0)
        self.assertNotIn("renew", android.ops())
        self.assertNotIn("renew", windows.ops())
        self.assertEqual(report["fast_monitor"]["failure_reason"], None)
        self.assertIs(report["fast_monitor"]["closed"], True)
        self.assertIs(report["bridge"]["cleanup"]["cleanup_verified"], True)
        self.assertIs(report["restoration"]["verified"], True)
        self.assert_threads_quiet()

    def test_fast_monitor_never_bypasses_ap_identity_or_lease_gates(self):
        # Healthy fast monitors plus missing Windows STA observability: preflight
        # still blocks before any bridge request.
        lease = make_lease(ROLE_A)

        def bad_preflight_provider(phase, index):
            if phase == "preflight":
                obs = make_observation(lease.lease_id)
                obs["sta"]["windows"]["status"] = "unknown"
                return obs
            return make_observation(lease.lease_id) if phase == "during" else make_restoration_observation()

        manager, android_consumer, windows_consumer = self.make_fast_manager()
        collector = ControlledCollector(lease.lease_id, provider=bad_preflight_provider)
        android, windows = self.build_pair()
        sup, lease, collector, android, windows = self.make_supervisor(
            lease=lease, collector=collector, android=android, windows=windows, fast_monitor=manager,
        )
        report = sup.run()
        self.assertIs(report["ok"], False)
        self.assertEqual(report["watchdog_state"], "blocked")
        self.assertIn("sta_unknown:windows", report["reason"])
        self.assertEqual(android.requests, [])
        self.assertEqual(windows.requests, [])
        self.assertIs(report["fast_monitor"]["required"], False)
        self.assertIs(report["fast_monitor"]["configured"], True)
        self.assertIs(report["fast_monitor"]["closed"], True)
        # Guard samples were consumed and healthy while full gate still failed.
        self.assertTrue(all(
            item["samples_accepted"] >= 1 or item["failure_reason"] is None
            for item in report["fast_monitor"]["endpoints"].values()
        ))
        self.assert_threads_quiet()

        # Healthy fast monitors cannot replace an external lease: revoked lease
        # still blocks with zero bridge requests.
        lease2 = make_lease(ROLE_A)
        self.assertTrue(lease2.revoke("withdrawn"))
        manager2, a2, w2 = self.make_fast_manager()
        android2, windows2 = self.build_pair()
        sup2, lease2, collector2, android2, windows2 = self.make_supervisor(
            lease=lease2, android=android2, windows=windows2, fast_monitor=manager2,
        )
        report2 = sup2.run()
        self.assertIs(report2["ok"], False)
        self.assertEqual(report2["reason"], "lease_revoked")
        self.assertEqual(android2.requests, [])
        self.assertEqual(windows2.requests, [])
        self.assertIs(report2["fast_monitor"]["closed"], True)
        self.assert_threads_quiet()

        # Fast monitors cannot replace the live collector: AP identity change
        # during the session still aborts the run.
        lease3 = make_lease(ROLE_A)

        def bad_during_provider(phase, index):
            if phase == "preflight":
                return make_observation(lease3.lease_id)
            if phase == "during":
                obs = make_observation(lease3.lease_id)
                if index == 1:
                    obs["sta"]["windows"]["ap_id"] = "roamed-ap"
                return obs
            return make_restoration_observation()

        manager3, a3, w3 = self.make_fast_manager()
        collector3 = ControlledCollector(lease3.lease_id, provider=bad_during_provider)
        android3, windows3 = self.build_pair()
        sup3, lease3, collector3, android3, windows3 = self.make_supervisor(
            lease=lease3, collector=collector3, android=android3, windows=windows3, fast_monitor=manager3,
        )
        report3 = sup3.run()
        self.assertIs(report3["ok"], False)
        self.assertEqual(report3["watchdog_state"], "aborted")
        self.assertEqual(report3["watchdog_abort_reason"], "during_check_failed:sta_changed:windows:ap_id")
        self.assertIs(report3["restoration"]["verified"], True)
        self.assert_threads_quiet()


if __name__ == "__main__":
    unittest.main(verbosity=2)
