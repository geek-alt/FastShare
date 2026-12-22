"""Offline tests for direct_bounded_probe.py.

Every test injects a fake resolver and fake socket factory (or asserts that
neither is called); no test reaches the network or physical hardware.
"""
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import direct_bounded_probe as dbp

SECRET_APPROVAL = "approval-SECRET-reference-do-not-leak"
VALID_INFOS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 443))]


class FakeClock:
    def __init__(self, start=100.0):
        self.now = float(start)
        self._lock = threading.Lock()

    def __call__(self):
        with self._lock:
            return self.now

    def advance(self, delta):
        with self._lock:
            self.now += float(delta)
        return self.now

    def set(self, value):
        with self._lock:
            self.now = float(value)
        return self.now


class FakeResolver:
    def __init__(self, infos=None, exc=None, hook=None):
        self.infos = VALID_INFOS if infos is None else infos
        self.exc = exc
        self.hook = hook
        self.calls = []

    def __call__(self, host, port, *args, **kwargs):
        self.calls.append((host, port, args, kwargs))
        if self.hook is not None:
            self.hook(host, port, args, kwargs)
        if self.exc is not None:
            raise self.exc
        if callable(self.infos):
            return self.infos()
        return self.infos


def _forbid_method(name):
    def fn(self, *args, **kwargs):
        self.bad_calls.append(name)
        raise AssertionError(name + " must not be called")
    return fn


class FakeSocket:
    def __init__(self, factory, family, socktype, proto):
        self.factory = factory
        self.args = (family, socktype, proto)
        self.settimeout_calls = []
        self.connect_calls = []
        self.closed = False
        self.bad_calls = []

    def settimeout(self, value):
        self.settimeout_calls.append(value)

    def connect_ex(self, sockaddr):
        self.connect_calls.append(sockaddr)
        hook = self.factory.connect_hook
        if hook is not None:
            hook(self, sockaddr)
        outcome = self.factory.outcome
        if isinstance(outcome, BaseException):
            raise outcome
        if callable(outcome):
            return outcome(self, sockaddr)
        return outcome

    def close(self):
        self.closed = True

    bind = _forbid_method("bind")
    setsockopt = _forbid_method("setsockopt")
    send = _forbid_method("send")
    sendall = _forbid_method("sendall")
    sendto = _forbid_method("sendto")
    recv = _forbid_method("recv")
    recvfrom = _forbid_method("recvfrom")
    shutdown = _forbid_method("shutdown")
    connect = _forbid_method("connect")


class SocketFactory:
    def __init__(self, outcome=0, connect_hook=None):
        self.outcome = outcome
        self.connect_hook = connect_hook
        self.calls = []
        self.instances = []

    def __call__(self, family, socktype, proto):
        self.calls.append((family, socktype, proto))
        sock = FakeSocket(self, family, socktype, proto)
        self.instances.append(sock)
        return sock


class ProbeTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "private-state"

    def auth(self, reference=SECRET_APPROVAL):
        return dbp.ProbeAuthorization(approval_reference=reference, operator_approved=True)

    def make_probe(self, *, state_dir=None, state_path=None, reference=SECRET_APPROVAL,
                   wall=None, mono=None, resolver=None, sockets=None,
                   callback_timeout_s=0.15, success_reuse_s=dbp.SUCCESS_REUSE_S,
                   platform="win32"):
        wall = FakeClock(1000.0) if wall is None else wall
        mono = FakeClock(100.0) if mono is None else mono
        resolver = FakeResolver() if resolver is None else resolver
        sockets = SocketFactory() if sockets is None else sockets
        kwargs = dict(
            callback_timeout_s=callback_timeout_s,
            success_reuse_s=success_reuse_s,
            clock=mono,
            wall_clock=wall,
            platform=platform,
            resolver=resolver,
            socket_factory=sockets,
        )
        if state_path is not None:
            kwargs["state_path"] = state_path
        else:
            kwargs["state_dir"] = self.state_dir if state_dir is None else state_dir
        probe = dbp.AuthorizedBoundedProbe(self.auth(reference), **kwargs)
        return probe, wall, mono, resolver, sockets

    def state_json(self, probe):
        return json.loads(probe.state_path.read_text(encoding="utf-8"))

    def advance(self, wall, mono, delta):
        wall.advance(delta)
        mono.advance(delta)


class AuthorizationValidationTests(ProbeTestBase):
    def test_authorization_requires_literal_operator_approval_and_reference(self):
        bad = [
            dict(approval_reference=SECRET_APPROVAL, operator_approved=False),
            dict(approval_reference=SECRET_APPROVAL, operator_approved=1),
            dict(approval_reference=SECRET_APPROVAL),
            dict(approval_reference="", operator_approved=True),
            dict(approval_reference="   ", operator_approved=True),
            dict(approval_reference=123, operator_approved=True),
            dict(approval_reference="x" * 513, operator_approved=True),
        ]
        for kwargs in bad:
            with self.assertRaises(dbp.BoundedProbeConfigError) as caught:
                dbp.ProbeAuthorization(**kwargs)
            self.assertIn(
                caught.exception.code,
                ("operator_approval_required", "approval_reference_invalid"),
            )
        auth = dbp.ProbeAuthorization(SECRET_APPROVAL, True)
        self.assertNotIn(SECRET_APPROVAL, repr(auth))
        self.assertNotIn(SECRET_APPROVAL, str(auth))

    def test_constructor_requires_authorization_and_valid_runtime_config(self):
        with self.assertRaises(dbp.BoundedProbeConfigError) as caught:
            dbp.AuthorizedBoundedProbe(object(), state_dir=self.state_dir)
        self.assertEqual(caught.exception.code, "authorization_required")
        auth = self.auth()
        bad_calls = [
            dict(callback_timeout_s=0.0),
            dict(callback_timeout_s=0.009),
            dict(callback_timeout_s=0.51),
            dict(callback_timeout_s=True),
            dict(callback_timeout_s=float("nan")),
            dict(success_reuse_s=-0.01),
            dict(success_reuse_s=0.26),
            dict(success_reuse_s=True),
            dict(state_dir=self.state_dir, state_path=self.root / "x.json"),
            dict(clock="not callable"),
            dict(wall_clock="not callable"),
            dict(platform=""),
            dict(platform=7),
            dict(resolver="not callable"),
            dict(socket_factory="not callable"),
        ]
        for kwargs in bad_calls:
            with self.assertRaises(dbp.BoundedProbeConfigError):
                dbp.AuthorizedBoundedProbe(auth, **kwargs)
        # Construction is offline and side-effect free: no state directory yet.
        self.assertFalse(self.state_dir.exists())

    def test_from_provider_liveness_authorization_requires_exact_approved_target(self):
        good = types.SimpleNamespace(
            operator_approved=True,
            approval_reference=SECRET_APPROVAL,
            dns_names=("www.microsoft.com",),
            tcp_targets=(("www.microsoft.com", 443),),
        )
        auth = dbp.ProbeAuthorization.from_liveness_authorization(good)
        self.assertIs(auth.operator_approved, True)
        self.assertNotIn(SECRET_APPROVAL, repr(auth))

        bad_objects = [
            types.SimpleNamespace(operator_approved=False, approval_reference=SECRET_APPROVAL,
                                  dns_names=("www.microsoft.com",),
                                  tcp_targets=(("www.microsoft.com", 443),)),
            types.SimpleNamespace(operator_approved=True, approval_reference=SECRET_APPROVAL,
                                  dns_names=("example.com",),
                                  tcp_targets=(("www.microsoft.com", 443),)),
            types.SimpleNamespace(operator_approved=True, approval_reference=SECRET_APPROVAL,
                                  dns_names=("www.microsoft.com", "example.com"),
                                  tcp_targets=(("www.microsoft.com", 443),)),
            types.SimpleNamespace(operator_approved=True, approval_reference=SECRET_APPROVAL,
                                  dns_names=("www.microsoft.com",),
                                  tcp_targets=(("www.microsoft.com", 80),)),
            types.SimpleNamespace(operator_approved=True, approval_reference=SECRET_APPROVAL,
                                  dns_names=("www.microsoft.com",),
                                  tcp_targets=(("www.microsoft.com", 443), ("example.com", 443))),
            types.SimpleNamespace(operator_approved=True, approval_reference=SECRET_APPROVAL,
                                  dns_names=("www.microsoft.com",),
                                  tcp_targets=(("www.microsoft.com", True),)),
            types.SimpleNamespace(operator_approved=True, approval_reference=SECRET_APPROVAL,
                                  dns_names=["www.microsoft.com"],
                                  tcp_targets=(("www.microsoft.com", 443),)),
        ]
        for obj in bad_objects:
            with self.assertRaises(dbp.BoundedProbeConfigError):
                dbp.ProbeAuthorization.from_liveness_authorization(obj)


class PlatformAndBasicContractTests(ProbeTestBase):
    def test_lab_socket_budget_handles_slow_completion_and_rejects_expiry(self):
        from direct_lab_run import LAB_PROBE_TIMEOUT_S
        for elapsed, expected in ((0.180, "passed"), (0.225, "unknown")):
            wall, mono = FakeClock(1000), FakeClock(100)
            sockets = SocketFactory(connect_hook=lambda *_: self.advance(wall, mono, elapsed))
            probe, *_ = self.make_probe(wall=wall, mono=mono, sockets=sockets,
                                        reference=SECRET_APPROVAL + str(int(elapsed * 1000)),
                                        callback_timeout_s=LAB_PROBE_TIMEOUT_S)
            result = probe()
            self.assertEqual(result["status"], expected)
            if expected == "unknown":
                self.assertEqual(result["reason"], "callback_deadline")
            self.assertEqual(probe.usage()["checks"], 1)

    def test_non_windows_is_fail_closed_without_traffic_or_state(self):
        class TripwireResolver:
            def __call__(self, *args, **kwargs):
                raise AssertionError("resolver must not be called")

        class TripwireSocket:
            def __init__(self, *args, **kwargs):
                raise AssertionError("socket must not be created")

        for platform in ("linux", "darwin", "freebsd"):
            probe, _wall, _mono, _resolver, _sockets = self.make_probe(
                state_dir=self.root / ("state-" + platform),
                resolver=TripwireResolver(),
                sockets=TripwireSocket,
                platform=platform,
            )
            result = probe({"phase": "during"})
            self.assertEqual(result["status"], "unknown")
            self.assertEqual(result["reason"], "platform_unsupported")
            self.assertNotIn("observed_at", result)
            self.assertFalse(probe.state_path.exists())

        # Default platform follows sys.platform, not a spoofable argument.
        with patch.object(dbp.sys, "platform", "linux"):
            probe, _wall, _mono, _resolver, _sockets = self.make_probe(
                state_dir=self.root / "state-default",
                resolver=TripwireResolver(),
                sockets=TripwireSocket,
                platform=None,
            )
            self.assertEqual(probe({})["reason"], "platform_unsupported")
            self.assertFalse(probe.state_path.exists())

    def test_success_does_one_lookup_one_connect_and_no_payload_or_route_override(self):
        probe, wall, mono, resolver, sockets = self.make_probe()
        result = probe({"phase": "during", "run_id": "run-1"})

        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["dns"], "passed")
        self.assertEqual(result["external_tcp"], "passed")
        self.assertEqual(result["observed_at"], 100.0)
        self.assertIs(type(result["observed_at"]), float)

        self.assertEqual(len(resolver.calls), 1)
        host, port, args, kwargs = resolver.calls[0]
        self.assertEqual(host, "www.microsoft.com")
        self.assertEqual(port, 443)
        self.assertEqual(args, ())
        self.assertEqual(kwargs, {"type": socket.SOCK_STREAM})

        self.assertEqual(sockets.calls, [(socket.AF_INET, socket.SOCK_STREAM, 6)])
        self.assertEqual(len(sockets.instances), 1)
        sock = sockets.instances[0]
        self.assertEqual(sock.connect_calls, [("192.0.2.10", 443)])
        self.assertEqual(len(sock.connect_calls), 1)
        self.assertEqual(len(sock.settimeout_calls), 1)
        self.assertGreater(sock.settimeout_calls[0], 0.0)
        self.assertLessEqual(sock.settimeout_calls[0], 0.15 + 1e-9)
        self.assertTrue(sock.closed)
        self.assertEqual(sock.bad_calls, [])

        state_text = probe.state_path.read_text(encoding="utf-8")
        state = json.loads(state_text)
        self.assertEqual(state["schema"], "fastshare-bounded-probe-state/1")
        self.assertEqual(state["authorization"], probe.authorization_fingerprint)
        self.assertEqual(state["window_started_at"], 1000.0)
        self.assertEqual(state["checks"], [1000.0])
        self.assertEqual(state["total_checks"], 1)
        self.assertFalse(state["closed"])
        self.assertIsNone(state["closed_at"])
        self.assertNotIn(SECRET_APPROVAL, state_text)
        self.assertNotIn("192.0.2.10", state_text)
        self.assertNotIn("passed", state_text)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(probe.state_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(self.state_dir).st_mode), 0o700)
        self.assertEqual(
            probe.usage(),
            {"calls": 1, "checks": 1, "passed": 1, "failed": 0, "reused": 0,
             "rate_limited": 0, "window_expired": 0, "clock_inconsistent": 0,
             "callback_deadline": 0, "in_flight": 0, "state_unavailable": 0,
             "other_rejections": 0},
        )

    def test_repeated_calls_within_quarter_second_reuse_original_observed_at(self):
        probe, wall, mono, resolver, sockets = self.make_probe()
        first = probe({"phase": "preflight"})
        self.assertEqual(first["status"], "passed")
        first_copy = dict(first)
        first["status"] = "tampered"  # caller mutation must not affect the probe cache

        self.advance(wall, mono, 0.10)
        second = probe({"phase": "during"})
        self.assertEqual(second, first_copy)
        self.assertEqual(second["observed_at"], 100.0)
        self.assertEqual(len(resolver.calls), 1)
        self.assertEqual(len(sockets.instances), 1)
        self.assertEqual(probe.usage()["reused"], 1)
        self.assertEqual(probe.usage()["checks"], 1)
        self.assertEqual(self.state_json(probe)["total_checks"], 1)

        # Still within .25 s of the original observation, not of the last call.
        self.advance(wall, mono, 0.149)
        third = probe({"phase": "during"})
        self.assertEqual(third["observed_at"], 100.0)
        self.assertEqual(len(resolver.calls), 1)

        # At exactly .25 s the reuse window ends and a new bounded check occurs.
        self.advance(wall, mono, 0.001)
        fourth = probe({"phase": "during"})
        self.assertEqual(fourth["status"], "passed")
        self.assertEqual(fourth["observed_at"], 100.25)
        self.assertEqual(len(resolver.calls), 2)
        self.assertEqual(len(sockets.instances), 2)
        self.assertEqual(self.state_json(probe)["total_checks"], 2)
        self.assertEqual(probe.usage()["passed"], 2)
        self.assertEqual(probe.usage()["reused"], 2)

    def test_successful_reuse_is_not_written_durably_or_shared_across_runs(self):
        probe1, wall1, mono1, resolver1, sockets1 = self.make_probe()
        first = probe1({"phase": "during"})
        self.assertEqual(first["status"], "passed")
        state_after = self.state_json(probe1)
        self.assertEqual(state_after["total_checks"], 1)
        self.assertNotIn("observed_at", json.dumps(state_after))
        self.assertNotIn("192.0.2.10", probe1.state_path.read_text(encoding="utf-8"))

        # A second run/instance has no in-memory reuse cache and must perform a
        # fresh check (there is no durable cached positive in the state file).
        wall2 = FakeClock(1000.01)
        mono2 = FakeClock(200.0)
        resolver2 = FakeResolver()
        sockets2 = SocketFactory()
        probe2, _, _, _, _ = self.make_probe(
            wall=wall2, mono=mono2, resolver=resolver2, sockets=sockets2
        )
        second = probe2({"phase": "during"})
        self.assertEqual(second["status"], "passed")
        self.assertEqual(second["observed_at"], 200.0)
        self.assertEqual(len(resolver2.calls), 1)
        self.assertEqual(len(sockets2.instances), 1)
        self.assertEqual(self.state_json(probe2)["total_checks"], 2)
        self.assertEqual(probe2.usage()["reused"], 0)

    def test_reuse_refused_after_shared_window_expiry_even_within_quarter_second(self):
        probe, wall, mono, resolver, sockets = self.make_probe(
            resolver=FakeResolver(exc=OSError("offline"))
        )
        # Start the shared 60 s window at wall=1000.
        self.assertEqual(probe({})["status"], "failed")
        # Near the end of the window, make a real successful observation.
        wall.set(1059.8)
        mono.advance(1.5)  # clear the 1 s rate window; cache has no success
        resolver.exc = None
        success = probe({})
        self.assertEqual(success["status"], "passed")
        self.assertEqual(success["observed_at"], 101.5)
        calls_after_success = len(resolver.calls)

        # 0.1 s later by monotonic (inside reuse allowance) but wall window ended.
        mono.advance(0.1)
        wall.set(1060.05)
        late = probe({})
        self.assertEqual(late["status"], "unknown")
        self.assertEqual(late["reason"], "window_expired")
        self.assertEqual(len(resolver.calls), calls_after_success)
        self.assertEqual(len(sockets.instances), 1)

    def test_no_reuse_after_observation_is_older_than_quarter_second_even_with_budget(self):
        wall = FakeClock(2000.0)
        mono = FakeClock(100.0)
        probe, _, _, resolver, sockets = self.make_probe(
            wall=wall, mono=mono, resolver=FakeResolver(exc=OSError("offline"))
        )
        # Three failures then one success all at the same wall instant: four
        # checks fill the current one-second budget.
        for _ in range(3):
            self.assertEqual(probe({})["status"], "failed")
        resolver.exc = None
        success = probe({})
        self.assertEqual(success["status"], "passed")
        self.assertEqual(success["observed_at"], 100.0)
        self.assertEqual(len(resolver.calls), 4)

        mono.advance(0.30)  # beyond reuse; wall unchanged => still rate-limited
        limited = probe({})
        self.assertEqual(limited["status"], "unknown")
        self.assertEqual(limited["reason"], "rate_limited")
        self.assertNotEqual(limited["status"], "passed")
        self.assertEqual(len(resolver.calls), 4)
        self.assertEqual(len(sockets.instances), 1)


class SingleCheckAndDeadlineTests(ProbeTestBase):
    def test_dns_exception_fails_without_connect_or_leaking_error_text(self):
        secret_error = "SECRET-RESOLVER-ERROR"
        probe, _wall, _mono, resolver, sockets = self.make_probe(
            resolver=FakeResolver(exc=OSError(secret_error))
        )
        result = probe({})
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["dns"], "failed")
        self.assertEqual(result["external_tcp"], "unknown")
        self.assertEqual(result["observed_at"], 100.0)
        self.assertEqual(result["reason"], "dns_failed")
        self.assertNotIn(secret_error, json.dumps(result))
        self.assertEqual(sockets.calls, [])
        self.assertEqual(len(resolver.calls), 1)

    def test_unusable_resolver_results_fail_without_socket(self):
        cases = [
            [],
            lambda: None,
            [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.1", 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 80))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("probe.example", 443))],
            [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, "6", "", ("192.0.2.1", 443))],
            [("not-a-tuple",)],
            [("wrong", "length")],
            "not-a-list-of-tuples",
        ]
        for index, infos in enumerate(cases):
            state_dir = self.root / ("invalid-" + str(index))
            probe, _wall, _mono, _resolver, sockets = self.make_probe(
                state_dir=state_dir, resolver=FakeResolver(infos=infos)
            )
            result = probe({})
            self.assertEqual(result["status"], "failed", msg=repr(infos))
            self.assertEqual(result["dns"], "failed", msg=repr(infos))
            self.assertEqual(result["external_tcp"], "unknown", msg=repr(infos))
            self.assertEqual(sockets.calls, [], msg=repr(infos))
            self.assertEqual(sockets.instances, [], msg=repr(infos))

    def test_only_first_valid_target_is_attempted_and_no_fallback_connect(self):
        infos = [
            (999, socket.SOCK_STREAM, 0, "", "/tmp/nope"),
            (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 80)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("first.example", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.11", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.12", 443)),
        ]
        sockets = SocketFactory(outcome=10061)
        probe, _wall, _mono, resolver, _ = self.make_probe(
            resolver=FakeResolver(infos=infos), sockets=sockets
        )
        result = probe({})
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["dns"], "passed")
        self.assertEqual(result["external_tcp"], "failed")
        self.assertEqual(result["reason"], "tcp_failed")
        self.assertEqual(result["observed_at"], 100.0)
        self.assertEqual(len(resolver.calls), 1)
        self.assertEqual(len(sockets.instances), 1)
        self.assertEqual(sockets.instances[0].connect_calls, [("192.0.2.11", 443)])
        self.assertTrue(sockets.instances[0].closed)
        self.assertEqual(sockets.instances[0].bad_calls, [])

    def test_ipv6_numeric_target_connect_is_single_attempt(self):
        infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "",
             ("2001:db8::443", 443, 0, 0)),
        ]
        sockets = SocketFactory(outcome=0)
        probe, _wall, _mono, resolver, _ = self.make_probe(
            resolver=FakeResolver(infos=infos), sockets=sockets
        )
        result = probe({})
        self.assertEqual(result["status"], "passed")
        self.assertEqual(sockets.calls, [(socket.AF_INET6, socket.SOCK_STREAM, 6)])
        self.assertEqual(len(sockets.instances), 1)
        self.assertEqual(sockets.instances[0].connect_calls,
                         [("2001:db8::443", 443, 0, 0)])
        self.assertTrue(sockets.instances[0].closed)

    def test_connect_exception_fails_closed_without_error_text(self):
        secret_error = "SECRET-CONNECT-ERROR"
        sockets = SocketFactory(outcome=OSError(secret_error))
        probe, _wall, _mono, resolver, _ = self.make_probe(sockets=sockets)
        result = probe({})
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["dns"], "passed")
        self.assertEqual(result["external_tcp"], "failed")
        self.assertEqual(result["reason"], "tcp_failed")
        self.assertNotIn(secret_error, json.dumps(result))
        self.assertEqual(len(resolver.calls), 1)
        self.assertEqual(len(sockets.instances), 1)
        self.assertEqual(len(sockets.instances[0].connect_calls), 1)
        self.assertTrue(sockets.instances[0].closed)

    def test_dns_finishing_after_callback_deadline_never_connects_fake_clock(self):
        wall = FakeClock(1000.0)
        mono = FakeClock(100.0)

        def slow_dns(*_args, **_kwargs):
            mono.advance(0.06)
            return VALID_INFOS

        probe, _w, _m, resolver, sockets = self.make_probe(
            wall=wall, mono=mono, callback_timeout_s=0.05,
            resolver=FakeResolver(hook=slow_dns), sockets=SocketFactory()
        )
        result = probe({})
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "callback_deadline")
        self.assertNotIn("observed_at", result)
        self.assertEqual(len(resolver.calls), 1)
        self.assertEqual(sockets.calls, [])
        self.assertEqual(sockets.instances, [])
        self.assertEqual(probe.usage()["passed"], 0)

    def test_window_expiry_during_lookup_never_connects(self):
        wall = FakeClock(1000.0)
        mono = FakeClock(100.0)

        def expire_window(*_args, **_kwargs):
            wall.set(1060.0)  # exactly at the 60 s expiration boundary
            return VALID_INFOS

        probe, _w, _m, resolver, sockets = self.make_probe(
            wall=wall, mono=mono, resolver=FakeResolver(hook=expire_window)
        )
        result = probe({})
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "window_expired")
        self.assertEqual(len(resolver.calls), 1)
        self.assertEqual(sockets.calls, [])
        self.assertEqual(sockets.instances, [])
        self.assertEqual(probe.usage()["passed"], 0)

    def test_connect_returning_success_after_deadline_is_not_passed_or_cached(self):
        mono = FakeClock(100.0)
        wall = FakeClock(1000.0)

        def slow_connect(_sock, _addr):
            mono.advance(0.06)

        sockets = SocketFactory(outcome=0, connect_hook=slow_connect)
        probe, _w, _m, resolver, _ = self.make_probe(
            wall=wall, mono=mono, callback_timeout_s=0.05,
            sockets=sockets,
        )
        result = probe({})
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "callback_deadline")
        self.assertNotIn("observed_at", result)
        self.assertEqual(len(resolver.calls), 1)
        self.assertEqual(len(sockets.instances), 1)
        self.assertEqual(len(sockets.instances[0].connect_calls), 1)
        self.assertTrue(sockets.instances[0].closed)
        self.assertEqual(probe.usage()["passed"], 0)
        self.assertEqual(probe.usage()["reused"], 0)
        self.assertNotIn("last_success", probe.state_path.read_text(encoding="utf-8"))

    def test_slow_dns_real_time_callback_returns_by_own_deadline_and_no_late_connect(self):
        def slow_dns(*_args, **_kwargs):
            time.sleep(0.12)
            return VALID_INFOS

        sockets = SocketFactory()
        probe = dbp.AuthorizedBoundedProbe(
            self.auth(),
            state_dir=self.state_dir,
            callback_timeout_s=0.04,
            clock=time.monotonic,
            wall_clock=FakeClock(1000.0),
            platform="win32",
            resolver=FakeResolver(hook=slow_dns),
            socket_factory=sockets,
        )
        started = time.monotonic()
        result = probe({"phase": "during"})
        elapsed = time.monotonic() - started
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "callback_deadline")
        self.assertLess(elapsed, 0.10)  # returns by own budget, well before DNS finishes
        self.assertEqual(sockets.calls, [])
        self.assertEqual(sockets.instances, [])

        time.sleep(0.13)  # let the late DNS worker observe the expired deadline
        self.assertEqual(sockets.calls, [])
        self.assertEqual(sockets.instances, [])
        self.assertEqual(probe.usage()["passed"], 0)
        self.assertEqual(probe.usage()["reused"], 0)

    def test_slow_connect_real_time_returns_by_deadline_and_late_success_is_discarded(self):
        def slow_connect(_sock, _addr):
            time.sleep(0.11)

        sockets = SocketFactory(outcome=0, connect_hook=slow_connect)
        probe = dbp.AuthorizedBoundedProbe(
            self.auth(),
            state_dir=self.state_dir,
            callback_timeout_s=0.04,
            clock=time.monotonic,
            wall_clock=FakeClock(1000.0),
            platform="win32",
            resolver=FakeResolver(),
            socket_factory=sockets,
        )
        started = time.monotonic()
        result = probe({})
        elapsed = time.monotonic() - started
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "callback_deadline")
        self.assertLess(elapsed, 0.10)
        self.assertEqual(len(sockets.instances), 1)
        self.assertEqual(len(sockets.instances[0].connect_calls), 1)

        time.sleep(0.13)  # late connect result arrives and must be discarded
        self.assertTrue(sockets.instances[0].closed)
        self.assertEqual(probe.usage()["passed"], 0)
        self.assertEqual(probe.usage()["reused"], 0)
        # A later real check is not answered from the discarded late success.
        sockets.connect_hook = None
        sockets.outcome = 10061
        later = probe({})
        self.assertNotEqual(later["status"], "passed")
        self.assertEqual(later["status"], "failed")
        self.assertEqual(later["observed_at"] > 0.0, True)
        self.assertEqual(len(sockets.instances), 2)

    def test_expired_wait_cancels_dns_even_if_clock_has_not_ticked(self):
        release = threading.Event()
        resolver = FakeResolver(hook=lambda *_a, **_kw: release.wait(1.0) and VALID_INFOS)
        probe, _, _, _, sockets = self.make_probe(resolver=resolver, callback_timeout_s=.04)
        try:
            self.assertEqual(probe()["reason"], "callback_deadline")
        finally:
            release.set()
        deadline = time.perf_counter() + 1
        while probe._inflight and time.perf_counter() < deadline:
            time.sleep(.005)
        self.assertFalse(probe._inflight)
        self.assertEqual(sockets.calls, [])

    def test_inflight_lookup_blocks_second_check_and_never_connects_late(self):
        release = threading.Event()
        entered = threading.Event()
        dns_timed_out = {"value": False}

        def blocking_dns(*_args, **_kwargs):
            entered.set()
            if not release.wait(timeout=1.0):
                dns_timed_out["value"] = True
            return VALID_INFOS

        sockets = SocketFactory()
        probe = dbp.AuthorizedBoundedProbe(
            self.auth(),
            state_dir=self.state_dir,
            callback_timeout_s=0.04,
            clock=time.monotonic,
            wall_clock=FakeClock(1000.0),
            platform="win32",
            resolver=FakeResolver(hook=blocking_dns),
            socket_factory=sockets,
        )
        try:
            first = probe({})
            self.assertTrue(entered.wait(timeout=0.5))
            self.assertEqual(first["status"], "unknown")
            self.assertEqual(first["reason"], "callback_deadline")
            second = probe({})
            self.assertEqual(second["status"], "unknown")
            self.assertEqual(second["reason"], "in_flight")
            self.assertEqual(len(probe._resolver.calls), 1)
            self.assertEqual(sockets.calls, [])
        finally:
            release.set()
        deadline = time.monotonic() + 0.5
        while probe._inflight and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertFalse(dns_timed_out["value"])
        self.assertFalse(probe._inflight)
        self.assertEqual(sockets.calls, [])
        self.assertEqual(sockets.instances, [])
        self.assertEqual(probe.usage()["passed"], 0)
        self.assertEqual(probe.usage()["in_flight"], 1)


class DurableBudgetTests(ProbeTestBase):
    def failing_probe(self, state_dir=None, reference=SECRET_APPROVAL, wall=None, mono=None):
        resolver = FakeResolver(exc=OSError("offline"))
        sockets = SocketFactory()
        probe, wall, mono, resolver, sockets = self.make_probe(
            state_dir=state_dir,
            reference=reference,
            wall=wall,
            mono=mono,
            resolver=resolver,
            sockets=sockets,
        )
        return probe, wall, mono, resolver, sockets

    def test_at_most_four_checks_in_any_rolling_second_including_retries(self):
        probe, wall, mono, resolver, sockets = self.failing_probe()
        for index in range(4):
            if index:
                self.advance(wall, mono, 0.01)
            result = probe({})
            self.assertEqual(result["status"], "failed")
            self.assertEqual(len(resolver.calls), index + 1)
        self.assertEqual(wall(), 1000.03)

        fifth = probe({})
        self.assertEqual(fifth["status"], "unknown")
        self.assertEqual(fifth["reason"], "rate_limited")
        self.assertEqual(len(resolver.calls), 4)
        self.assertEqual(probe.usage()["rate_limited"], 1)
        self.assertEqual(probe.usage()["checks"], 4)

        # Still inside the rolling second measured from the first check (1000.0).
        wall.set(1000.999)
        still_limited = probe({})
        self.assertEqual(still_limited["reason"], "rate_limited")
        self.assertEqual(len(resolver.calls), 4)

        # At exactly 1.000 s after the first check, that check leaves the window.
        wall.set(1001.0)
        mono.advance(1.0)
        allowed = probe({})
        self.assertEqual(allowed["status"], "failed")
        self.assertEqual(len(resolver.calls), 5)
        self.assertEqual(self.state_json(probe)["total_checks"], 5)
        self.assertEqual(sockets.instances, [])

    def test_rate_and_window_state_persist_across_runs_for_same_authorization(self):
        probe1, wall1, mono1, resolver1, _ = self.failing_probe()
        for _ in range(4):
            self.assertEqual(probe1({})["status"], "failed")
        limited = probe1({})
        self.assertEqual(limited["reason"], "rate_limited")
        self.assertEqual(len(resolver1.calls), 4)
        saved_path = probe1.state_path
        initial_state = self.state_json(probe1)

        # New process-like instance: new clock domain and new fake network.
        wall2 = FakeClock(1000.3)
        mono2 = FakeClock(500.0)
        resolver2 = FakeResolver(exc=OSError("offline"))
        probe2, _, _, resolver2, sockets2 = self.make_probe(
            wall=wall2, mono=mono2, resolver=resolver2, sockets=SocketFactory()
        )
        self.assertEqual(probe2.state_path, saved_path)
        blocked = probe2({})
        self.assertEqual(blocked["status"], "unknown")
        self.assertEqual(blocked["reason"], "rate_limited")
        self.assertEqual(resolver2.calls, [])
        after_block = self.state_json(probe2)
        self.assertEqual(after_block["window_started_at"], initial_state["window_started_at"])
        self.assertEqual(after_block["total_checks"], 4)
        self.assertEqual(sockets2.instances, [])

        # Once the persisted checks age out, a new run may use the next slot.
        wall2.set(1001.0)
        allowed = probe2({})
        self.assertEqual(allowed["status"], "failed")
        self.assertEqual(len(resolver2.calls), 1)
        self.assertEqual(self.state_json(probe2)["total_checks"], 5)

    def test_single_shared_60s_window_starting_at_first_call_across_runs(self):
        probe1, wall1, mono1, resolver1, sockets1 = self.failing_probe()
        first = probe1({})
        self.assertEqual(first["status"], "failed")  # first call starts window at 1000
        self.assertEqual(len(resolver1.calls), 1)
        saved_start = self.state_json(probe1)["window_started_at"]
        self.assertEqual(saved_start, 1000.0)

        # Second run 59.9 s later: same window, still one check allowed.
        wall2 = FakeClock(1059.9)
        mono2 = FakeClock(700.0)
        resolver2 = FakeResolver()
        sockets2 = SocketFactory()
        probe2, _, _, resolver2, sockets2 = self.make_probe(
            wall=wall2, mono=mono2, resolver=resolver2, sockets=SocketFactory()
        )
        passed = probe2({})
        self.assertEqual(passed["status"], "passed")
        self.assertEqual(passed["observed_at"], 700.0)
        self.assertEqual(len(resolver2.calls), 1)
        state = self.state_json(probe2)
        self.assertEqual(state["window_started_at"], saved_start)
        self.assertEqual(state["total_checks"], 2)
        self.assertFalse(state["closed"])

        # Exactly at first + 60 s the shared window is expired and closed durably.
        wall2.set(1060.0)
        mono2.advance(0.5)  # past the .25 s reuse window
        expired = probe2({})
        self.assertEqual(expired["status"], "unknown")
        self.assertEqual(expired["reason"], "window_expired")
        self.assertEqual(len(resolver2.calls), 1)
        self.assertEqual(len(sockets2.instances), 1)
        state = self.state_json(probe2)
        self.assertTrue(state["closed"])
        self.assertEqual(state["closed_at"], 1060.0)
        self.assertEqual(state["total_checks"], 2)

        # Wall-clock rollback cannot reopen a durably closed authorization.
        wall2.set(1001.0)
        mono2.advance(1.0)
        reopened_attempt = probe2({})
        self.assertEqual(reopened_attempt["status"], "unknown")
        self.assertEqual(reopened_attempt["reason"], "window_expired")
        self.assertEqual(len(resolver2.calls), 1)

    def test_window_is_strictly_less_than_60s_at_boundary(self):
        probe, wall, mono, resolver, _ = self.failing_probe()
        self.assertEqual(probe({})["status"], "failed")
        wall.set(1059.999)
        mono.advance(2.0)
        allowed = probe({})
        self.assertEqual(allowed["status"], "failed")
        self.assertEqual(len(resolver.calls), 2)
        wall.set(1060.0)
        mono.advance(0.1)
        expired = probe({})
        self.assertEqual(expired["reason"], "window_expired")
        self.assertEqual(len(resolver.calls), 2)
        self.assertTrue(self.state_json(probe)["closed"])

    def test_max_240_checks_and_rolling_limit_over_whole_window(self):
        probe, wall, mono, resolver, _ = self.failing_probe()
        wall.set(5000.0)
        mono.set(500.0)
        for index in range(240):
            if index:
                self.advance(wall, mono, 0.25)
            result = probe({})
            self.assertEqual(result["status"], "failed", msg=f"check {index}")
            self.assertEqual(len(resolver.calls), index + 1)
        self.assertEqual(wall(), 5059.75)
        state = self.state_json(probe)
        self.assertEqual(state["total_checks"], 240)
        self.assertFalse(state["closed"])

        self.advance(wall, mono, 0.25)  # exactly 60.0 s after first check
        beyond = probe({})
        self.assertEqual(beyond["status"], "unknown")
        self.assertEqual(beyond["reason"], "window_expired")
        self.assertEqual(len(resolver.calls), 240)
        state = self.state_json(probe)
        self.assertTrue(state["closed"])
        self.assertEqual(state["total_checks"], 240)

    def test_four_calls_per_second_boundary_sequence_is_strict(self):
        probe, wall, mono, resolver, _ = self.failing_probe()
        # Checks at 0.0, 0.25, 0.5, 0.75 are allowed; a fifth at 0.999 is not;
        # the next at 1.0 is allowed because the 0.0 check has aged out.
        for offset in (0.0, 0.25, 0.5, 0.75):
            wall.set(2000.0 + offset)
            mono.advance(0.25)
            self.assertEqual(probe({})["status"], "failed")
        self.assertEqual(len(resolver.calls), 4)
        wall.set(2000.999)
        self.assertEqual(probe({})["reason"], "rate_limited")
        self.assertEqual(len(resolver.calls), 4)
        wall.set(2001.0)
        mono.advance(0.25)
        self.assertEqual(probe({})["status"], "failed")
        self.assertEqual(len(resolver.calls), 5)

    def test_clock_rollback_fails_closed_without_traffic(self):
        probe, wall, mono, resolver, _ = self.failing_probe()
        self.assertEqual(probe({})["status"], "failed")
        self.assertEqual(len(resolver.calls), 1)
        wall.set(999.9)
        mono.advance(2.0)
        rolled = probe({})
        self.assertEqual(rolled["status"], "unknown")
        self.assertEqual(rolled["reason"], "clock_inconsistent")
        self.assertEqual(len(resolver.calls), 1)
        self.assertEqual(self.state_json(probe)["window_started_at"], 1000.0)

        # A timestamp in the future relative to wall time is also fail-closed.
        state = self.state_json(probe)
        state["checks"] = [1000.5]
        probe.state_path.write_text(json.dumps(state), encoding="utf-8")
        if os.name != "nt":
            os.chmod(probe.state_path, 0o600)
        wall.set(1000.1)
        mono.advance(0.5)
        future = probe({})
        self.assertEqual(future["status"], "unknown")
        self.assertEqual(future["reason"], "clock_inconsistent")
        self.assertEqual(len(resolver.calls), 1)


class StatePathAndTamperTests(ProbeTestBase):
    def test_explicit_state_path_and_private_permissions_on_first_use(self):
        explicit = self.root / "nested" / "custom-state.json"
        probe, _wall, _mono, resolver, _ = self.make_probe(state_path=explicit)
        self.assertFalse(explicit.exists())
        self.assertFalse(explicit.parent.exists())
        result = probe({})
        self.assertEqual(result["status"], "passed")
        self.assertTrue(explicit.is_file())
        self.assertEqual(probe.state_path, explicit)
        self.assertEqual(len(resolver.calls), 1)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(explicit).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(explicit.parent).st_mode), 0o700)

    def test_per_authorization_paths_are_distinct_and_path_is_bound_to_one_auth(self):
        probe_a, wall_a, mono_a, resolver_a, _ = self.make_probe(
            reference="approval-A"
        )
        self.assertEqual(probe_a({})["status"], "passed")
        probe_b, wall_b, mono_b, resolver_b, _ = self.make_probe(
            reference="approval-B"
        )
        self.assertNotEqual(probe_a.state_path, probe_b.state_path)
        self.assertEqual(probe_b({})["status"], "passed")
        self.assertEqual(self.state_json(probe_b)["authorization"],
                         probe_b.authorization_fingerprint)
        self.assertNotEqual(probe_a.authorization_fingerprint,
                            probe_b.authorization_fingerprint)
        self.assertEqual(len(resolver_a.calls), 1)
        self.assertEqual(len(resolver_b.calls), 1)

        # Pointing another authorization at A's explicit path must fail closed;
        # a path is single-use per authorization.
        before = probe_a.state_path.read_bytes()
        probe_c, _, _, resolver_c, sockets_c = self.make_probe(
            reference="approval-C", state_path=probe_a.state_path
        )
        result = probe_c({})
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "state_authorization_mismatch")
        self.assertEqual(resolver_c.calls, [])
        self.assertEqual(sockets_c.instances, [])
        self.assertEqual(probe_a.state_path.read_bytes(), before)

    def test_deleted_state_under_existing_claim_never_resets_window(self):
        probe, _wall, _mono, resolver, _ = self.make_probe()
        self.assertEqual(probe({})["status"], "passed")
        state_path = probe.state_path
        lock_path = state_path.with_name(state_path.name + ".lock")
        self.assertTrue(lock_path.is_file())
        state_path.unlink()

        wall2 = FakeClock(1000.1)
        mono2 = FakeClock(200.0)
        resolver2 = FakeResolver()
        probe2, _, _, resolver2, sockets2 = self.make_probe(
            wall=wall2, mono=mono2, resolver=resolver2, sockets=SocketFactory()
        )
        blocked = probe2({})
        self.assertEqual(blocked["status"], "unknown")
        self.assertEqual(blocked["reason"], "state_missing")
        self.assertEqual(resolver2.calls, [])
        self.assertEqual(sockets2.instances, [])
        self.assertFalse(state_path.exists())

    def test_missing_claim_beside_state_fails_closed_without_network(self):
        probe, _wall, _mono, resolver, _ = self.make_probe()
        self.assertEqual(probe({})["status"], "passed")
        state_path = probe.state_path
        lock_path = state_path.with_name(state_path.name + ".lock")
        before = state_path.read_bytes()
        lock_path.unlink()

        wall2 = FakeClock(1000.1)
        mono2 = FakeClock(200.0)
        resolver2 = FakeResolver()
        probe2, _, _, resolver2, sockets2 = self.make_probe(
            wall=wall2, mono=mono2, resolver=resolver2, sockets=SocketFactory()
        )
        result = probe2({})
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "state_claim_missing")
        self.assertEqual(resolver2.calls, [])
        self.assertEqual(sockets2.instances, [])
        self.assertEqual(state_path.read_bytes(), before)
        self.assertFalse(lock_path.exists())

    def test_corrupt_or_structurally_invalid_state_fails_closed_and_is_not_rewritten(self):
        probe, _wall, _mono, _resolver, _ = self.make_probe(
            resolver=FakeResolver(exc=OSError("offline"))
        )
        self.assertEqual(probe({})["status"], "failed")
        original = self.state_json(probe)
        variants = [
            b"not json",
            b"[]\n",
            json.dumps({**original, "schema": "unknown"}).encode(),
            json.dumps({**original, "total_checks": True}).encode(),
            json.dumps({**original, "checks": "nope"}).encode(),
            json.dumps({k: v for k, v in original.items() if k != "closed"}).encode(),
            json.dumps({**original, "closed": True, "closed_at": None}).encode(),
            b'{"schema": NaN}',
        ]
        for index, payload in enumerate(variants):
            probe.state_path.write_bytes(payload)
            if os.name != "nt":
                os.chmod(probe.state_path, 0o600)
            wall2 = FakeClock(1000.1)
            mono2 = FakeClock(200.0)
            resolver2 = FakeResolver()
            probe2, _, _, resolver2, sockets2 = self.make_probe(
                wall=wall2, mono=mono2, resolver=resolver2, sockets=SocketFactory()
            )
            result = probe2({})
            self.assertEqual(result["status"], "unknown", msg=repr(payload))
            self.assertEqual(result["reason"], "state_invalid", msg=repr(payload))
            self.assertEqual(resolver2.calls, [], msg=repr(payload))
            self.assertEqual(sockets2.instances, [], msg=repr(payload))
            self.assertEqual(probe.state_path.read_bytes(), payload, msg=repr(payload))

    def test_insecure_existing_state_directory_or_file_permissions_rejected_on_posix(self):
        if os.name == "nt":
            self.skipTest("POSIX permission bits not enforced on Windows")
        insecure_dir = self.root / "insecure-dir"
        insecure_dir.mkdir(mode=0o755)
        os.chmod(insecure_dir, 0o755)
        probe, _wall, _mono, resolver, sockets = self.make_probe(state_dir=insecure_dir)
        result = probe({})
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "state_unavailable")
        self.assertEqual(resolver.calls, [])
        self.assertEqual(sockets.instances, [])
        self.assertFalse(probe.state_path.exists())

        probe2, _wall, _mono, _resolver, _ = self.make_probe()
        self.assertEqual(probe2({})["status"], "passed")
        os.chmod(probe2.state_path, 0o644)
        wall3 = FakeClock(1000.1)
        mono3 = FakeClock(300.0)
        resolver3 = FakeResolver()
        sockets3 = SocketFactory()
        # Build probe3 on the same default state_dir with new clocks cleanly.
        probe3 = dbp.AuthorizedBoundedProbe(
            self.auth(),
            state_dir=self.state_dir,
            callback_timeout_s=0.15,
            clock=mono3,
            wall_clock=wall3,
            platform="win32",
            resolver=resolver3,
            socket_factory=sockets3,
        )
        result3 = probe3({})
        self.assertEqual(result3["status"], "unknown")
        self.assertEqual(result3["reason"], "state_invalid")
        self.assertEqual(resolver3.calls, [])
        self.assertEqual(sockets3.instances, [])

    def test_state_symlink_rejected_when_supported(self):
        probe, _wall, _mono, resolver, sockets = self.make_probe()
        self.assertEqual(probe({})["status"], "passed")
        real = self.root / "real-state.json"
        real.write_bytes(probe.state_path.read_bytes())
        probe.state_path.unlink()
        try:
            os.symlink(real, probe.state_path)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not available")
        wall2 = FakeClock(1000.1)
        mono2 = FakeClock(200.0)
        resolver2 = FakeResolver()
        probe2, _, _, resolver2, sockets2 = self.make_probe(
            wall=wall2, mono=mono2, resolver=resolver2, sockets=SocketFactory()
        )
        result = probe2({})
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "state_invalid")
        self.assertEqual(resolver2.calls, [])
        self.assertEqual(sockets2.instances, [])


class ProviderContractIntegrationTests(ProbeTestBase):
    def test_provider_preconditions_gate_callback_and_accepts_original_observed_at(self):
        try:
            import direct_preservation_live as dpl
        except Exception as exc:  # pragma: no cover - integration dependency
            self.skipTest("provider import unavailable: " + type(exc).__name__)

        wall = FakeClock(7000.0)
        mono = FakeClock(300.0)
        resolver = FakeResolver()
        sockets = SocketFactory()
        probe = dbp.AuthorizedBoundedProbe(
            self.auth(),
            state_dir=self.state_dir,
            callback_timeout_s=0.10,
            clock=mono,
            wall_clock=wall,
            platform="win32",
            resolver=resolver,
            socket_factory=sockets,
        )
        provider = dpl.PreservationLiveProvider(
            android_reader=lambda: {},
            windows_reader=lambda: {},
            liveness_probe=probe,
            run_id="bounded-probe-integration",
            clock=mono,
            callback_timeout_s=0.20,
        )
        try:
            stamps = []
            blocked, source = provider._evaluate_liveness(
                "preflight", stamps, preconditions_ok=False
            )
            self.assertEqual(blocked["status"], "unknown")
            self.assertEqual(resolver.calls, [])
            self.assertEqual(sockets.instances, [])

            passed, source = provider._evaluate_liveness(
                "during", stamps, preconditions_ok=True
            )
            self.assertEqual(passed, {
                "status": "passed", "dns": "passed", "external_tcp": "passed",
            })
            self.assertEqual(len(resolver.calls), 1)
            self.assertEqual(len(sockets.instances), 1)
            self.assertIn(300.0, stamps)  # original monotonic observed_at passed through

            # Repeated provider call within .25 s reuses the actual observation:
            # no traffic, still accepted, same original observed_at in stamps.
            mono.advance(0.10)
            stamps2 = []
            passed2, _ = provider._evaluate_liveness(
                "during", stamps2, preconditions_ok=True
            )
            self.assertEqual(passed2["status"], "passed")
            self.assertEqual(len(resolver.calls), 1)
            self.assertEqual(len(sockets.instances), 1)
            self.assertEqual(stamps2, [300.1, 300.0])  # started_clock, original observed_at

            # A stale observed_at is rejected by the provider even if a callback
            # naively claims "passed"; this mirrors the real freshness contract.
            stale_sample = {
                "status": "passed", "dns": "passed", "external_tcp": "passed",
                "observed_at": 300.0 - 0.6,
            }
            stale_provider = dpl.PreservationLiveProvider(
                android_reader=lambda: {},
                windows_reader=lambda: {},
                liveness_probe=lambda _ctx: dict(stale_sample),
                run_id="bounded-probe-stale",
                clock=mono,
                callback_timeout_s=0.20,
            )
            try:
                stale, _ = stale_provider._evaluate_liveness(
                    "during", [], preconditions_ok=True
                )
                self.assertEqual(stale["status"], "unknown")
            finally:
                stale_provider.close()
        finally:
            provider.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
