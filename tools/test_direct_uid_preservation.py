"""Strict passive lab-UID app VPN route reconciliation tests (offline only)."""
import copy
import json
import re
import subprocess
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import direct_file_live as file_live
import direct_parallel_reads as parallel
import direct_preservation_live as dpl
import direct_watchdog as dw
import test_direct_preservation_live as fixture

UID = "10708"
OTHER_UID = "10799"
# Test-only deterministic salts injected through the existing OpaqueRefs
# dependency so opaque references cannot randomly contain a secret substring.
TEST_ONLY_OPAQUE_REF_KEY = bytes.fromhex("11" * 32)
TEST_ONLY_WIFI_KEY = bytes.fromhex("22" * 32)
OPAQUE_REF_PREFIXES = ("if", "gw", "gws", "tcp", "rt", "ap", "res", "pair", "vrt")
OPAQUE_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:" + "|".join(OPAQUE_REF_PREFIXES)
    + r")_[0-9a-f]{24}(?![0-9a-f])"
)

VALID_ROUTES = (
    "1.1.1.1 dev tun0 table 1051 src 10.2.0.2 uid 10708 \n"
    "    cache\n"
    "208.67.222.222 dev tun0 table 1051 src 10.2.0.2 uid 10708 \n"
    "    cache\n"
)


def wifi_connectivity(
    *,
    default="262",
    wifi_validated=True,
    vpn_caps="INTERNET&NOT_RESTRICTED&TRUSTED&VALIDATED",
    under="UnderlyingNetworks: [262]",
    under_field=" underlying{[262]}",
    vpn_iface="tun0",
    vpn_transports="VPN",
    extra_vpn=False,
):
    wifi_caps = "NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&FOREGROUND"
    if wifi_validated:
        wifi_caps = "NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED&FOREGROUND"
    agents = [
        fixture.conn_agent(262, "WIFI", wifi_caps, "wlan0"),
        fixture.conn_agent(264, "CELLULAR",
                           "INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED&FOREGROUND",
                           "rmnet_data0"),
        fixture.conn_agent(265, vpn_transports, vpn_caps, vpn_iface, under, under_field,
                           "ni{VPN CONNECTED extra: VPN:com.secret.vpn}"),
    ]
    if extra_vpn:
        agents.append(fixture.conn_agent(
            266, "VPN", vpn_caps, "tun1", under, under_field,
            "ni{VPN CONNECTED extra: VPN:com.secret.vpn2}",
        ))
    return (
        f"Active default network: {default}\n\nCurrent Networks:\n"
        + "".join(agents) + "\nMetered Interfaces:\n  rmnet_data0\n"
    )


def default_wifi_raw(**kwargs):
    raw = fixture.android_raw()
    raw["connectivity"] = wifi_connectivity(**kwargs)
    raw["uid_routes"] = VALID_ROUTES
    return raw


class FreshProof:
    """LabVpnPolicy-shaped proof: exposes uid and returns fresh proof."""
    def __init__(self, clock, uid=UID, age=0.0):
        self.clock = clock
        self.uid = uid
        self.age = age

    def __call__(self, context):
        return {
            "status": "observed", "policy": "established", "target_uid_verified": True,
            "uid": self.uid, "verified_at": self.clock.now - self.age,
        }


class ManualMonotonic:
    """Deterministic monotonic clock for LabVpnPolicy callback tests."""
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class UidProviderFixture(unittest.TestCase):
    def setUp(self):
        self.android = [default_wifi_raw()]
        self.windows = [fixture.windows_raw()]
        self.clock = fixture.FakeClock()
        self.provider = None

    def tearDown(self):
        if self.provider is not None:
            self.provider.close()

    def make(self, **overrides):
        overrides.setdefault("clock", self.clock.monotonic)
        if "android_vpn_policy_observer" not in overrides:
            overrides["android_vpn_policy_observer"] = FreshProof(self.clock)
        provider = fixture.make_provider(self.android, self.windows, **overrides)
        provider._refs = dpl.OpaqueRefs(key=TEST_ONLY_OPAQUE_REF_KEY)
        provider._wifi_key = TEST_ONLY_WIFI_KEY
        return provider

    def start(self, **overrides):
        provider = self.make(**overrides)
        self.provider = provider
        # Advance simulated time only between completed warmup observations.
        # Advancing it from a wall-clock timer can turn a valid reader call
        # into a spurious 250 ms collection timeout on a busy build machine.
        cycle = provider._run_cycle

        def warmup_cycle():
            if provider._snapshot and not provider._snapshot.get("tcp_frozen"):
                self.clock.advance(0.25)
            cycle()

        provider._run_cycle = warmup_cycle
        provider.start()
        if provider.wait_ready(2.0):
            return provider
        self.fail(provider.report())

    def close_provider(self):
        if self.provider is not None:
            self.provider.close()
            self.provider = None


class ParseAndReadTests(unittest.TestCase):
    def test_parser_accepts_physical_output_and_rejects_variants(self):
        parsed = parallel.parse_uid_routes(VALID_ROUTES, UID)
        self.assertEqual(parsed["uid"], UID)
        self.assertEqual(parsed["interface"], "tun0")
        self.assertEqual(parsed["table"], "1051")
        self.assertEqual(parsed["source"], "10.2.0.2")
        self.assertEqual(parsed["destinations"], ["1.1.1.1", "208.67.222.222"])
        # No trailing cache newline also accepted; CRLF accepted.
        self.assertEqual(parallel.parse_uid_routes(VALID_ROUTES.rstrip("\n"), 10708)["uid"], UID)
        self.assertEqual(parallel.parse_uid_routes(VALID_ROUTES.replace("\n", "\r\n"), UID)["uid"], UID)
        bad_cases = [
            VALID_ROUTES.replace("dev tun0", "dev wlan0", 1),
            VALID_ROUTES.replace("dev tun0", "via 10.2.0.1 dev tun0", 1),
            VALID_ROUTES.replace("208.67.222.222 dev tun0 table 1051",
                                 "208.67.222.222 dev tun0 table 1052"),
            VALID_ROUTES.replace("208.67.222.222 dev tun0 table 1051 src 10.2.0.2",
                                 "208.67.222.222 dev tun0 table 1051 src 10.2.0.3"),
            VALID_ROUTES.replace("uid 10708", "uid 10709", 1),
            VALID_ROUTES.replace("208.67.222.222", "1.1.1.1"),
            VALID_ROUTES.replace("    cache", "  cache", 1),
            VALID_ROUTES.replace("    cache\n", "", 1),
            VALID_ROUTES + "extra\n",
            VALID_ROUTES.replace("dev tun0", "dev tun0 proto static", 1),
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parallel.parse_uid_routes(bad, UID)
        with self.assertRaises(ValueError):
            parallel.parse_uid_routes(VALID_ROUTES, OTHER_UID)
        with self.assertRaises(ValueError):
            parallel.parse_uid_routes("", UID)

    def test_uid_validation_and_passive_command(self):
        self.assertEqual(parallel.validate_lab_uid(10708), UID)
        for bad in (True, False, "010708", "100", "10708; id", " 10708", None, 1.5, -1):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parallel.validate_lab_uid(bad)
        command = parallel.uid_routes_command(10708)
        self.assertIn("ip -4 route get 1.1.1.1 uid 10708", command)
        self.assertIn("ip -4 route get 208.67.222.222 uid 10708", command)
        self.assertNotIn("run-as", command)
        self.assertNotIn(" -o", command)
        self.assertNotIn(";", command)
        self.assertNotIn("&&", command.replace("2>&1 && ", "", 1))

    def test_parallel_streams_bind_lab_vpn_policy_uid(self):
        policy = SimpleNamespace(uid=UID)
        streams = parallel.PreservationStreams("adb", "LABUSB123", policy=policy)
        try:
            self.assertEqual(streams.uid, UID)
            self.assertIn("uid_routes", streams.reads)
            cmd = streams.reads["uid_routes"]
            self.assertIn("1.1.1.1 uid 10708", cmd)
            self.assertIn("208.67.222.222 uid 10708", cmd)
            text = parallel.script("uid_routes", "a" * 32, streams.reads)
            self.assertIn(cmd, text)
            self.assertIn("/proc/uptime", text)
        finally:
            streams.close()
        legacy = parallel.PreservationStreams("adb", "LABUSB123")
        try:
            self.assertIsNone(legacy.uid)
            self.assertNotIn("uid_routes", legacy.reads)
        finally:
            legacy.close()
        with self.assertRaises(ValueError):
            parallel.PreservationStreams("adb", "LABUSB123", policy=SimpleNamespace(uid="10708; id"))
        streams = parallel.PreservationStreams("adb", "LABUSB123", UID, policy=policy)
        streams.close()
        with self.assertRaises(ValueError):
            parallel.PreservationStreams("adb", "LABUSB123", OTHER_UID, policy=policy)

    def test_android_script_embeds_only_validated_uid_routes(self):
        marker = "0123456789abcdef0123456789abcdef"
        script = dpl.android_preservation_script(marker, 50, UID)
        self.assertIn("@@S uid_routes@@", script)
        self.assertIn("ip -4 route get 1.1.1.1 uid 10708", script)
        self.assertIn("ip -4 route get 208.67.222.222 uid 10708", script)
        self.assertNotIn("run-as", script)
        self.assertNotIn(" -o ", script)
        self.assertIn("uid_routes", dpl.ANDROID_SCRIPT_SECTIONS)
        legacy = dpl.android_preservation_script(marker, 50)
        self.assertIn("@@S uid_routes@@", legacy)
        self.assertNotIn("ip -4 route get", legacy)
        with self.assertRaises(dpl.PreservationConfigError):
            dpl.android_preservation_script(marker, 50, "10708; reboot")
        args = dpl.android_preservation_args(adb_path="adb", serial="LABUSB123",
                                             marker=marker, android_uid=10708)
        self.assertIn("uid 10708", args[-1])


class LabVpnPolicyTests(unittest.TestCase):
    def test_policy_exposes_verified_uid_and_fresh_timestamp(self):
        serial = "LABUSB123"
        package = "com.fastshare.app.directlab"
        from direct_fast_monitor import AndroidMonitorConsumer
        consumer = AndroidMonitorConsumer(adb_path="adb", serial=serial)
        sample = [10.0, time.monotonic() - 0.05]
        guard = SimpleNamespace(
            consumer=consumer, _clock_offset_ms=0.0, active_mode=True, healthy=True,
            current_sample=lambda: tuple(sample),
            wait_for_next_sample=lambda seq, timeout: None,
        )
        manager = SimpleNamespace(guards={"android": guard})

        def fake_check_output(argv, timeout=None, text=None, stderr=None):
            if argv[-2:] == ["getprop", "ro.serialno"]:
                return serial
            if argv[-4:] == ["run-as", package, "id", "-u"]:
                return UID
            if argv[-8:] == ["cmd", "package", "list", "packages", "--user", "0", "-U", package]:
                return f"package:{package} uid:{UID}"
            raise AssertionError("unexpected adb command")

        with patch.object(subprocess, "check_output", side_effect=fake_check_output):
            policy = file_live.LabVpnPolicy(manager, serial=serial, adb_path="adb")
        self.assertEqual(policy.uid, UID)
        proof = policy({"platform": "android"})
        self.assertEqual(proof["status"], "observed")
        self.assertEqual(proof["policy"], "established")
        self.assertTrue(proof["target_uid_verified"])
        self.assertEqual(proof["uid"], UID)
        self.assertEqual(proof["verified_at"], sample[1])
        self.assertLess(time.monotonic() - proof["verified_at"], 0.25)
        # Same guard sample cannot back a second proof.
        self.assertEqual(policy({"platform": "android"})["status"], "unknown")
        sample[0] = 11.0
        sample[1] = time.monotonic() - 0.01
        second = policy({"platform": "android"})
        self.assertEqual(second["status"], "observed")
        self.assertEqual(second["verified_at"], sample[1])
        self.assertGreater(second["verified_at"], proof["verified_at"])
        fresh = time.monotonic()
        guard.wait_for_next_sample = lambda seq, timeout: (seq + 1, fresh)
        self.assertEqual(policy({"platform": "android"})["verified_at"], fresh)
        sample[:] = [12, fresh]
        guard.wait_for_next_sample = lambda seq, timeout: (seq + 1, fresh - .3)
        self.assertEqual(policy({"platform": "android"})["status"], "unknown")

    @staticmethod
    def _policy_for_sample(sample, wait=None, *, healthy=True):
        serial = "LABUSB123"
        package = "com.fastshare.app.directlab"
        from direct_fast_monitor import AndroidMonitorConsumer
        consumer = AndroidMonitorConsumer(adb_path="adb", serial=serial)
        guard = SimpleNamespace(
            consumer=consumer, _clock_offset_ms=0.0, active_mode=True, healthy=healthy,
            current_sample=lambda: tuple(sample),
            wait_for_next_sample=wait or (lambda seq, timeout: None),
        )
        manager = SimpleNamespace(guards={"android": guard})

        def fake_check_output(argv, timeout=None, text=None, stderr=None):
            if argv[-2:] == ["getprop", "ro.serialno"]:
                return serial
            if argv[-4:] == ["run-as", package, "id", "-u"]:
                return UID
            if argv[-8:] == ["cmd", "package", "list", "packages", "--user", "0", "-U", package]:
                return f"package:{package} uid:{UID}"
            raise AssertionError("unexpected adb command")

        with patch.object(subprocess, "check_output", side_effect=fake_check_output):
            policy = file_live.LabVpnPolicy(manager, serial=serial, adb_path="adb")
        return policy, guard

    def test_policy_264ms_stale_duplicate_waits_once_for_new_proof_without_redating(self):
        clock = ManualMonotonic()
        original_at = clock.now - 0.010
        sample = [100, original_at]
        calls = []

        def wait(seq, timeout):
            calls.append((seq, timeout))
            clock.advance(0.020)
            return (seq + 1, original_at + 0.050)

        policy, guard = self._policy_for_sample(sample, wait)
        with patch.object(file_live.time, "monotonic", new=clock):
            first = policy({"platform": "android"})
            self.assertEqual(first["status"], "observed")
            self.assertEqual(policy.last, 100)
            calls.clear()
            clock.advance(0.254)  # original sample age is now 264 ms
            result = policy({"platform": "android"})
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], 100)
        self.assertAlmostEqual(calls[0][1], 0.150, places=9)
        replacement_at = original_at + 0.050
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["policy"], "established")
        self.assertTrue(result["target_uid_verified"])
        self.assertEqual(result["uid"], UID)
        self.assertEqual(result["verified_at"], replacement_at)
        self.assertNotEqual(result["verified_at"], clock.now)
        self.assertLess(clock.now - result["verified_at"], 0.25)
        self.assertEqual(policy.last, 101)

    def test_policy_264ms_stale_duplicate_times_out_without_counting_as_proof(self):
        clock = ManualMonotonic()
        original_at = clock.now - 0.010
        sample = [100, original_at]
        calls = []

        def wait(seq, timeout):
            calls.append((seq, timeout))
            clock.advance(timeout)
            return None

        policy, guard = self._policy_for_sample(sample, wait)
        with patch.object(file_live.time, "monotonic", new=clock):
            first = policy({"platform": "android"})
            self.assertEqual(first["status"], "observed")
            self.assertEqual(policy.last, 100)
            calls.clear()
            clock.advance(0.254)  # original sample age is now 264 ms
            result = policy({"platform": "android"})
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], 100)
        self.assertAlmostEqual(calls[0][1], 0.150, places=9)
        self.assertEqual(result, {"status": "unknown"})
        self.assertEqual(policy.last, 100)

    def test_policy_wait_boundaries_190_to_500_and_remaining_lifetime_cap(self):
        def run(age, *, seq=10, last=0, healthy=True):
            clock = ManualMonotonic()
            sample = [seq, clock.now - age]
            calls = []

            def wait(wait_seq, timeout):
                calls.append((wait_seq, timeout))
                return None

            policy, guard = self._policy_for_sample(sample, wait, healthy=healthy)
            with patch.object(file_live.time, "monotonic", new=clock):
                policy.last = last
                result = policy({"platform": "android"})
            return result, calls

        cases = (
            ("negative_age_no_wait", -0.001, 10, 0, True, None, "unknown"),
            ("fresh_zero_no_wait", 0.0, 10, 0, True, None, "observed"),
            ("below_near_expiry_no_wait", 0.189999, 10, 0, True, None, "observed"),
            ("at_near_expiry_waits", 0.190, 10, 0, True, 0.150, "unknown"),
            ("near_expiry_250ms_waits", 0.250, 10, 0, True, 0.150, "unknown"),
            ("full_150ms_cap", 0.350, 10, 0, True, 0.150, "unknown"),
            ("remaining_lifetime_cap", 0.360, 10, 0, True, 0.140, "unknown"),
            ("remaining_short_cap", 0.499, 10, 0, True, 0.001, "unknown"),
            ("at_500ms_no_wait", 0.500, 10, 0, True, None, "unknown"),
            ("above_500ms_no_wait", 0.501, 10, 0, True, None, "unknown"),
            ("duplicate_zero_waits", 0.0, 10, 10, True, 0.150, "unknown"),
            ("duplicate_below_near_expiry_waits", 0.100, 10, 10, True, 0.150, "unknown"),
            ("duplicate_499ms_capped", 0.499, 10, 10, True, 0.001, "unknown"),
            ("duplicate_500ms_no_wait", 0.500, 10, 10, True, None, "unknown"),
            ("unhealthy_duplicate_no_wait", 0.050, 10, 10, False, None, "unknown"),
            ("rollback_before_wait_no_wait", 0.050, 9, 10, True, None, "unknown"),
        )
        for name, age, seq, last, healthy, expected_timeout, expected_status in cases:
            with self.subTest(name=name):
                result, calls = run(age, seq=seq, last=last, healthy=healthy)
                self.assertEqual(result["status"], expected_status)
                if expected_timeout is None:
                    self.assertEqual(calls, [])
                else:
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(calls[0][0], seq)
                    self.assertAlmostEqual(calls[0][1], expected_timeout, places=9)

    def test_policy_wait_rejects_stale_replacement_rollback_unchanged_unhealthy_or_late(self):
        scenarios = {
            "unchanged_timestamp_advanced_seq": (0.050, 0.100, "same_at", 0.150),
            "older_timestamp_advanced_seq": (0.050, 0.100, "older_at", 0.150),
            "stale_replacement": (0.010, 0.254, "stale", 0.150),
            "rollback_seq": (0.050, 0.100, "rollback", 0.150),
            "unchanged_seq": (0.050, 0.100, "same_seq", 0.150),
            "unhealthy_after_wait": (0.050, 0.100, "unhealthy", 0.150),
            "wait_crosses_500ms_deadline": (0.050, 0.449, "late", 0.001),
            "timeout_returns_none": (0.050, 0.100, "none", 0.150),
        }
        for name, (original_age, advance, kind, expected_timeout) in scenarios.items():
            with self.subTest(name=name):
                clock = ManualMonotonic()
                original_at = clock.now - original_age
                sample = [100, original_at]
                calls = []
                guard_box = {}

                def wait(seq, timeout, _kind=kind, _clock=clock, _original=original_at,
                         _calls=calls, _guard_box=guard_box):
                    _calls.append((seq, timeout))
                    if _kind == "same_at":
                        _clock.advance(0.020)
                        return (seq + 1, _original)
                    if _kind == "older_at":
                        _clock.advance(0.020)
                        return (seq + 1, _original - 0.010)
                    if _kind == "stale":
                        _clock.advance(0.020)
                        return (seq + 1, _original + 0.010)
                    if _kind == "rollback":
                        _clock.advance(0.020)
                        return (seq - 1, _original + 0.060)
                    if _kind == "same_seq":
                        _clock.advance(0.020)
                        return (seq, _original + 0.060)
                    if _kind == "unhealthy":
                        _guard_box["guard"].healthy = False
                        _clock.advance(0.020)
                        return (seq + 1, _original + 0.060)
                    if _kind == "late":
                        _clock.advance(0.002)
                        return (seq + 1, _original + 0.460)
                    if _kind == "none":
                        _clock.advance(timeout)
                        return None
                    raise AssertionError("unknown scenario")

                policy, guard = self._policy_for_sample(sample, wait)
                guard_box["guard"] = guard
                with patch.object(file_live.time, "monotonic", new=clock):
                    first = policy({"platform": "android"})
                    self.assertEqual(first["status"], "observed")
                    calls.clear()
                    clock.advance(advance)
                    result = policy({"platform": "android"})
                self.assertEqual(result, {"status": "unknown"})
                self.assertEqual(policy.last, 100)
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][0], 100)
                self.assertAlmostEqual(calls[0][1], expected_timeout, places=9)


class UidReconciliationTests(UidProviderFixture):
    def assert_no_secret_disclosure(self, blob, secrets):
        # Only fully validated salted opaque-reference tokens may be excluded.
        # Malformed tokens, raw fields and embedded log text remain checked.
        tokens = OPAQUE_REF_RE.findall(blob)
        for token in tokens:
            self.assertIsNotNone(OPAQUE_REF_RE.fullmatch(token), token)
        scrubbed = OPAQUE_REF_RE.sub("<opaque-ref>", blob)
        for secret in secrets:
            self.assertNotIn(secret, scrubbed)
        return tokens

    def test_redaction_assertion_rejects_raw_uid_field_and_embedded_log_text(self):
        valid_token = "tcp_ab10708a0123456789abcdef"
        self.assertIn(UID, valid_token)
        self.assertIn(valid_token, json.dumps({"opaque": valid_token}))
        self.assert_no_secret_disclosure(json.dumps({"opaque": valid_token}), (UID,))
        for leaked in (
            json.dumps({"uid": UID}),
            json.dumps({"android_reason": "log uid=" + UID}),
            json.dumps({"note": "tcp_" + UID}),
            json.dumps({"note": valid_token + UID}),
        ):
            with self.subTest(leaked=leaked):
                with self.assertRaises(AssertionError):
                    self.assert_no_secret_disclosure(leaked, (UID,))

    def test_system_wifi_default_with_valid_app_vpn_reconciles(self):
        provider = self.start()
        obs = provider("preflight")
        self.assertTrue(obs["fresh"])
        self.assertEqual(fixture.failing(dw._evaluate_preflight(obs, "lease-test-1", 0)), [])
        self.assertEqual(obs["vpn"]["status"], "observed")
        self.assertTrue(obs["vpn"]["default_route_via_vpn"])
        self.assertEqual(obs["vpn"]["android_app_policy"], "established")
        self.assertTrue(obs["vpn"]["android_default_route_via_vpn"])
        self.assertEqual(obs["vpn"]["android_route_reconciliation"], "observed")
        android_routes = obs["routes"]["android"]
        self.assertEqual(obs["routes"]["status"], "observed")
        self.assertTrue(android_routes["internet_default_route_present"])
        self.assertTrue(android_routes["default_route_id"].startswith("rt_"))
        self.assertTrue(android_routes["gateway_id"].startswith("gws_"))
        self.assertTrue(android_routes["vpn_route_id"].startswith("vrt_"))
        self.assertNotEqual(android_routes["vpn_route_id"], android_routes["default_route_id"])
        self.assertEqual(obs["vpn"]["android_vpn_route_id"], android_routes["vpn_route_id"])
        blob = json.dumps(obs) + json.dumps(provider.report())
        tokens = self.assert_no_secret_disclosure(
            blob,
            (UID, "tun0", "10.2.0.2", "1051", "1.1.1.1", "208.67.222.222",
             fixture.SECRET_SSID, fixture.SECRET_BSSID, fixture.SECRET_IP,
             fixture.SECRET_VPN_GATEWAY, fixture.SECRET_GATEWAY),
        )
        self.assertTrue(tokens)
        # Same route/system identity stays stable on a later fresh observation.
        second = provider("during")
        self.assertTrue(second["fresh"])
        self.assertEqual(second["vpn"]["status"], "observed")
        self.assertEqual(second["routes"]["android"]["default_route_id"],
                         android_routes["default_route_id"])
        self.assertEqual(second["routes"]["android"]["gateway_id"], android_routes["gateway_id"])
        self.assertEqual(second["routes"]["android"]["vpn_route_id"], android_routes["vpn_route_id"])
        self.assertEqual(fixture.failing(dw._evaluate_during(second, dw._extract_baseline(obs), "lease-test-1", 0)), [])

    def test_vpn_agent_with_vpn_and_wifi_transports_is_accepted(self):
        self.android = [default_wifi_raw(vpn_transports="VPN|WIFI")]
        provider = self.start()
        obs = provider("preflight")
        self.assertEqual(obs["vpn"]["status"], "observed")
        self.assertEqual(obs["vpn"]["android_route_reconciliation"], "observed")
        self.assertTrue(obs["vpn"]["default_route_via_vpn"])
        self.assertTrue(obs["routes"]["android"]["vpn_route_id"].startswith("vrt_"))
        self.assertEqual(fixture.failing(dw._evaluate_preflight(obs, "lease-test-1", 0)), [])

    def test_vpn_route_identity_change_fails_closed(self):
        provider = self.start()
        first = provider("preflight")
        self.assertEqual(first["vpn"]["status"], "observed")
        changed = default_wifi_raw()
        changed["uid_routes"] = VALID_ROUTES.replace("table 1051", "table 1052")
        self.android[0] = changed
        deadline = time.monotonic() + 2.0
        seen = None
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["vpn"]["android_route_reconciliation"] == "unknown":
                seen = obs
                break
        self.assertIsNotNone(seen)
        self.assertEqual(seen["vpn"]["android_route_reconciliation_reason"], "android_vpn_route_changed")
        self.assertEqual(seen["vpn"]["status"], "unknown")
        self.assertIsNone(seen["vpn"]["default_route_via_vpn"])
        self.assertTrue(any(c["reason"] == "vpn_unknown"
                            for c in dw._evaluate_during(seen, dw._extract_baseline(first), "lease-test-1", 0)))

    def test_stale_proof_and_uid_mismatch_do_not_establish(self):
        stale = FreshProof(self.clock, age=0.30)
        provider = self.start(android_vpn_policy_observer=stale)
        obs = provider("preflight")
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertEqual(obs["vpn"]["android_route_reconciliation"], "unknown")
        self.assertEqual(obs["vpn"]["android_route_reconciliation_reason"],
                         "android_vpn_policy_not_established")
        self.assertEqual(obs["sources"]["callbacks"]["android_vpn_policy"]["reason"],
                         "unavailable")
        self.assertIsNone(obs["vpn"]["android_default_route_via_vpn"])
        self.assertTrue(any(c["reason"] == "vpn_unknown"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))
        self.close_provider()

        proof = FreshProof(self.clock)
        wrong = lambda ctx: dict(proof(ctx), uid=OTHER_UID)
        provider = self.start(android_vpn_policy_observer=wrong, android_uid=UID)
        obs = provider("preflight")
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertEqual(obs["vpn"]["android_route_reconciliation_reason"],
                         "android_vpn_policy_not_established")
        self.close_provider()

        # Proof UID different from route UID (no bound attr): reconciliation refuses.
        proof_wrong = FreshProof(self.clock, uid=OTHER_UID)
        wrong_unbound = lambda ctx: proof_wrong(ctx)
        changed = default_wifi_raw()
        self.android = [changed]
        provider = self.start(android_vpn_policy_observer=wrong_unbound)
        obs = provider("preflight")
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertEqual(obs["vpn"]["android_route_reconciliation_reason"],
                         "android_vpn_proof_uid_mismatch")
        self.close_provider()

        # Legacy proof without UID cannot establish system-WIFI app VPN.
        self.android = [default_wifi_raw()]
        provider = self.start(android_vpn_policy_observer=fixture.vpn_policy_ok)
        obs = provider("preflight")
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertEqual(obs["vpn"]["android_route_reconciliation_reason"],
                         "android_vpn_proof_uid_mismatch")
        self.close_provider()

        # Missing fresh timestamp with a UID is rejected.
        no_time = lambda ctx: {"status": "observed", "policy": "established",
                               "target_uid_verified": True, "uid": UID}
        self.android = [default_wifi_raw()]
        provider = self.start(android_vpn_policy_observer=no_time)
        obs = provider("preflight")
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertEqual(obs["vpn"]["android_route_reconciliation_reason"],
                         "android_vpn_policy_not_established")
        self.assertEqual(obs["sources"]["callbacks"]["android_vpn_policy"]["reason"],
                         "unavailable")
        self.close_provider()

        # Original sample[1] timestamp is used directly and included in the
        # observation timestamps (age reflects it), never re-dated on return.
        held = {"verified_at": self.clock.now}
        def timestamped(ctx):
            return {"status": "observed", "policy": "established",
                    "target_uid_verified": True, "uid": UID,
                    "verified_at": held["verified_at"]}
        self.android = [default_wifi_raw()]
        provider = self.start(android_vpn_policy_observer=timestamped)
        held["verified_at"] = self.clock.now - 0.05
        aged = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["vpn"]["status"] == "observed" and obs["age_ms"] >= 45:
                aged = obs
                break
        self.assertIsNotNone(aged)
        self.assertGreaterEqual(aged["age_ms"], 49)
        self.assertLess(aged["age_ms"], 120)
        held["verified_at"] = self.clock.now - 0.30
        stale = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["vpn"]["status"] == "unknown":
                stale = obs
                break
        self.assertIsNotNone(stale)
        self.assertEqual(stale["vpn"]["android_route_reconciliation_reason"],
                         "android_vpn_policy_not_established")

    def test_route_output_mismatches_fail_closed(self):
        variants = [
            VALID_ROUTES.replace("dev tun0", "dev wlan0", 1),
            VALID_ROUTES.replace("208.67.222.222 dev tun0 table 1051",
                                 "208.67.222.222 dev tun0 table 1052"),
            VALID_ROUTES.replace("208.67.222.222 dev tun0 table 1051 src 10.2.0.2",
                                 "208.67.222.222 dev tun0 table 1051 src 10.2.0.9"),
            VALID_ROUTES.replace("uid 10708", "uid 10709", 1),
            VALID_ROUTES.replace("    cache\n", "", 1),
            "",
        ]
        for text in variants:
            with self.subTest(text=text[:70]):
                raw = default_wifi_raw()
                raw["uid_routes"] = text
                self.android = [raw]
                provider = self.start()
                obs = provider("preflight")
                self.assertEqual(obs["vpn"]["status"], "unknown")
                self.assertEqual(obs["vpn"]["android_route_reconciliation"], "unknown")
                self.assertIsNone(obs["vpn"]["android_default_route_via_vpn"])
                self.assertNotIn("vpn_route_id", obs["routes"]["android"])
                self.assertTrue(any(c["reason"] == "vpn_unknown"
                                    for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))
                self.close_provider()

    def test_vpn_agent_and_underlay_rejections(self):
        cases = [
            ("default_wifi_unvalidated", dict(wifi_validated=False)),
            ("vpn_unvalidated", dict(vpn_caps="INTERNET&NOT_RESTRICTED&TRUSTED")),
            ("empty_underlay", dict(under="UnderlyingNetworks: []", under_field=" underlying{[]}")),
            ("null_underlay", dict(under="UnderlyingNetworks: Null", under_field="")),
            ("wrong_cellular_underlay", dict(under="UnderlyingNetworks: [264]",
                                             under_field=" underlying{[264]}")),
            ("extra_underlay", dict(under="UnderlyingNetworks: [262, 264]",
                                    under_field=" underlying{[262, 264]}")),
            ("two_vpn_agents", dict(extra_vpn=True)),
            ("vpn_with_cellular", dict(vpn_transports="VPN|CELLULAR")),
            ("vpn_with_wifi_and_cellular", dict(vpn_transports="VPN|WIFI|CELLULAR")),
            ("vpn_interface_mismatch", dict(vpn_iface="tun1")),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                raw = default_wifi_raw(**kwargs)
                self.android = [raw]
                provider = self.start()
                obs = provider("preflight")
                self.assertEqual(obs["vpn"]["status"], "unknown")
                self.assertEqual(obs["vpn"]["android_route_reconciliation"], "unknown")
                self.assertIsNone(obs["vpn"]["default_route_via_vpn"])
                self.assertIsNone(obs["vpn"]["android_default_route_via_vpn"])
                self.assertTrue(any(c["reason"] == "vpn_unknown"
                                    for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))
                self.close_provider()

    def test_factory_compatibility_default_vpn_path_unchanged(self):
        self.android = [fixture.android_raw()]
        provider = self.start(android_vpn_policy_observer=fixture.vpn_policy_ok)
        obs = provider("preflight")
        self.assertEqual(obs["vpn"]["status"], "observed")
        self.assertEqual(obs["vpn"]["android_route_reconciliation"], "not_applicable")
        self.assertTrue(obs["vpn"]["default_route_via_vpn"])
        self.assertEqual(fixture.failing(dw._evaluate_preflight(obs, "lease-test-1", 0)), [])
        self.assertIsNotNone(dpl.build_preservation_provider)


class AppPlatformReader:
    """Build advancing AppStreams _platform frames for each provider cycle."""
    def __init__(self, clock, template, *, duration_ms=20, offset=0.002, advance=True):
        self.clock = clock
        self.template = template
        self.duration_ms = duration_ms
        self.offset = offset
        self.advance = advance
        self.calls = 0
        self.first_host = None

    def __call__(self):
        self.calls += 1
        if self.advance:
            self.clock.advance(0.01)
        raw = copy.deepcopy(self.template)
        p = raw["_platform"]
        if self.advance:
            p["seq"] = self.calls
            p["start_ms"] = 1000 + self.calls * 10
            p["end_ms"] = p["start_ms"] + self.duration_ms
            p["start_host"] = self.clock.now - self.offset
        else:
            if self.first_host is None:
                self.first_host = self.clock.now - self.offset
            p["start_host"] = self.first_host
        return raw


def app_platform_raw(uid_int=int(UID), **overrides):
    raw = default_wifi_raw()
    for key in ("package", "window", "thermal", "location"):
        raw.pop(key, None)
    platform = {
        "version": 1,
        "uid": uid_int,
        "seq": 1,
        "start_ms": 1000,
        "end_ms": 1020,
        "nearby": True,
        "local_network": True,
        "precise": True,
        "location": True,
        "location_mode": 3,
        "foreground": True,
        "active": True,
        "thermal": 0,
        "start_host": 100.0,
    }
    platform.update(overrides)
    raw["_platform"] = platform
    return raw


class AppPlatformTests(unittest.TestCase):
    def setUp(self):
        self.clock = fixture.FakeClock()
        self.windows = [fixture.windows_active_raw()]
        self.provider = None

    def tearDown(self):
        if self.provider is not None:
            self.provider.close()

    def normalize(self, raw, android_uid=UID):
        return dpl._normalize_android_raw(
            raw, dpl.OpaqueRefs(), wifi_key=b"k" * 32,
            expected_android_location="on", android_uid=android_uid,
        )

    def start(self, reader, **overrides):
        overrides.setdefault("clock", self.clock.monotonic)
        overrides.setdefault("android_vpn_policy_observer", FreshProof(self.clock))
        provider = fixture.make_provider(
            [None], self.windows, android_reader=reader, **overrides,
        )
        self.provider = provider
        provider.start()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if provider.wait_ready(0.02):
                return provider
            self.clock.advance(0.25)
        self.fail(provider.report())

    def start_unsettled(self, reader, **overrides):
        overrides.setdefault("clock", self.clock.monotonic)
        overrides.setdefault("android_vpn_policy_observer", FreshProof(self.clock))
        overrides.setdefault("max_wait_s", 0.1)
        provider = fixture.make_provider(
            [None], self.windows, android_reader=reader, **overrides,
        )
        self.provider = provider
        provider.start()
        return provider

    def close_provider(self):
        if self.provider is not None:
            self.provider.close()
            self.provider = None

    def test_platform_values_used_directly_and_reconcile(self):
        raw = app_platform_raw()
        state = self.normalize(raw)
        self.assertEqual(state["status"], "ok")
        self.assertEqual(state["permissions"]["status"], "ok")
        self.assertTrue(state["permissions"]["installed"])
        self.assertEqual(state["permissions"]["local_network"], "granted")
        self.assertEqual(state["permissions"]["nearby_wifi_devices"], "granted")
        self.assertEqual(state["foreground"], {"status": "ok", "reason": None, "state": "foreground"})
        self.assertEqual(state["activity"], {"status": "ok", "reason": None, "state": "active"})
        self.assertEqual(state["location"]["status"], "ok")
        self.assertEqual(state["location"]["mode"], 3)
        self.assertEqual(state["thermal"], {"status": "observed", "reason": None, "level": 0})
        for key in ("permissions", "foreground", "activity", "location", "thermal"):
            self.assertEqual(state["sources"][key]["status"], "ok")
        # Exact keys are gone; no synthetic legacy shell text required.
        self.assertNotIn("package", raw)
        self.assertNotIn("window", raw)
        self.assertNotIn("thermal", raw)
        self.assertNotIn("location", raw)

        reader = AppPlatformReader(self.clock, raw)
        provider = self.start(reader)
        obs = provider("preflight")
        self.assertTrue(obs["fresh"])
        self.assertEqual(fixture.failing(dw._evaluate_preflight(obs, "lease-test-1", 0)), [])
        self.assertEqual(obs["android_permissions"]["local_network"], "granted")
        self.assertEqual(obs["android_permissions"]["nearby_wifi_devices"], "granted")
        self.assertTrue(obs["android_permissions"]["installed"])
        self.assertEqual(obs["foreground"]["android"], "foreground")
        self.assertEqual(obs["activity"]["android"], "active")
        self.assertEqual(obs["activity"]["windows"], "active")
        self.assertEqual(obs["thermal"]["status"], "observed")
        self.assertEqual(obs["thermal"]["level"], 0)
        self.assertEqual(obs["location"]["android"], {"status": "ok", "mode": 3})
        self.assertEqual(obs["vpn"]["status"], "observed")
        self.assertEqual(obs["vpn"]["android_route_reconciliation"], "observed")
        self.assertIn("vpn_route_id", obs["routes"]["android"])
        self.assertNotIn(UID, json.dumps(obs))
        self.assertNotIn("start_ms", json.dumps(obs))

    def test_platform_background_visibility_with_active_service_continues(self):
        raw = app_platform_raw(foreground=False, active=True)
        state = self.normalize(raw)
        self.assertEqual(state["status"], "ok")
        self.assertEqual(state["foreground"]["state"], "background")
        self.assertEqual(state["activity"]["state"], "active")
        reader = AppPlatformReader(self.clock, raw)
        provider = self.start(reader)
        obs = provider("preflight")
        self.assertEqual(obs["foreground"]["android"], "background")
        self.assertEqual(obs["foreground"]["windows"], "background")
        self.assertEqual(obs["activity"], {
            "status": "observed", "android": "active", "windows": "active",
            "evidence": "explicit",
        })
        self.assertEqual(fixture.failing(dw._evaluate_preflight(obs, "lease-test-1", 0)), [])

    def test_platform_false_active_rejected_even_when_ui_visible(self):
        raw = app_platform_raw(foreground=True, active=False)
        state = self.normalize(raw)
        self.assertEqual(state["status"], "unknown")
        self.assertEqual(state["reason"], "android_platform_not_active")
        self.assertEqual(state["foreground"]["state"], "foreground")
        self.assertEqual(state["activity"]["state"], "inactive")
        reader = AppPlatformReader(self.clock, raw)
        provider = self.start(reader)
        obs = provider("preflight")
        self.assertEqual(obs["foreground"]["android"], "foreground")
        self.assertEqual(obs["activity"]["android"], "inactive")
        failing = fixture.failing(dw._evaluate_preflight(obs, "lease-test-1", 0))
        self.assertTrue(any(c["reason"] == "worker_inactive:android" for c in failing))

    def test_platform_missing_active_rejected_without_foreground_fallback(self):
        missing = copy.deepcopy(app_platform_raw(foreground=True))
        del missing["_platform"]["active"]
        state = self.normalize(missing)
        self.assertEqual(state["status"], "unknown")
        self.assertEqual(state["reason"], "android_platform_invalid")
        reader = AppPlatformReader(self.clock, missing)
        provider = self.start_unsettled(reader)
        missing_obs = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["sources"]["android_status_reason"] == "android_platform_invalid":
                missing_obs = obs
                break
        self.assertIsNotNone(missing_obs)
        self.assertEqual(missing_obs["activity"]["status"], "unknown")
        failing = fixture.failing(dw._evaluate_preflight(missing_obs, "lease-test-1", 0))
        self.assertTrue(any(c["reason"] == "worker_unknown" for c in failing))

    def test_stale_active_frame_rejected_without_foreground_fallback(self):
        raw = app_platform_raw(foreground=True, active=True)
        reader = AppPlatformReader(self.clock, raw, offset=0.30)
        provider = self.start_unsettled(reader)
        stale = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["sources"]["android_status_reason"] == "android_platform_stale":
                stale = obs
                break
        self.assertIsNotNone(stale)
        self.assertNotEqual(stale["activity"]["status"], "observed")
        failing = fixture.failing(dw._evaluate_preflight(stale, "lease-test-1", 0))
        self.assertTrue(any(c["reason"] == "worker_unknown" for c in failing))

    def test_windows_false_or_missing_activity_rejected(self):
        inactive_windows = fixture.windows_active_raw()
        inactive_windows["activity"] = {"status": "ok", "state": "inactive",
                                        "reason": "worker_inactive"}
        self.windows = [inactive_windows]
        reader = AppPlatformReader(self.clock, app_platform_raw())
        provider = self.start(reader)
        obs = provider("preflight")
        self.assertEqual(obs["activity"]["android"], "active")
        self.assertEqual(obs["activity"]["windows"], "inactive")
        failing = fixture.failing(dw._evaluate_preflight(obs, "lease-test-1", 0))
        self.assertTrue(any(c["reason"] == "worker_inactive:windows" for c in failing))
        self.close_provider()

        self.clock = fixture.FakeClock()
        self.windows = [fixture.windows_raw()]  # no explicit activity evidence
        reader = AppPlatformReader(self.clock, app_platform_raw())
        provider = self.start(reader)
        obs = provider("preflight")
        self.assertNotEqual(obs["activity"]["status"], "observed")
        failing = fixture.failing(dw._evaluate_preflight(obs, "lease-test-1", 0))
        self.assertTrue(any(c["reason"] == "worker_unknown" for c in failing))

    def test_platform_bounds_accept_edges(self):
        for mode in (1, 2, 3):
            with self.subTest(mode=mode):
                state = self.normalize(app_platform_raw(location_mode=mode))
                self.assertEqual(state["status"], "ok")
                self.assertEqual(state["location"]["mode"], mode)
        for level in (0, 6):
            with self.subTest(level=level):
                state = self.normalize(app_platform_raw(thermal=level))
                self.assertEqual(state["status"], "ok")
                self.assertEqual(state["thermal"]["level"], level)
        state = self.normalize(app_platform_raw(seq=1, start_ms=500, end_ms=600))
        self.assertEqual(state["status"], "ok")

    def test_platform_invalid_values_and_missing_fields_rejected(self):
        base = app_platform_raw()
        variants = []
        # Missing/extra keys and wrong container.
        missing = copy.deepcopy(base)
        missing["_platform"].pop("precise")
        variants.append(missing)
        extra = copy.deepcopy(base)
        extra["_platform"]["extra"] = 1
        variants.append(extra)
        not_dict = copy.deepcopy(base)
        not_dict["_platform"] = []
        variants.append(not_dict)
        bad_fields = {
            "version": [2, True], "uid": [True, "10708", 9999], "seq": [0, -1, True],
            "start_ms": [-1, True], "end_ms": [999, 1101, True],
            "nearby": [False, 1], "local_network": [False, "true"],
            "precise": [False, 1], "location": [False, None],
            "foreground": [1, None], "active": [1, "true", None],
            "location_mode": [0, 4, True],
            "thermal": [-1, 7, True], "start_host": [float("nan"), float("inf"), True, "100"],
        }
        for key, values in bad_fields.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    raw = copy.deepcopy(base)
                    raw["_platform"][key] = value
                    state = self.normalize(raw)
                    self.assertEqual(state["status"], "unknown")
                    self.assertTrue(state["reason"].startswith("android_platform_"))
                    self.assertEqual(state["permissions"]["status"], "unknown")

    def test_platform_mixed_sources_or_unbound_uid_rejected(self):
        base = app_platform_raw()
        for key, value in (
            ("package", fixture.package_dump()),
            ("window", fixture.window_dump()),
            ("thermal", fixture.THERMAL),
            ("location", "3\n"),
            ("unexpected", "x"),
        ):
            with self.subTest(key=key):
                raw = copy.deepcopy(base)
                raw[key] = value
                state = self.normalize(raw)
                self.assertEqual(state["status"], "unknown")
                self.assertEqual(state["reason"], "android_platform_mixed_sources")
                self.assertEqual(state["permissions"]["status"], "unknown")
        wrong = self.normalize(app_platform_raw(uid_int=int(OTHER_UID)))
        self.assertEqual(wrong["status"], "unknown")
        self.assertEqual(wrong["reason"], "android_platform_uid_mismatch")
        unbound = self.normalize(app_platform_raw(), android_uid=None)
        self.assertEqual(unbound["status"], "unknown")
        self.assertEqual(unbound["reason"], "android_platform_uid_unbound")
        # Legacy path with missing shell sections never synthesizes evidence.
        legacy_missing = fixture.android_raw()
        for key in ("package", "window", "thermal", "location"):
            legacy_missing.pop(key)
        state = self.normalize(legacy_missing)
        self.assertEqual(state["status"], "unknown")
        self.assertEqual(state["reason"], "android_sample_incomplete")

    def test_provider_rejects_stale_duration_and_nonadvancing_platform(self):
        raw = app_platform_raw()
        # Stale start_host (>= 0.25s old at collection).
        stale_reader = AppPlatformReader(self.clock, raw, offset=0.30)
        provider = self.start_unsettled(stale_reader)
        stale = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["sources"]["android_status_reason"] == "android_platform_stale":
                stale = obs
                break
        self.assertIsNotNone(stale)
        self.assertEqual(stale["android_permissions"]["local_network"], "unknown")
        self.assertTrue(fixture.failing(dw._evaluate_preflight(stale, "lease-test-1", 0)))
        self.assertTrue(any(c["reason"] == "android_permissions_unknown"
                            for c in dw._evaluate_preflight(stale, "lease-test-1", 0)))
        self.close_provider()

        # Future start_host (negative age) is rejected too.
        self.clock = fixture.FakeClock()
        future_reader = AppPlatformReader(self.clock, raw, offset=-0.02)
        provider = self.start_unsettled(future_reader)
        future = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["sources"]["android_status_reason"] == "android_platform_stale":
                future = obs
                break
        self.assertIsNotNone(future)
        self.close_provider()

        # Device elapsedRealtime duration > 100 ms rejected structurally.
        self.clock = fixture.FakeClock()
        duration_reader = AppPlatformReader(self.clock, raw, duration_ms=101)
        provider = self.start_unsettled(duration_reader)
        slow = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["sources"]["android_status_reason"] == "android_platform_duration_invalid":
                slow = obs
                break
        self.assertIsNotNone(slow)
        self.close_provider()

        # Repeating the same sequence/start values is rejected after cycle 1.
        self.clock = fixture.FakeClock()
        fixed_raw = copy.deepcopy(raw)
        fixed_raw["_platform"].update(seq=1, start_ms=1000, end_ms=1020, start_host=self.clock.now - 0.001)
        replay = AppPlatformReader(self.clock, fixed_raw, advance=False)
        provider = self.start_unsettled(replay)
        repeated = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["sources"]["android_status_reason"] == "android_platform_not_advancing":
                repeated = obs
                break
        self.assertIsNotNone(repeated)
        self.assertEqual(repeated["vpn"]["status"], "unknown")
        self.close_provider()

    def test_provider_platform_mixed_or_invalid_has_no_fallback(self):
        raw = app_platform_raw()
        raw["package"] = fixture.package_dump()
        self.clock = fixture.FakeClock()
        provider = self.start_unsettled(AppPlatformReader(self.clock, raw))
        mixed = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["sources"]["android_status_reason"] == "android_platform_mixed_sources":
                mixed = obs
                break
        self.assertIsNotNone(mixed)
        self.assertEqual(mixed["android_permissions"]["local_network"], "unknown")
        self.assertEqual(mixed["foreground"]["android"], "unknown")
        self.assertEqual(mixed["vpn"]["status"], "unknown")
        self.close_provider()

        self.clock = fixture.FakeClock()
        bad = app_platform_raw(thermal=7)
        provider = self.start_unsettled(AppPlatformReader(self.clock, bad))
        invalid = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["sources"]["android_status_reason"] == "android_platform_invalid":
                invalid = obs
                break
        self.assertIsNotNone(invalid)
        self.assertEqual(invalid["thermal"]["status"], "unknown")
        self.assertIsNone(invalid["thermal"]["level"])
        self.assertTrue(any(c["reason"] == "android_permissions_unknown"
                            for c in dw._evaluate_preflight(invalid, "lease-test-1", 0)))
        self.close_provider()


if __name__ == "__main__":
    unittest.main()
