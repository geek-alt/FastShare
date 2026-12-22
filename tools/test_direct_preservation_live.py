import copy
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import direct_bounded_probe as dbp
from direct_lab_focus import WindowsWorkerTracker
import direct_lab_run as dlr
import direct_preservation_live as dpl
import direct_watchdog as dw

SECRET_SSID = "SecretLabSSID"
SECRET_BSSID = "00:11:22:33:44:55"
SECRET_IP = "192.168.77.88"
SECRET_PEER = "203.0.113.10"
SECRET_OTHER_PEER = "203.0.113.11"
SECRET_GATEWAY = "192.168.77.1"
SECRET_VPN_GATEWAY = "10.8.0.1"
SECRET_VPN_NAME = "Secret VPN Adapter"
SECRET_WLAN_NAME = "Secret WLAN Adapter"
SECRET_SERIAL = "LABUSB123"
SECRET_APPROVAL = "approval-SECRET-reference"

NETDEV_HEADER = (
    "Inter-|   Receive                                                |  Transmit\n"
    " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
)


def netdev(rows=None):
    rows = rows or (("lo", 100, 100), ("wlan0", 9000, 8000), ("rmnet_data0", 1000, 500))
    lines = [NETDEV_HEADER]
    for name, rx, tx in rows:
        lines.append(f"{name}: {rx} 10 0 0 0 0 0 0 {tx} 5 0 0 0 0 0 0")
    return "\n".join(lines) + "\n"


def wifi_status(bssid=SECRET_BSSID, freq=5180):
    return (
        "Wifi is enabled\n"
        "==== Primary ClientModeManager instance ====\n"
        f'Wifi is connected to "{SECRET_SSID}"\n'
        f"WifiInfo: SSID: \"{SECRET_SSID}\", BSSID: {bssid}, MAC: 02:aa:bb:cc:dd:ee, "
        f"IP: {SECRET_IP}, Supplicant state: COMPLETED, Link speed: 816Mbps, "
        f"Frequency: {freq}MHz, Net ID: 42\n"
    )


def conn_agent(nid, transports, caps, iface, underlying="UnderlyingNetworks: Null", underlying_field="", extra=""):
    return (
        f"  NetworkAgentInfo{{network{{{nid}}} handle{{{nid + 1000}}} ni{{NET CONNECTED}} "
        f"created=2026-12-20T00:00:00Z lp{{{{InterfaceName: {iface} "
        f"LinkAddresses: [{SECRET_IP}/24] DnsAddresses: [192.168.77.53]}}}} "
        f"nc{{{{Transports: {transports} Capabilities: {caps} {underlying}}}}}"
        f"{underlying_field} {extra}}}\n"
    )


def connectivity_dump(*, wifi_validated=True, vpn_underlay="declared", default="265"):
    wifi_caps = "NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&FOREGROUND"
    if wifi_validated:
        wifi_caps = "NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED&FOREGROUND"
    vpn_caps = "INTERNET&NOT_RESTRICTED&TRUSTED&VALIDATED"
    if vpn_underlay == "declared":
        under, field = "UnderlyingNetworks: [262]", " underlying{[262]}"
    elif vpn_underlay == "empty":
        under, field = "UnderlyingNetworks: []", " underlying{[]}"
    else:
        under, field = "UnderlyingNetworks: Null", ""
    agents = [
        conn_agent(262, "WIFI", wifi_caps, "wlan0"),
        conn_agent(264, "CELLULAR", "INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED&FOREGROUND", "rmnet_data0"),
        conn_agent(265, "VPN", vpn_caps, "tun0", under, field,
                   "ni{VPN CONNECTED extra: VPN:com.secret.vpn}"),
    ]
    return (
        f"Active default network: {default}\n\nCurrent Networks:\n"
        + "".join(agents) + "\nMetered Interfaces:\n  rmnet_data0\n"
    )


def package_dump(local=True, nearby=True):
    return (
        "Packages:\n"
        "  Package [com.fastshare.app.directlab] (a1b2c3):\n"
        "    userId=10234\n"
        "    codePath=/data/app/~~SECRETPATH==/com.fastshare.app-SECRETDIR==\n"
        "    runtime permissions:\n"
        f"      android.permission.ACCESS_LOCAL_NETWORK: granted={'true' if local else 'false'}, flags=[ USER_SET ]\n"
        f"      android.permission.NEARBY_WIFI_DEVICES: granted={'true' if nearby else 'false'}, flags=[ USER_SET ]\n"
    )


def window_dump(state="foreground"):
    if state == "foreground":
        focus = "Window{abc u0 com.fastshare.app.directlab/com.fastshare.app.MainActivity}"
        focused = "ActivityRecord{def u0 com.fastshare.app.directlab/.MainActivity t12}"
    elif state == "background":
        focus = "Window{abc u0 com.android.launcher3/.Launcher}"
        focused = "ActivityRecord{def u0 com.android.launcher3/.Launcher t12}"
    else:
        return "WINDOW MANAGER WINDOWS\n  no focus markers\n"
    return f"WINDOW MANAGER WINDOWS\n  SECRET_TITLE={SECRET_SSID}\n  mCurrentFocus={focus}\n  mFocusedApp={focused}\n"


def ip_routes():
    return (
        f"default via {SECRET_GATEWAY} dev wlan0 table 1001 proto static\n"
        f"default via {SECRET_VPN_GATEWAY} dev tun0 table 1002 proto static\n"
        f"default via {SECRET_GATEWAY} dev rmnet_data0 table 1003 proto static\n"
        f"192.168.77.0/24 dev wlan0 table 1001 proto kernel scope link src {SECRET_IP}\n"
    )


SS_DUMP = (
    "State      Recv-Q Send-Q Local Address:Port      Peer Address:Port Process\n"
    f"ESTAB      0      0      {SECRET_IP}:44556     {SECRET_PEER}:443\n"
    f"ESTAB      0      0      {SECRET_IP}:44557     {SECRET_OTHER_PEER}:443\n"
    "LISTEN     0      0      0.0.0.0:8080            0.0.0.0:*\n"
)

PROC_TCP = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 0101A8C0:AE14 2238B85D:01BB 01 00000000:00000000 00:00000000 00000000 10234 0 12345 1\n"
    "   1: 0101A8C0:AE15 2338B85D:01BB 01 00000000:00000000 00:00000000 00000000 10234 0 12346 1\n"
)

THERMAL = (
    "IsStatusOverride: false\n"
    "Thermal Status: 0\n"
    "HAL Ready: true\n"
)


def android_raw():
    return {
        "connectivity": connectivity_dump(),
        "wifi_status": wifi_status(),
        "package": package_dump(),
        "window": window_dump("foreground"),
        "location": "3\n",
        "routes": ip_routes(),
        "thermal": THERMAL,
        "tcp_ss": SS_DUMP,
        "tcp4": PROC_TCP,
        "tcp6": PROC_TCP,
        "net_dev_1": netdev(),
        "net_dev_2": netdev(),
    }


def windows_active_raw():
    """Windows raw with explicit worker activity while real UI is background."""
    raw = windows_raw()
    raw["foreground"] = {"status": "ok", "state": "background"}
    raw["activity"] = {"status": "ok", "state": "active"}
    return raw


def windows_raw():
    return {
        "adapters": {
            "status": "ok",
            "value": [
                {
                    "Name": SECRET_WLAN_NAME, "InterfaceDescription": SECRET_WLAN_NAME,
                    "Status": "Up", "ifIndex": 7, "InterfaceGuid": "guid-secret-7",
                    "Virtual": False, "HardwareInterface": True,
                    "MediaType": "Native 802.11", "PhysicalMediaType": "Native 802.11",
                    "Speed": 866_700_000,
                },
                {
                    "Name": SECRET_VPN_NAME, "InterfaceDescription": SECRET_VPN_NAME,
                    "Status": "Up", "ifIndex": 9, "InterfaceGuid": "guid-secret-9",
                    "Virtual": True, "HardwareInterface": False,
                    "MediaType": "Unknown", "PhysicalMediaType": "Unknown",
                    "Speed": 1_000_000_000,
                },
            ],
        },
        "routes4": {
            "status": "ok",
            "value": [
                {"InterfaceIndex": 7, "DestinationPrefix": "0.0.0.0/0",
                 "NextHop": SECRET_GATEWAY, "RouteMetric": 0, "InterfaceMetric": 50, "State": "Alive"},
                {"InterfaceIndex": 9, "DestinationPrefix": "0.0.0.0/1",
                 "NextHop": SECRET_VPN_GATEWAY, "RouteMetric": 0, "InterfaceMetric": 5, "State": "Alive"},
                {"InterfaceIndex": 9, "DestinationPrefix": "128.0.0.0/1",
                 "NextHop": SECRET_VPN_GATEWAY, "RouteMetric": 0, "InterfaceMetric": 5, "State": "Alive"},
            ],
        },
        "routes6": {"status": "ok", "value": []},
        "tcp": {
            "status": "ok",
            "value": [
                {"LocalAddress": SECRET_IP, "LocalPort": 50000,
                 "RemoteAddress": SECRET_PEER, "RemotePort": 443, "State": "Established"},
                {"LocalAddress": SECRET_IP, "LocalPort": 50001,
                 "RemoteAddress": SECRET_OTHER_PEER, "RemotePort": 443, "State": "Established"},
            ],
        },
        "foreground": {"status": "ok", "state": "foreground"},
        "location": {"status": "ok", "mode": "on"},
        "wlan": {"status": "ok", "connected": True, "bssid": SECRET_BSSID, "channel": 36, "band": "5ghz",
                 "validated": True},
    }


def vpn_policy_ok(context):
    return {"status": "observed", "policy": "established", "target_uid_verified": True}


def liveness_ok(context):
    return {"status": "passed", "dns": "passed", "external_tcp": "passed"}


def restoration_ok(context):
    return {"status": "observed", "direct_residuals": {"android": [], "windows": []}, "trial_pairings_present": []}


def make_provider(android_holder, windows_holder, **overrides):
    kwargs = dict(
        android_reader=lambda: copy.deepcopy(android_holder[0]),
        windows_reader=lambda: copy.deepcopy(windows_holder[0]),
        android_vpn_policy_observer=vpn_policy_ok,
        liveness_probe=liveness_ok,
        restoration_observer=restoration_ok,
        authorization_id="lease-test-1",
        sample_interval_s=0.01,
        max_wait_s=0.4,
        callback_timeout_s=0.15,
        tcp_warmup_samples=3,
        run_id="test-run",
    )
    kwargs.update(overrides)
    return dpl.PreservationLiveProvider(**kwargs)


def failing(checks):
    return [c for c in checks if c.get("reason") is not None]


class FakeClock:
    def __init__(self, start=100.0):
        self.now = float(start)
        self._lock = threading.Lock()

    def monotonic(self):
        with self._lock:
            return self.now

    def advance(self, seconds):
        with self._lock:
            self.now += float(seconds)


class ProviderFixtureBase(unittest.TestCase):
    def setUp(self):
        self.android = [android_raw()]
        self.windows = [windows_raw()]
        self.provider = None
        self.clock = FakeClock()

    def tearDown(self):
        if self.provider is not None:
            self.provider.close()

    def make(self, **overrides):
        overrides.setdefault("clock", self.clock.monotonic)
        return make_provider(self.android, self.windows, **overrides)

    def start_provider(self, provider, timeout_s=2.0, expect_ready=True):
        self.provider = provider
        provider.start()
        if expect_ready:
            self.assertTrue(self._advance_until_ready(provider, timeout_s), provider.report())
        return provider

    def _advance_until_ready(self, provider, timeout_s=2.0):
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if provider.wait_ready(0.02):
                return True
            self.clock.advance(0.25)
        return provider.wait_ready(0.1)

    def start(self, **overrides):
        return self.start_provider(self.make(**overrides))


class PreservationProviderTests(ProviderFixtureBase):
    def test_full_fresh_observation_passes_watchdog_preflight_during_restoration(self):
        provider = self.start()
        pre = provider("preflight")
        self.assertTrue(pre["fresh"])
        self.assertLess(pre["age_ms"], 500)
        self.assertEqual(pre["authorization_id"], "lease-test-1")
        self.assertEqual(failing(dw._evaluate_preflight(pre, "lease-test-1", 0)), [])
        baseline = dw._extract_baseline(pre)
        for _ in range(2):
            during = provider("during")
            self.assertTrue(during["fresh"])
            self.assertLess(during["age_ms"], 500)
            self.assertEqual(failing(dw._evaluate_during(during, baseline, "lease-test-1", 0)), [])
        restoration = provider("restoration")
        self.assertTrue(restoration["fresh"])
        self.assertLess(restoration["age_ms"], 500)
        self.assertNotIn("authorization_id", restoration)
        self.assertEqual(restoration["direct_residuals"], {"android": [], "windows": []})
        self.assertEqual(restoration["trial_pairings_present"], [])
        self.assertEqual(failing(dw._evaluate_restoration(restoration, baseline, 0)), [])

    def test_each_call_requires_new_snapshot_generation(self):
        provider = self.start()
        first = provider("during")
        gen1 = provider.report()["snapshot_generation"]
        second = provider("during")
        gen2 = provider.report()["snapshot_generation"]
        self.assertGreater(gen2, gen1)
        self.assertTrue(first["fresh"] and second["fresh"])
        self.assertLess(second["age_ms"], 500)

    def test_restoration_requires_observer_and_fails_on_residuals(self):
        self.android = [android_raw()]
        self.windows = [windows_raw()]
        provider = self.start(restoration_observer=None)
        pre = provider("preflight")
        self.assertEqual(failing(dw._evaluate_preflight(pre, "lease-test-1", 0)), [])
        baseline = dw._extract_baseline(pre)
        missing = provider("restoration")
        self.assertIsNone(missing["direct_residuals"])
        self.assertIsNone(missing["trial_pairings_present"])
        self.assertNotEqual(failing(dw._evaluate_restoration(missing, baseline, 0)), [])
        provider.close()
        self.provider = None
        self.android = [android_raw()]
        self.windows = [windows_raw()]
        provider = self.start(restoration_observer=lambda ctx: {
            "status": "observed", "direct_residuals": {"android": ["secret residual"], "windows": []},
            "trial_pairings_present": ["secret pairing"]})
        bad = provider("restoration")
        self.assertEqual(len(bad["direct_residuals"]["android"]), 1)
        self.assertEqual(len(bad["trial_pairings_present"]), 1)
        self.assertNotIn("secret", json.dumps(bad))
        self.assertTrue(any(c["reason"] == "trial_direct_residual:android"
                            for c in dw._evaluate_restoration(bad, baseline, 0)))

    def test_cellular_counter_within_sample_change_fails_closed(self):
        raw = android_raw()
        raw["net_dev_2"] = netdev((("lo", 100, 100), ("wlan0", 9000, 8000), ("rmnet_data0", 1001, 500)))
        self.android = [raw]
        provider = self.start()
        obs = provider("preflight")
        self.assertEqual(obs["mobile"]["status"], "unknown")
        self.assertEqual(obs["mobile"]["reason"], "cellular_counter_changed")
        self.assertTrue(any(c["reason"] == "mobile_unknown"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))

    def test_cellular_counter_growth_across_observations_is_detected_by_watchdog(self):
        provider = self.start()
        pre = provider("preflight")
        self.assertEqual(failing(dw._evaluate_preflight(pre, "lease-test-1", 0)), [])
        baseline = dw._extract_baseline(pre)
        raw = android_raw()
        raw["net_dev_1"] = netdev((("lo", 100, 100), ("wlan0", 9000, 8000), ("rmnet_data0", 1001, 500)))
        raw["net_dev_2"] = raw["net_dev_1"]
        self.android[0] = raw
        deadline = time.monotonic() + 1.0
        growth = None
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["mobile"].get("counter_bytes") == 1501:
                growth = obs
                break
        self.assertIsNotNone(growth)
        self.assertEqual(growth["mobile"]["status"], "unknown")
        self.assertEqual(growth["mobile"]["reason"], "cellular_counter_changed")
        self.assertTrue(any(c["reason"] == "mobile_unknown"
                            for c in dw._evaluate_during(growth, baseline, "lease-test-1", 0)))

    def test_ap_change_latches_fail_closed(self):
        provider = self.start()
        pre = provider("preflight")
        self.assertEqual(failing(dw._evaluate_preflight(pre, "lease-test-1", 0)), [])
        baseline = dw._extract_baseline(pre)
        self.windows[0]["wlan"] = {"status": "ok", "connected": True, "bssid": "00:11:22:33:44:66",
                                   "channel": 36, "band": "5ghz"}
        deadline = time.monotonic() + 1.0
        changed = None
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["sta"]["windows"]["status"] == "unknown":
                changed = obs
                break
        self.assertIsNotNone(changed)
        self.assertEqual(changed["sta"]["windows"]["status"], "unknown")
        self.assertEqual(changed["sources"]["callbacks"]["ap_windows"]["reason"], "sta_changed")
        self.assertTrue(any(c["reason"] == "sta_unknown:windows"
                            for c in dw._evaluate_during(changed, baseline, "lease-test-1", 0)))

    def test_location_off_fails_builtin_ap_closed(self):
        raw = windows_raw()
        raw["location"] = {"status": "ok", "mode": "off"}
        self.windows = [raw]
        provider = self.start()
        obs = provider("preflight")
        self.assertEqual(obs["sta"]["windows"]["status"], "unknown")
        self.assertTrue(any(c["reason"] == "sta_unknown:windows"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))
        provider.close()
        self.provider = None
        araw = android_raw()
        araw["location"] = "0\n"
        self.android = [araw]
        self.windows = [windows_raw()]
        provider = self.start()
        obs = provider("preflight")
        self.assertEqual(obs["sta"]["android"]["status"], "unknown")
        self.assertTrue(any(c["reason"] == "sta_unknown:android"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))

    def test_android_vpn_policy_callback_required_and_bypass_rejected(self):
        self.start(android_vpn_policy_observer=None)
        obs = self.provider("preflight")
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertTrue(any(c["reason"] == "vpn_unknown"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))
        self.provider.close()
        self.provider = None
        self.start(
            android_vpn_policy_observer=lambda ctx: {"status": "observed", "policy": "established",
                                                     "target_uid_verified": True, "bypass": True},
        )
        obs = self.provider("preflight")
        self.assertEqual(obs["vpn"]["android_app_policy"], "unknown")
        self.assertTrue(any(c["reason"] == "vpn_unknown"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))

    def test_validated_wifi_required_on_both_platforms(self):
        araw = android_raw()
        araw["connectivity"] = connectivity_dump(wifi_validated=False)
        self.android = [araw]
        provider = self.start()
        obs = provider("preflight")
        self.assertFalse(obs["wifi_validation"]["android"])
        self.assertEqual(obs["routes"]["status"], "unknown")
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertTrue(any(c["reason"] == "routes_unknown"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))
        provider.close()
        self.provider = None
        self.android = [android_raw()]
        wraw = windows_raw()
        wraw["wlan"] = {"status": "ok", "connected": False, "reason": "wlan_not_connected"}
        self.windows = [wraw]
        provider = self.start()
        obs = provider("preflight")
        self.assertFalse(obs["wifi_validation"]["windows"])
        self.assertEqual(obs["routes"]["status"], "unknown")
        self.assertTrue(any(c["reason"] == "routes_unknown"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))
        provider.close()
        self.provider = None
        # WLAN connected alone must NOT be inferred as validated Internet.
        self.android = [android_raw()]
        wraw = windows_raw()
        wraw["wlan"] = {"status": "ok", "connected": True, "bssid": SECRET_BSSID,
                        "channel": 36, "band": "5ghz"}
        self.windows = [wraw]
        provider = self.start()
        obs = provider("preflight")
        self.assertIsNone(obs["wifi_validation"]["windows"])
        self.assertEqual(obs["wifi_validation"]["status"], "unknown")
        self.assertEqual(obs["routes"]["status"], "unknown")
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertEqual(obs["sources"]["windows"]["wifi_validation"]["reason"],
                         "wifi_validation_unavailable")
        self.assertTrue(any(c["reason"] == "routes_unknown"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))

    def test_missing_foreground_evidence_fails_closed(self):
        raw = android_raw()
        raw["window"] = window_dump("background")
        self.android = [raw]
        provider = self.start()
        obs = provider("preflight")
        self.assertEqual(obs["foreground"]["android"], "background")
        self.assertTrue(any(c["reason"] == "foreground_not_foreground:android"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))
        provider.close()
        self.provider = None
        self.android = [android_raw()]
        wraw = windows_raw()
        wraw["foreground"] = {"status": "unknown", "reason": "foreground_selection_missing", "state": "unknown"}
        self.windows = [wraw]
        provider = self.start()
        obs = provider("preflight")
        self.assertEqual(obs["foreground"]["windows"], "unknown")
        self.assertTrue(any(c["reason"] == "foreground_unknown"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))

    def test_tcp_controls_require_stable_existing_sessions(self):
        provider = self.start()
        pre = provider("preflight")
        self.assertEqual(failing(dw._evaluate_preflight(pre, "lease-test-1", 0)), [])
        self.assertTrue(pre["tcp_sessions"]["persistent"])
        baseline = dw._extract_baseline(pre)
        # Drop one control after freeze -> fail closed.
        self.windows[0]["tcp"]["value"] = self.windows[0]["tcp"]["value"][:1]
        deadline = time.monotonic() + 1.0
        lost = None
        while time.monotonic() < deadline:
            obs = provider("during")
            if obs["tcp_sessions"]["status"] == "unknown":
                lost = obs
                break
        self.assertIsNotNone(lost)
        self.assertEqual(lost["tcp_sessions"]["reason"], "tcp_control_lost")
        self.assertTrue(any(c["reason"] == "tcp_sessions_unknown"
                            for c in dw._evaluate_during(lost, baseline, "lease-test-1", 0)))

    def test_unstable_tcp_controls_latch_failed(self):
        counter = {"n": 0}

        def changing_windows():
            raw = windows_raw()
            extra = {"LocalAddress": SECRET_IP, "LocalPort": 51000 + counter["n"],
                     "RemoteAddress": SECRET_PEER, "RemotePort": 443, "State": "Established"}
            raw["tcp"]["value"] = [extra]
            counter["n"] += 1
            return raw

        provider = self.make(windows_reader=changing_windows)
        self.provider = provider
        provider.start()
        self.assertFalse(provider.wait_ready(0.5))
        obs = provider("preflight")
        self.assertEqual(obs["tcp_sessions"]["status"], "unknown")
        self.assertIn("tcp_controls", json.dumps(provider.report()))

    def test_frozen_tcp_does_not_release_unpaired_startup_snapshot(self):
        provider = self.make(fast_monitor={"android": object(), "windows": object()})
        self.provider = provider
        snap = dict(oldest_at=self.clock.monotonic(), tcp_frozen=True,
                    monitoring_ready=False, settled=False)
        provider._snapshot = snap
        with patch.object(provider, "start"):
            self.assertFalse(provider.wait_ready(0))
            provider._snapshot = dict(snap, settled=True)
            self.assertFalse(provider.wait_ready(0))
            provider._snapshot = dict(snap, settled=True, monitoring_ready=True)
            self.assertTrue(provider.wait_ready(0))
            self.clock.advance(1)
            self.assertFalse(provider.wait_ready(0))

    def test_native_guard_feed_required_when_configured(self):
        class Guard:
            def __init__(self):
                self.healthy = True
                self.failure_reason = None
                self.sample = None
            def current_sample(self):
                return self.sample

        guards = {"android": Guard(), "windows": Guard()}
        guards["android"].sample = (1, time.monotonic())
        guards["windows"].sample = (1, time.monotonic())
        provider = self.start_provider(self.make(fast_monitor=guards, max_wait_s=0.15))
        obs = provider("preflight")
        self.assertTrue(obs["monitoring"]["android"]["ready"])
        self.assertTrue(obs["monitoring"]["windows"]["ready"])
        self.assertEqual(failing(dw._evaluate_preflight(obs, "lease-test-1", 0)), [])
        # Native guard loses its current sample -> fail closed.
        guards["windows"].sample = None
        deadline = time.monotonic() + 1.0
        bad = None
        while time.monotonic() < deadline:
            obs = provider("during")
            if not obs["monitoring"]["windows"]["ready"]:
                bad = obs
                break
        self.assertIsNotNone(bad)
        self.assertFalse(bad["monitoring"]["windows"]["fresh"])
        self.assertTrue(any(c["reason"] == "monitoring_not_ready:windows"
                            for c in dw._evaluate_preflight(bad, "lease-test-1", 0)))

    def test_liveness_absent_and_unauthorized_fails_closed_without_traffic(self):
        self.start(liveness_probe=None)
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError("traffic")), \
             patch.object(socket, "socket", side_effect=AssertionError("traffic")):
            obs = self.provider("preflight")
        self.assertEqual(obs["internet"]["status"], "unknown")
        self.assertTrue(any(c["reason"] == "internet_unknown"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))

    def test_restore_cannot_refresh_an_older_background_sample(self):
        record = restoration_ok(None)
        provider = self.make(restoration_observer=lambda context: record)
        try:
            record["observed_at"] = self.clock.monotonic() - .2
            proof, began = provider._collect_restoration("restoration")
            self.assertEqual(proof["status"], "observed")
            self.assertEqual(began, record["observed_at"])
            self.clock.advance(.5)
            proof, began = provider._collect_restoration("restoration")
            self.assertEqual(proof["status"], "unknown")
        finally:
            provider.close()

    def test_callback_requires_routes_and_preserves_original_age(self):
        calls = []
        sample = liveness_ok(None)
        def probe(context):
            calls.append(context)
            return sample
        provider = self.make(liveness_probe=probe, clock=time.monotonic)
        try:
            stamps = []
            check = provider._evaluate_liveness
            self.assertEqual(check("preflight", stamps, preconditions_ok=False)[0]["status"], "unknown")
            self.assertFalse(calls)
            for bad in (time.monotonic() - 3, time.monotonic() + 3, True, float("nan")):
                sample["observed_at"] = bad
                self.assertEqual(check("during", stamps, preconditions_ok=True)[0]["status"], "unknown")
            sample["observed_at"] = time.monotonic() - .1
            self.assertEqual(check("during", stamps, preconditions_ok=True)[0]["status"], "passed")
            self.assertIn(sample["observed_at"], stamps)
        finally:
            provider.close()

    def test_liveness_authorization_validation(self):
        for kwargs in (
            dict(operator_approved=False, approval_reference=SECRET_APPROVAL, dns_names=("example.com",), tcp_targets=(("example.com", 443),)),
            dict(operator_approved=True, approval_reference="", dns_names=("example.com",), tcp_targets=(("example.com", 443),)),
            dict(operator_approved=True, approval_reference=SECRET_APPROVAL, dns_names=(), tcp_targets=(("example.com", 443),)),
            dict(operator_approved=True, approval_reference=SECRET_APPROVAL, dns_names=("1.1.1.1",), tcp_targets=(("example.com", 443),)),
            dict(operator_approved=True, approval_reference=SECRET_APPROVAL, dns_names=("example.com",), tcp_targets=(("example.com", 0),)),
            dict(operator_approved=True, approval_reference=SECRET_APPROVAL, dns_names=("example.com",), tcp_targets=(("example.com", 443),), timeout_s=9.0),
        ):
            with self.assertRaises(dpl.PreservationConfigError):
                dpl.LivenessAuthorization(**kwargs)

    def test_authorized_bounded_liveness_probe_offline_no_bind_and_only_after_vpn_verified(self):
        auth = dpl.LivenessAuthorization(
            operator_approved=True, approval_reference=SECRET_APPROVAL,
            dns_names=("probe.example",), tcp_targets=(("probe.example", 443),),
            timeout_s=0.2, min_interval_s=0.2,
        )
        calls = {"getaddrinfo": 0, "connect": 0, "bind": 0}

        class FakeSocket:
            def __init__(self, *args, **kwargs):
                pass
            def settimeout(self, value):
                pass
            def connect_ex(self, sockaddr):
                calls["connect"] += 1
                return 0
            def bind(self, sockaddr):
                calls["bind"] += 1
                raise AssertionError("bind must not be called")
            def close(self):
                pass

        def fake_getaddrinfo(host, port, *args, **kwargs):
            calls["getaddrinfo"] += 1
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 443 if port else 0))]

        # VPN not verified (windows route not via VPN) -> no traffic.
        wraw = windows_raw()
        wraw["routes4"]["value"] = [
            {"InterfaceIndex": 7, "DestinationPrefix": "0.0.0.0/0", "NextHop": SECRET_GATEWAY,
             "RouteMetric": 0, "InterfaceMetric": 50, "State": "Alive"},
        ]
        self.windows = [wraw]
        with patch.object(socket, "getaddrinfo", side_effect=fake_getaddrinfo), \
             patch.object(socket, "socket", FakeSocket):
            self.start_provider(self.make(liveness_probe=None,
                                          liveness_authorization=auth, max_wait_s=0.15))
            obs = self.provider("preflight")
            self.assertEqual(obs["internet"]["status"], "unknown")
            self.assertEqual(calls, {"getaddrinfo": 0, "connect": 0, "bind": 0})
            self.provider.close()
            self.provider = None
            self.windows = [windows_raw()]
            self.start_provider(self.make(liveness_probe=None,
                                          liveness_authorization=auth, max_wait_s=0.15))
            obs = self.provider("preflight")
        self.assertEqual(obs["internet"]["status"], "passed")
        self.assertGreaterEqual(calls["getaddrinfo"], 1)
        self.assertEqual(calls["bind"], 0)
        self.assertEqual(failing(dw._evaluate_preflight(obs, "lease-test-1", 0)), [])
        self.assertNotIn(SECRET_APPROVAL, json.dumps(obs))
        self.assertNotIn(SECRET_APPROVAL, json.dumps(self.provider.report()))

    def test_windows_route_probes_derivation(self):
        raw = windows_raw()
        raw.pop("routes4")
        raw.pop("routes6")
        raw["route_probes"] = {
            "v4_low": {"status": "valid", "if_index": 9, "source": "10.8.0.2", "vpn": True, "wlan": False},
            "v4_high": {"status": "valid", "if_index": 9, "source": "10.8.0.2", "vpn": True, "wlan": False},
            "v6_low": {"status": "absent"},
            "v6_high": {"status": "absent"},
        }
        self.windows = [raw]
        provider = self.start()
        obs = provider("preflight")
        self.assertEqual(obs["routes"]["status"], "observed")
        self.assertEqual(obs["vpn"]["status"], "observed")
        self.assertTrue(obs["vpn"]["default_route_via_vpn"])
        self.assertEqual(failing(dw._evaluate_preflight(obs, "lease-test-1", 0)), [])
        # Non-VPN route probe fails closed.
        provider.close()
        self.provider = None
        raw2 = windows_raw()
        raw2.pop("routes4")
        raw2.pop("routes6")
        raw2["route_probes"] = {
            "v4_low": {"status": "valid", "if_index": 7, "source": SECRET_IP, "vpn": False, "wlan": True},
            "v4_high": {"status": "valid", "if_index": 7, "source": SECRET_IP, "vpn": False, "wlan": True},
            "v6_low": {"status": "absent"},
            "v6_high": {"status": "absent"},
        }
        self.windows = [raw2]
        provider = self.start()
        obs = provider("preflight")
        self.assertEqual(obs["vpn"]["status"], "observed")
        self.assertFalse(obs["vpn"]["default_route_via_vpn"])
        self.assertTrue(any(c["reason"] == "vpn_default_route_not_preserved"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))

    def test_redaction_observation_and_report(self):
        provider = self.start()
        observations = [provider("preflight"), provider("during"), provider("restoration")]
        blob = json.dumps(observations) + json.dumps(provider.report())
        for secret in (SECRET_SSID, SECRET_BSSID, SECRET_IP, SECRET_PEER, SECRET_GATEWAY,
                       SECRET_VPN_GATEWAY, SECRET_VPN_NAME, SECRET_WLAN_NAME, SECRET_SERIAL,
                       SECRET_APPROVAL, "secret residual", "SECRETPATH"):
            self.assertNotIn(secret, blob)

    def test_callbacks_bounded_and_timeout_latches_without_secret_text(self):
        def slow(ctx):
            time.sleep(0.3)
            return {"status": "observed", "policy": "established", "target_uid_verified": True}

        provider = self.start_provider(self.make(android_vpn_policy_observer=slow,
                                                 callback_timeout_s=0.05, max_wait_s=0.2))
        obs = provider("preflight")
        self.assertEqual(obs["vpn"]["android_app_policy"], "unknown")
        report = provider.report()
        self.assertIn("timeout", json.dumps(report))

    def test_authorization_provider_used_and_restoration_omits_it(self):
        self.start(authorization_id=None,
                   authorization_provider=lambda: "lease-from-provider")
        pre = self.provider("preflight")
        self.assertEqual(pre["authorization_id"], "lease-from-provider")
        rest = self.provider("restoration")
        self.assertNotIn("authorization_id", rest)

    def test_close_is_bounded_idempotent_and_closed_call_fails(self):
        provider = self.start()
        provider("preflight")
        provider.close()
        provider.close()
        self.assertTrue(provider.closed)
        thread = provider._sampler_thread
        self.assertIsNotNone(thread)
        self.assertFalse(thread.is_alive())
        with self.assertRaises(RuntimeError):
            provider("during")


class PhysicalRunRegressionTests(ProviderFixtureBase):
    def test_lab_intersects_controls_for_thirty_seconds_and_never_replaces(self):
        provider = self.make(tcp_warmup_s=30.0)
        self.provider = provider
        def read(*names):
            return {"tcp": {"status": "ok", "sessions": list(names)}}
        for moment in (0, 2, 27):
            self.clock.advance(moment)
            result = provider._update_tcp_controls(read("a", "short"), read("w"))
            self.assertEqual(result["status"], "unknown")
        self.clock.advance(1)
        result = provider._update_tcp_controls(read("a"), read("w", "new"))
        self.assertEqual(result["by_platform"], {"android": ["a"], "windows": ["w"]})
        result = provider._update_tcp_controls(read("a"), read("new"))
        self.assertEqual(result["reason"], "tcp_control_lost")

    def test_two_second_warmup_enforced_before_tcp_freeze(self):
        provider = self.make()
        self.provider = provider
        provider.start()
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            report = provider.report()
            if report["tcp_controls"].get("samples", 0) >= 3:
                break
            time.sleep(0.01)
        report = provider.report()
        self.assertEqual(report["tcp_controls"]["status"], "warming")
        self.assertGreaterEqual(report["tcp_controls"]["samples"], 3)
        self.assertFalse(provider.wait_ready(0.05))
        self.clock.advance(2.0)
        self.assertTrue(provider.wait_ready(1.0), provider.report())
        report = provider.report()
        self.assertEqual(report["tcp_controls"]["status"], "frozen")
        self.assertGreaterEqual(report["warmup_elapsed_ms"], 2000)
        obs = provider("preflight")
        self.assertEqual(failing(dw._evaluate_preflight(obs, "lease-test-1", 0)), [])

    def test_one_received_frame_cannot_back_two_observations(self):
        marker = "00112233445566778899aabbccddeeff"
        parser = dpl._AndroidStreamParser(marker)
        self.assertIsNone(parser.feed("@@B " + marker + " 100.000"))
        for name in dpl.ANDROID_SCRIPT_SECTIONS:
            self.assertIsNone(parser.feed("@@S " + name + "@@"))
            self.assertIsNone(parser.feed(name + " output"))
        frame = parser.feed("@@E " + marker + " 100.040")
        self.assertIsNotNone(frame)
        self.assertIsNone(frame["timing_reason"])
        self.assertEqual(frame["elapsed_ms"], 40)

        class FakeSource:
            def __init__(self, frames):
                self.frames = list(frames)
            def get_next(self, *, after_seq, timeout_s):
                if self.frames:
                    item = self.frames.pop(0)
                    if int(item["seq"]) > int(after_seq):
                        return copy.deepcopy(item), None
                return None, "sample_timeout"
            def close(self):
                pass
            def report(self):
                return {"mode": "fake_source", "closed": False}

        provider = dpl.PreservationLiveProvider(
            android_reader=None,
            windows_reader=lambda: windows_raw(),
            android_vpn_policy_observer=vpn_policy_ok,
            liveness_probe=liveness_ok,
            restoration_observer=restoration_ok,
            authorization_id="lease-test-1",
            clock=self.clock.monotonic,
            android_read_timeout_s=0.02,
            sample_interval_s=0.0,
        )
        self.provider = provider
        provider._android_source = FakeSource([{
            "seq": 1, "raw": android_raw(), "device_start_s": 100.000,
            "device_end_s": 100.040, "elapsed_ms": 40, "host_received_at": self.clock.now,
        }])
        provider._run_cycle()
        self.assertEqual(provider.report()["snapshot_generation"], 1)
        self.assertEqual(provider.report()["frames_consumed"], 1)
        provider._run_cycle()
        report = provider.report()
        self.assertEqual(report["snapshot_generation"], 1)
        self.assertEqual(report["frames_consumed"], 1)
        self.assertEqual(report["last_unavailable_reason"], "android_frame_timeout")

    def test_age_uses_initial_collection_start_with_device_uptime_calibration(self):
        class OneFrameSource:
            def __init__(self, frame):
                self.frame = frame
                self.calls = 0
            def get_next(self, *, after_seq, timeout_s):
                self.calls += 1
                if self.frame is not None and int(self.frame["seq"]) > int(after_seq):
                    item = self.frame
                    self.frame = None
                    return copy.deepcopy(item), None
                return None, "sample_timeout"
            def close(self):
                pass
            def report(self):
                return {"mode": "fake_source", "closed": False}

        clock = FakeClock(50.05)
        provider = dpl.PreservationLiveProvider(
            android_reader=None,
            windows_reader=lambda: windows_raw(),
            clock=clock.monotonic,
            android_read_timeout_s=0.02,
        )
        self.provider = provider
        # Device frame: start 100.000, end 100.050 (50 ms collection); host
        # receives the end marker at 50.050.  Calibrated offset = -50.000.
        provider._android_source = OneFrameSource({
            "seq": 1, "raw": android_raw(), "device_start_s": 100.000,
            "device_end_s": 100.050, "elapsed_ms": 50, "host_received_at": 50.050,
        })
        raw, start_ts, reason, meta = provider._read_android()
        self.assertIsNone(reason)
        self.assertIsNotNone(raw)
        self.assertEqual(meta["timing_source"], "device_uptime_calibrated")
        self.assertEqual(meta["collection_ms"], 50)
        # Effective start = 100.000 + (-50.000) - 0.020 allowances = 49.980.
        self.assertAlmostEqual(start_ts, 49.980, places=6)
        age_ms = (clock.now - start_ts) * 1000.0
        self.assertGreaterEqual(age_ms, 70.0)
        self.assertLess(age_ms, 70.1)
        # A second read with no new frame returns unavailable; frame not reused.
        raw2, start2, reason2, meta2 = provider._read_android()
        self.assertIsNone(raw2)
        self.assertIsNone(start2)
        self.assertIsNone(meta2)
        self.assertEqual(reason2, "android_frame_timeout")

    def test_slow_injected_collection_fails_closed_and_reports_unavailable(self):
        def slow_reader():
            time.sleep(0.12)
            return android_raw()

        provider = self.make(android_reader=slow_reader, max_wait_s=0.15)
        self.provider = provider
        provider.start()
        obs = provider("preflight")
        self.assertFalse(obs["fresh"])
        self.assertEqual(obs["sources"]["provider_reason"], "android_collection_too_slow")
        report = provider.report()
        self.assertEqual(report["last_unavailable_reason"], "android_collection_too_slow")
        self.assertEqual(report["collection_bound_ms"], 100)
        self.assertIsNone(report["last_android_frame"])

    def test_windows_wlan_connected_alone_is_not_validated_internet(self):
        wraw = windows_raw()
        wraw["wlan"] = {"status": "ok", "connected": True, "bssid": SECRET_BSSID,
                        "channel": 36, "band": "5ghz"}
        self.windows = [wraw]
        provider = self.start()
        obs = provider("preflight")
        self.assertIsNone(obs["wifi_validation"]["windows"])
        self.assertEqual(obs["wifi_validation"]["status"], "unknown")
        self.assertEqual(obs["routes"]["status"], "unknown")
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertEqual(obs["sources"]["windows"]["wifi_validation"]["reason"],
                         "wifi_validation_unavailable")
        self.assertTrue(any(c["reason"] == "routes_unknown"
                            for c in dw._evaluate_preflight(obs, "lease-test-1", 0)))


class OfflineSourceContractTests(unittest.TestCase):
    def test_android_script_and_args_are_read_only_usb_and_timed(self):
        marker = "0123456789abcdef0123456789abcdef"
        script = dpl.android_preservation_script(marker, 50)
        self.assertIn("while true; do", script)
        for forbidden in ("run-as", "am start", "svc wifi", "settings put", " > ", "rm ", "kill ", "reboot"):
            self.assertNotIn(forbidden, script)
        for section in dpl.ANDROID_SCRIPT_SECTIONS:
            self.assertIn("@@S " + section + "@@", script)
        self.assertIn("cat /proc/net/dev", script)
        self.assertGreaterEqual(script.count("cat /proc/net/dev"), 2)
        self.assertGreaterEqual(script.count("/proc/uptime"), 2)
        self.assertIn("@@B " + marker + " %s", script)
        self.assertIn("@@E " + marker + " %s", script)
        args = dpl.android_preservation_args(adb_path="adb", serial=SECRET_SERIAL, marker=marker, interval_ms=50)
        self.assertEqual(args[:4], ["adb", "-d", "-s", SECRET_SERIAL])
        self.assertIn("shell", args)
        self.assertIn("sh", args)
        for bad in ("emulator-5554", "192.168.1.2:5555", "-s"):
            with self.assertRaises(dpl.PreservationConfigError):
                dpl.android_preservation_args(serial=bad)

    def test_android_stream_parser_timing_bounds(self):
        marker = "fedcba9876543210fedcba9876543210"
        parser = dpl._AndroidStreamParser(marker)

        def feed_frame(start, end):
            self.assertIsNone(parser.feed("noise before sample"))
            self.assertIsNone(parser.feed("@@B " + marker + " " + start))
            for name in dpl.ANDROID_SCRIPT_SECTIONS:
                self.assertIsNone(parser.feed("@@S " + name + "@@"))
                self.assertIsNone(parser.feed(name + " output line"))
            return parser.feed("@@E " + marker + " " + end)

        frame = feed_frame("100.000", "100.050")
        self.assertIsNotNone(frame)
        self.assertIsNone(frame["timing_reason"])
        self.assertEqual(frame["elapsed_ms"], 50)
        self.assertEqual(set(frame["raw"]), set(dpl.ANDROID_SCRIPT_SECTIONS))
        self.assertEqual(frame["raw"]["connectivity"], "connectivity output line\n")

        slow = feed_frame("100.000", "100.150")
        self.assertEqual(slow["timing_reason"], "collection_too_slow")
        self.assertEqual(slow["elapsed_ms"], 150)

        missing = parser.feed("@@E " + marker + " 100.200")
        self.assertIsNone(missing)
        self.assertIsNone(parser.feed("@@B " + marker + " 100.000"))
        for name in dpl.ANDROID_SCRIPT_SECTIONS:
            parser.feed("@@S " + name + "@@")
            parser.feed("x")
        no_time = parser.feed("@@E " + marker)
        self.assertEqual(no_time["timing_reason"], "collection_timing_missing")

    def _source_with_lines(self, lines):
        class FakeStdout:
            def __init__(self, items, release):
                self.lines = list(items)
                self.release = release
            def readline(self):
                if self.lines:
                    return self.lines.pop(0)
                self.release.wait(2.0)
                return ""
            def close(self):
                pass

        class FakeProcess:
            def __init__(self, items, release):
                self.stdout = FakeStdout(items, release)
                self.terminated = False
                self.killed = False
                self.waited = []
                self.stdin = None
            def terminate(self):
                self.terminated = True
                self.release.set()
            def wait(self, timeout=None):
                self.waited.append(timeout)
                return 0
            def kill(self):
                self.killed = True

        holder = {}
        release = threading.Event()

        def factory(args, **kwargs):
            script = args[-1]
            import re as _re
            m = _re.search(r"@@B ([0-9a-f]{32}) ", script)
            marker = m.group(1)
            holder["marker"] = marker
            items = []
            for template in lines:
                items.append(template.replace("{M}", marker))
            proc = FakeProcess(items, release)
            holder["process"] = proc
            return proc

        source = dpl.PersistentAndroidSource(adb_path="adb", serial=SECRET_SERIAL, popen_factory=factory)
        return source, holder

    @staticmethod
    def _frame_lines(marker, start, end, value="fixture"):
        out = ["@@B " + marker + " " + start + "\r\n"]
        for name in dpl.ANDROID_SCRIPT_SECTIONS:
            out.append("@@S " + name + "@@\r\n")
            out.append(name + " " + value + "\r\n")
        out.append("@@E " + marker + " " + end + "\r\n")
        return out

    def test_persistent_android_source_distinct_frames_and_bounded_close(self):
        source, holder = self._source_with_lines([])
        # Build lines lazily once marker is known by monkeypatching factory result.
        original_factory = source._popen_factory

        def factory(args, **kwargs):
            import re as _re
            m = _re.search(r"@@B ([0-9a-f]{32}) ", args[-1])
            marker = m.group(1)
            proc = original_factory(args, **kwargs)
            # Replace queued stdout lines with one timed frame.
            proc.stdout.lines = self._frame_lines(marker, "100.000", "100.050")
            return proc

        source._popen_factory = factory
        source.start()
        try:
            frame, reason = source.get_next(after_seq=0, timeout_s=1.0)
            self.assertIsNone(reason)
            self.assertIsNotNone(frame)
            self.assertEqual(frame["seq"], 1)
            self.assertEqual(frame["elapsed_ms"], 50)
            self.assertEqual(frame["device_start_s"], 100.000)
            self.assertEqual(frame["device_end_s"], 100.050)
            self.assertEqual(set(frame["raw"]), set(dpl.ANDROID_SCRIPT_SECTIONS))
            # Same frame cannot be returned again, even with the old after_seq.
            again, reason2 = source.get_next(after_seq=0, timeout_s=0.05)
            self.assertIsNone(again)
            self.assertEqual(reason2, "sample_timeout")
            report = source.report()
            self.assertEqual(report["frames_received"], 1)
            self.assertEqual(report["frames_accepted"], 1)
            self.assertEqual(report["frames_rejected"], 0)
            self.assertEqual(report["max_collection_ms"], 100)
            self.assertNotIn(SECRET_SERIAL, json.dumps(report))
        finally:
            source.close()
            source.close()
        self.assertTrue(holder["process"].terminated)
        self.assertIsNotNone(holder["process"].waited)
        self.assertTrue(source.report()["closed"])

    def test_persistent_android_source_rejects_slow_frame(self):
        source, holder = self._source_with_lines([])
        original_factory = source._popen_factory

        def factory(args, **kwargs):
            import re as _re
            m = _re.search(r"@@B ([0-9a-f]{32}) ", args[-1])
            marker = m.group(1)
            proc = original_factory(args, **kwargs)
            proc.stdout.lines = self._frame_lines(marker, "100.000", "100.150")
            holder["process"] = proc
            return proc

        source._popen_factory = factory
        source.start()
        try:
            frame, reason = source.get_next(after_seq=0, timeout_s=1.0)
            self.assertIsNone(frame)
            self.assertEqual(reason, "collection_too_slow")
            report = source.report()
            self.assertEqual(report["frames_received"], 1)
            self.assertEqual(report["frames_accepted"], 0)
            self.assertEqual(report["frames_rejected"], 1)
            self.assertEqual(report["last_rejection"], "collection_too_slow")
            self.assertEqual(report["last_collection_ms"], 150)
            # Rejection is consumed once; no late accepted frame appears.
            again, reason2 = source.get_next(after_seq=0, timeout_s=0.05)
            self.assertIsNone(again)
            self.assertEqual(reason2, "sample_timeout")
        finally:
            source.close()
            source.close()
        self.assertTrue(holder["process"].terminated)
        self.assertIsNotNone(holder["process"].waited)


class CrossCycleLivenessGateTests(ProviderFixtureBase):
    """Deterministic real-provider cross-cycle tests with fake clock/network."""

    def setUp(self):
        super().setUp()
        self.wall = FakeClock(7000.0)
        self.tempdir = tempfile.TemporaryDirectory(prefix="cross-cycle-probe-")
        self.addCleanup(self.tempdir.cleanup)
        self.network_calls = {"resolver": 0, "socket": 0, "connect": 0}

        def resolver(host, port, *args, **kwargs):
            self.network_calls["resolver"] += 1
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", port))]

        def socket_factory(*args, **kwargs):
            self.network_calls["socket"] += 1
            calls = self.network_calls

            class FakeSocket:
                def settimeout(self, value):
                    pass

                def connect_ex(self, sockaddr):
                    calls["connect"] += 1
                    return 0

                def close(self):
                    pass

            return FakeSocket()

        self._resolver = resolver
        self._socket_factory = socket_factory
        self._net_patches = [
            patch.object(socket, "getaddrinfo", side_effect=AssertionError("real DNS forbidden")),
            patch.object(socket, "socket", side_effect=AssertionError("real socket forbidden")),
        ]
        for patcher in self._net_patches:
            patcher.start()
        self.addCleanup(lambda: [p.stop() for p in reversed(self._net_patches)])

    def _advance(self, seconds):
        self.clock.advance(seconds)
        self.wall.advance(seconds)

    def _make_gated(self, fast_monitor=None):
        holder = {"provider": None}
        manager = SimpleNamespace(
            started=True, closed=False, failure_reason=None, healthy=True, ready=True
        )
        gate = dlr.GatedLivenessProbe(
            None, lambda: dlr.live_passive_readiness_ok(manager, holder["provider"])
        )
        probe = dbp.AuthorizedBoundedProbe(
            dbp.ProbeAuthorization(
                approval_reference="cross-cycle-approval", operator_approved=True
            ),
            state_dir=self.tempdir.name,
            callback_timeout_s=0.15,
            clock=self.clock.monotonic,
            wall_clock=self.wall.monotonic,
            platform="win32",
            resolver=self._resolver,
            socket_factory=self._socket_factory,
        )
        kwargs = dict(
            liveness_probe=gate,
            liveness_authorization=None,
            clock=self.clock.monotonic,
            max_age_ms=450,
            tcp_warmup_s=2.0,
            tcp_warmup_samples=3,
            sample_interval_s=0.01,
        )
        if fast_monitor is not None:
            kwargs["fast_monitor"] = fast_monitor
        provider = self.make(**kwargs)
        self.provider = provider
        holder["provider"] = provider
        # Manual deterministic sampler cycles: mark started without a background thread.
        provider._started = True
        gate.arm(probe)
        return provider, probe, gate, manager

    def _prime(self, provider, probe, gate):
        # t=100, t=101: TCP warming; no liveness callback or probe debit.
        provider._run_cycle()
        self.assertEqual(probe.usage()["checks"], 0)
        self._advance(1.0)
        provider._run_cycle()
        self.assertEqual(probe.usage()["checks"], 0)
        # t=102: current TCP freezes; previous snapshot's passive readiness was
        # false (TCP warming), so the live gate blocks once without a debit.
        self._advance(1.0)
        provider._run_cycle()
        self.assertEqual(probe.usage()["checks"], 0)
        self.assertEqual(gate.blocked_calls, 1)
        report = provider.report()
        self.assertEqual(report["tcp_controls"]["status"], "frozen")
        self.assertTrue(report["prior_snapshot_passive_fresh"])
        self.assertEqual(provider._snapshot["fields"]["internet"]["status"], "unknown")
        # Next cycle: previous passive snapshot is ready -> real probe check #1.
        provider._run_cycle()
        usage = probe.usage()
        self.assertEqual((usage["checks"], usage["reused"], usage["passed"]), (1, 0, 1))
        self.assertEqual(gate.blocked_calls, 1)
        report = provider.report()
        self.assertTrue(report["snapshot_fresh"])
        self.assertTrue(report["prior_snapshot_passive_fresh"])
        self.assertEqual(provider._snapshot["fields"]["internet"]["status"], "passed")

    def test_cached_probe_452ms_previous_age_keeps_full_age_but_live_gate_uses_passive(self):
        provider, probe, gate, _ = self._make_gated()
        self.assertFalse(provider.report()["prior_snapshot_passive_fresh"])
        self._prime(provider, probe, gate)

        # t=102.22: cached observation is 220 ms old and reused without a debit.
        self._advance(0.22)
        provider._run_cycle()
        usage = probe.usage()
        self.assertEqual((usage["checks"], usage["reused"], usage["passed"]), (1, 1, 1))
        report = provider.report()
        self.assertEqual(report["snapshot_age_ms"], 220)
        self.assertTrue(report["snapshot_fresh"])
        self.assertTrue(report["prior_snapshot_passive_fresh"])
        snap = provider._snapshot
        self.assertAlmostEqual(snap["oldest_at"], 102.0, places=6)
        self.assertAlmostEqual(snap["passive_oldest_at"], 102.22, places=6)
        self.assertEqual(snap["fields"]["internet"]["status"], "passed")

        # t=102.452: cached probe timestamp makes FULL age 452 ms (>450 ms),
        # unchanged stale for qualification/watchdog, while passive evidence is 232 ms old.
        self._advance(0.232)
        report = provider.report()
        self.assertEqual(report["snapshot_age_ms"], 452)
        self.assertIs(report["snapshot_fresh"], False)
        self.assertIs(provider._snapshot_fresh(snap), False)
        self.assertAlmostEqual(snap["oldest_at"], 102.0, places=6)
        self.assertAlmostEqual(snap["passive_oldest_at"], 102.22, places=6)
        self.assertIs(report["prior_snapshot_passive_fresh"], True)
        # Full snapshot remains invalid for qualification/watchdog freshness.
        self.assertGreater(report["snapshot_age_ms"], provider._max_age_ms)

        # Live in-cycle gate allows the next real probe check; cached timestamp
        # is not reused or re-dated.
        provider._run_cycle()
        usage = probe.usage()
        self.assertEqual(usage["checks"], 2)
        self.assertEqual(usage["reused"], 1)
        self.assertEqual(usage["passed"], 2)
        self.assertEqual(usage["rate_limited"], 0)
        self.assertEqual(gate.blocked_calls, 1)
        self.assertEqual(gate.forwarded_calls, 3)
        self.assertEqual(self.network_calls["resolver"], 2)
        self.assertEqual(self.network_calls["connect"], 2)
        report = provider.report()
        self.assertEqual(report["snapshot_generation"], 6)
        self.assertEqual(report["snapshot_age_ms"], 0)
        self.assertTrue(report["snapshot_fresh"])
        self.assertTrue(report["prior_snapshot_passive_fresh"])
        snap = provider._snapshot
        self.assertAlmostEqual(snap["oldest_at"], 102.452, places=6)
        self.assertAlmostEqual(snap["passive_oldest_at"], 102.452, places=6)
        self.assertEqual(snap["fields"]["internet"]["status"], "passed")

    def test_stale_previous_passive_sources_block_live_gate_without_liveness_debit(self):
        provider, probe, gate, _ = self._make_gated()
        self._prime(provider, probe, gate)
        self._advance(0.22)
        provider._run_cycle()
        self.assertEqual((probe.usage()["checks"], probe.usage()["reused"]), (1, 1))

        # t=102.671: previous passive oldest (102.22) is 451 ms old (>450 ms).
        self._advance(0.451)
        report = provider.report()
        self.assertEqual(report["snapshot_age_ms"], 671)
        self.assertIs(report["snapshot_fresh"], False)
        self.assertIs(report["prior_snapshot_passive_fresh"], False)
        provider._run_cycle()
        usage = probe.usage()
        self.assertEqual((usage["checks"], usage["reused"]), (1, 1))
        self.assertEqual(gate.blocked_calls, 2)
        self.assertEqual(gate.forwarded_calls, 2)
        snap = provider._snapshot
        self.assertEqual(snap["fields"]["internet"]["status"], "unknown")
        self.assertEqual(dw._eval_internet(snap["fields"]["internet"]), "internet_unknown")
        self.assertEqual(report["prior_snapshot_passive_fresh"], False)

    def test_liveness_slot_deadline_is_independent_and_reports_probe_failure(self):
        provider = self.make(liveness_timeout_s=.270, callback_timeout_s=.200,
                             liveness_probe=lambda _: dict(status="unknown", dns="unknown",
                                                           external_tcp="unknown", reason="callback_deadline"))
        self.provider = provider
        self.assertEqual(provider._liveness_slot.timeout_s, .270)
        self.assertEqual(provider._vpn_policy_slot.timeout_s, .200)
        result, source = provider._evaluate_liveness("during", [], preconditions_ok=True)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(source["reason"], "callback_deadline")

    def test_liveness_invocation_revalidates_original_passive_timestamps_and_conditions(self):
        calls = []

        def callback(context):
            calls.append(context)
            return liveness_ok(context)

        provider = self.make(
            liveness_probe=callback,
            clock=self.clock.monotonic,
            max_age_ms=450,
        )
        self.provider = provider
        now = self.clock.now

        def invoke(*, age=0.0, future=False, preconditions_ok=True, tcp_ok=True,
                   mismatch_oldest=False):
            if future:
                stamps = (now + 0.0004, now)
            elif age == 0.0:
                stamps = (now,)
            else:
                stamps = (now - age, now - 0.1)
            oldest = min(stamps)
            if mismatch_oldest:
                oldest = now
            result, _ = provider._evaluate_liveness(
                "during", [], preconditions_ok=preconditions_ok,
                passive_timestamps=stamps, passive_oldest_at=oldest,
                current_tcp_ok=tcp_ok,
            )
            return result["status"]

        for kwargs in (
            {"age": 0.451},
            {"age": 0.4505},  # rounding up must not tolerate >450 ms
            {"future": True},  # negative sub-ms future age must reject
            {"age": 0.10, "preconditions_ok": False},
            {"age": 0.10, "tcp_ok": False},
            {"age": 0.10, "tcp_ok": None},
            {"age": 0.10, "mismatch_oldest": True},
        ):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(invoke(**kwargs), "unknown")
        self.assertEqual(calls, [])
        self.assertEqual(invoke(age=0.449), "passed")
        self.assertEqual(len(calls), 1)
        # Standalone/legacy calls without passive invocation arguments behave as before.
        self.assertEqual(
            provider._evaluate_liveness("during", [], preconditions_ok=True)[0]["status"],
            "passed",
        )
        self.assertEqual(
            provider._evaluate_liveness("during", [], preconditions_ok=False)[0]["status"],
            "unknown",
        )
        self.assertEqual(len(calls), 2)

    def test_current_wifi_vpn_and_tcp_controls_checked_before_liveness(self):
        provider, probe, gate, _ = self._make_gated()
        self._prime(provider, probe, gate)
        before = probe.usage()
        blocked, forwarded = gate.blocked_calls, gate.forwarded_calls

        # Non-VPN Windows default route: fail closed before callback/gate.
        raw = windows_raw()
        raw["routes4"]["value"] = [
            {"InterfaceIndex": 7, "DestinationPrefix": "0.0.0.0/0",
             "NextHop": SECRET_GATEWAY, "RouteMetric": 0, "InterfaceMetric": 50,
             "State": "Alive"},
        ]
        self.windows[0] = raw
        provider._run_cycle()
        self.assertEqual(probe.usage(), before)
        self.assertEqual(gate.blocked_calls, blocked)
        self.assertEqual(gate.forwarded_calls, forwarded)
        snap = provider._snapshot
        self.assertFalse(snap["fields"]["vpn"]["default_route_via_vpn"])
        self.assertEqual(snap["fields"]["internet"]["status"], "unknown")

        # The non-VPN cycle's passive snapshot is not ready, so restoring VPN
        # first requires one callback-free cycle to publish fresh ready passive
        # evidence; the following cycle may reuse the cached passed result.
        self.assertIs(snap["passive_ready"], False)
        self.assertIs(provider.report()["prior_snapshot_passive_fresh"], False)
        self.windows[0] = windows_raw()
        provider._run_cycle()
        self.assertEqual(probe.usage(), before)
        self.assertEqual(gate.blocked_calls, blocked + 1)
        self.assertEqual(provider._snapshot["fields"]["internet"]["status"], "unknown")
        self.assertIs(provider.report()["prior_snapshot_passive_fresh"], True)
        provider._run_cycle()
        self.assertEqual(probe.usage()["reused"], 1)
        self.assertEqual(provider._snapshot["fields"]["internet"]["status"], "passed")
        before = probe.usage()
        blocked, forwarded = gate.blocked_calls, gate.forwarded_calls
        self.windows[0]["tcp"]["value"] = self.windows[0]["tcp"]["value"][:1]
        provider._run_cycle()
        self.assertEqual(probe.usage(), before)
        self.assertEqual(gate.blocked_calls, blocked)
        self.assertEqual(gate.forwarded_calls, forwarded)
        snap = provider._snapshot
        self.assertEqual(snap["fields"]["tcp_sessions"]["status"], "unknown")
        self.assertEqual(snap["fields"]["tcp_sessions"]["reason"], "tcp_control_lost")
        self.assertEqual(snap["fields"]["internet"]["status"], "unknown")
        self.assertIs(provider.report()["prior_snapshot_passive_fresh"], False)

    def test_windows_activity_inactive_and_unknown_fail_provider_readiness(self):
        self.windows = [windows_active_raw()]
        provider = self.start(
            activity_observers={"android": lambda context: "active"}
        )
        self.assertTrue(provider.report()["snapshot_fresh"])
        self.assertIs(provider._snapshot["passive_ready"], True)
        self.assertEqual(provider._snapshot["fields"]["activity"]["windows"], "active")
        active_norm = dpl._normalize_windows_raw(
            windows_active_raw(), dpl.OpaqueRefs(),
            expected_windows_location="on",
        )
        self.assertEqual(active_norm["status"], "ok")
        self.assertEqual(active_norm["activity"],
                         {"status": "ok", "reason": None, "state": "active"})
        self.assertEqual(active_norm["sources"]["activity"],
                         {"status": "ok", "reason": None})

        inactive = windows_active_raw()
        inactive["activity"] = {
            "status": "ok", "reason": "worker_inactive", "state": "inactive",
        }
        norm = dpl._normalize_windows_raw(
            inactive, dpl.OpaqueRefs(), expected_windows_location="on",
        )
        self.assertEqual(norm["status"], "unknown")
        self.assertEqual(norm["reason"], "source_unknown")
        self.assertEqual(norm["activity"], {
            "status": "unknown", "reason": "worker_inactive", "state": "inactive",
        })
        self.assertEqual(norm["sources"]["activity"],
                         {"status": "unknown", "reason": "worker_inactive"})
        self.windows[0] = inactive
        provider._run_cycle()
        snap = provider._snapshot
        self.assertIs(snap["passive_ready"], False)
        self.assertIs(provider.report()["snapshot_fresh"], False)
        self.assertEqual(snap["fields"]["sources"]["windows"]["activity"],
                         {"status": "unknown", "reason": "worker_inactive"})
        self.assertEqual(snap["fields"]["activity"]["status"], "observed")
        self.assertEqual(snap["fields"]["activity"]["windows"], "inactive")
        self.assertEqual(dw._eval_activity(snap["fields"]["activity"]),
                         "worker_inactive:windows")

        unknown = windows_active_raw()
        unknown["activity"] = {
            "status": "unknown", "reason": "worker_unknown", "state": "unknown",
        }
        unorm = dpl._normalize_windows_raw(
            unknown, dpl.OpaqueRefs(), expected_windows_location="on",
        )
        self.assertEqual(unorm["status"], "unknown")
        self.assertEqual(unorm["activity"], {
            "status": "unknown", "reason": "worker_unknown", "state": "unknown",
        })
        self.assertEqual(unorm["sources"]["activity"],
                         {"status": "unknown", "reason": "worker_unknown"})
        self.windows[0] = unknown
        provider._run_cycle()
        snap = provider._snapshot
        self.assertIs(snap["passive_ready"], False)
        self.assertIs(provider.report()["snapshot_fresh"], False)
        self.assertEqual(snap["fields"]["sources"]["windows"]["activity"],
                         {"status": "unknown", "reason": "worker_unknown"})
        self.assertEqual(snap["fields"]["activity"]["status"], "unknown")
        self.assertEqual(dw._eval_activity(snap["fields"]["activity"]), "worker_unknown")

        # Legitimate active observation still recovers after a fresh cycle.
        self.windows[0] = windows_active_raw()
        provider._run_cycle()
        self.assertIs(provider._snapshot["passive_ready"], True)
        self.assertTrue(provider.report()["snapshot_fresh"])
        self.assertEqual(provider._snapshot["fields"]["activity"]["windows"], "active")

    def test_prior_passive_freshness_requires_preconditions_with_ok_raw_sources(self):
        provider, probe, gate, _ = self._make_gated()
        self._prime(provider, probe, gate)
        raw = windows_raw()
        raw["routes4"]["value"] = [
            {"InterfaceIndex": 7, "DestinationPrefix": "0.0.0.0/0",
             "NextHop": SECRET_GATEWAY, "RouteMetric": 0, "InterfaceMetric": 50,
             "State": "Alive"},
        ]
        self.windows[0] = raw
        provider._run_cycle()
        snap = provider._snapshot
        # Raw sources remain ok/ready and Wi-Fi validated; only the VPN/default
        # route precondition fails, which must still invalidate passive_ready.
        self.assertTrue(snap["monitoring_ready"])
        self.assertTrue(snap["fields"]["monitoring"]["android"]["ready"])
        self.assertTrue(snap["fields"]["monitoring"]["windows"]["ready"])
        self.assertTrue(snap["fields"]["wifi_validation"]["android"])
        self.assertTrue(snap["fields"]["wifi_validation"]["windows"])
        self.assertEqual(snap["fields"]["vpn"]["android_app_policy"], "established")
        self.assertIs(snap["fields"]["vpn"]["default_route_via_vpn"], False)
        self.assertIs(snap["passive_ready"], False)
        self.assertIs(provider.report()["prior_snapshot_passive_fresh"], False)

    def test_prior_passive_freshness_fails_closed_on_missing_expired_stale_or_unknown(self):
        provider, probe, gate, _ = self._make_gated()
        self.assertIs(provider.report()["prior_snapshot_passive_fresh"], False)
        self._prime(provider, probe, gate)
        snap = provider._snapshot
        self.assertTrue(provider._prior_snapshot_passive_fresh(snap))
        bad_cases = (
            None,
            {},
            {"passive_oldest_at": None, "passive_ready": True},
            {"passive_oldest_at": snap["passive_oldest_at"], "passive_ready": False},
            {"passive_oldest_at": float("nan"), "passive_ready": True},
            {"passive_oldest_at": self.clock.now + 0.001, "passive_ready": True},
            {"passive_oldest_at": self.clock.now + 0.0004, "passive_ready": True},
            {"passive_oldest_at": self.clock.now - 0.451, "passive_ready": True},
            {"passive_oldest_at": self.clock.now - 0.4505, "passive_ready": True},
            {"passive_oldest_at": "100.0", "passive_ready": True},
        )
        for bad in bad_cases:
            with self.subTest(snap=bad):
                self.assertIs(provider._prior_snapshot_passive_fresh(bad), False)
        self.assertIs(
            provider._prior_snapshot_passive_fresh(
                {"passive_oldest_at": self.clock.now - 0.449, "passive_ready": True}
            ),
            True,
        )

    def test_prior_passive_freshness_fails_closed_on_native_guard_fault(self):
        class Guard:
            def __init__(self, clock):
                self.clock = clock
                self.healthy = True
                self.failure_reason = None

            def current_sample(self):
                return (1, self.clock.now)

        guards = {"android": Guard(self.clock), "windows": Guard(self.clock)}
        fast = SimpleNamespace(guards=guards, failure_reason=None)
        provider, probe, gate, _ = self._make_gated(fast_monitor=fast)
        self._prime(provider, probe, gate)
        self.assertTrue(provider.report()["prior_snapshot_passive_fresh"])
        guards["windows"].healthy = False
        self.assertFalse(provider.report()["prior_snapshot_passive_fresh"])
        guards["windows"].healthy = True
        guards["windows"].failure_reason = "sample_timeout"
        self.assertFalse(provider.report()["prior_snapshot_passive_fresh"])
        guards["windows"].failure_reason = None
        fast.failure_reason = "windows:sample_timeout"
        self.assertFalse(provider.report()["prior_snapshot_passive_fresh"])

    def test_prior_passive_freshness_fails_closed_on_reader_failure(self):
        provider, probe, gate, _ = self._make_gated()
        self._prime(provider, probe, gate)
        self.assertTrue(provider.report()["prior_snapshot_passive_fresh"])
        before_generation = provider.report()["snapshot_generation"]
        self.android[0] = None
        provider._run_cycle()
        report = provider.report()
        self.assertEqual(report["snapshot_generation"], before_generation)
        self.assertFalse(report["prior_snapshot_passive_fresh"])
        self.assertEqual((probe.usage()["checks"], gate.forwarded_calls), (1, 1))


class WorkerActivityTests(unittest.TestCase):
    def test_native_windows_reader_verifies_worker_live_not_ui_visibility(self):
        reader = dpl.WindowsNativeReader(
            windows_foreground_pid=4242,
            windows_foreground_app_path=dpl.DEFAULT_WINDOWS_FOREGROUND_APP,
        )
        try:
            with patch("direct_lab_focus.windows_worker_active", return_value=True) as active:
                value = reader._read_activity()
                self.assertEqual(value, {"status": "ok", "state": "active"})
                active.assert_called_once()
                self.assertEqual(active.call_args.args, (4242,))
                self.assertIsInstance(
                    active.call_args.kwargs.get("tracker"), WindowsWorkerTracker
                )
                self.assertIs(active.call_args.kwargs.get("tracker"),
                              reader._worker_tracker)
            with patch("direct_lab_focus.windows_worker_active", return_value=False):
                value = reader._read_activity()
                self.assertEqual(value["status"], "ok")
                self.assertEqual(value["state"], "inactive")
                self.assertEqual(value["reason"], "worker_inactive")
            with patch("direct_lab_focus.windows_worker_active",
                       side_effect=RuntimeError("secret detail")):
                value = reader._read_activity()
                self.assertEqual(value["status"], "unknown")
                self.assertEqual(value["state"], "unknown")
                self.assertEqual(value["reason"], "worker_unknown")
                self.assertNotIn("secret", json.dumps(value))
            # Missing selection/PID is unknown worker evidence, never UI proof.
            reader_no_pid = dpl.WindowsNativeReader()
            value = reader_no_pid._read_activity()
            self.assertEqual(value["reason"], "worker_unknown")
            reader_no_pid.close()
        finally:
            reader.close()

    def test_native_windows_read_returns_activity_and_foreground_diagnostics(self):
        reader = dpl.WindowsNativeReader(
            windows_foreground_pid=4242,
            windows_foreground_app_path=dpl.DEFAULT_WINDOWS_FOREGROUND_APP,
        )
        try:
            with patch.object(reader, "_read_wlan", return_value={"status": "ok", "connected": False}), \
                    patch.object(reader, "_read_adapters", return_value=None), \
                    patch.object(reader, "_read_tcp", return_value={"status": "ok", "value": []}), \
                    patch.object(reader, "_read_activity",
                                 return_value={"status": "ok", "state": "active"}), \
                    patch.object(reader, "_read_foreground",
                                 return_value={"status": "ok", "state": "background"}), \
                    patch.object(dpl.lc, "_windows_location_probe",
                                 return_value={"status": "ok", "mode": "on"}):
                raw = reader.read()
            self.assertEqual(raw["activity"], {"status": "ok", "state": "active"})
            self.assertEqual(raw["foreground"], {"status": "ok", "state": "background"})
        finally:
            reader.close()


if __name__ == "__main__":
    unittest.main()
