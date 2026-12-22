#!/usr/bin/env python3
"""Offline tests for tools/direct_live_collector.py.

Run:
    python -B -m unittest tools/test_direct_live_collector.py -v

Every ADB/Windows observation, observer, liveness probe and restoration
observer in these tests is an in-memory fixture. No device, ADB process,
PowerShell process, network request, socket or real sleep is used, except one
offline watchdog integration test which uses a fake lease and real monotonic
timing for the in-process watchdog threads only.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import direct_live_collector as lc  # noqa: E402
import direct_watchdog as dw  # noqa: E402

SECRET_SERIAL = "SECRETSERIAL001"
SECRET_SSID = "SecretHomeNetwork"
SECRET_BSSID = "AA:BB:CC:DD:EE:FF"
SECRET_OTHER_BSSID = "AA:BB:CC:DD:EE:00"
SECRET_CLIENT_MAC = "02:11:22:33:44:55"
SECRET_IP = "192.168.77.88"
SECRET_GATEWAY = "192.168.77.1"
SECRET_VPN_GATEWAY = "10.8.0.1"
SECRET_DNS = "192.168.77.53"
SECRET_PEER = "93.184.216.34"
SECRET_OTHER_PEER = "93.184.216.35"
SECRET_ADAPTER_NAME = "Secret Wi-Fi Adapter"
SECRET_ADAPTER_DESC = "Secret Wi-Fi Desc"
SECRET_VPN_NAME = "Secret VPN Adapter"
SECRET_GUID = "{11111111-2222-3333-4444-555555555555}"
SECRET_VPN_GUID = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"
SECRET_ADB_PATH = r"C:\Secret Path\adb.exe"
SECRET_WINDOW_TITLE = "SecretWindowTitle"

NETDEV_HEADER = (
    "Inter-|   Receive                                                |  Transmit\n"
    " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed"
)


def netdev(rows: tuple[tuple[str, int, int], ...] | None = None) -> str:
    rows = rows or (("lo", 100, 100), ("wlan0", 9000, 8000), ("rmnet_data0", 1000, 500))
    lines = [NETDEV_HEADER]
    for name, rx, tx in rows:
        lines.append(f"{name}: {rx} 10 0 0 0 0 0 0 {tx} 5 0 0 0 0 0 0")
    return "\n".join(lines) + "\n"


def wifi_status() -> str:
    return (
        "Wifi is enabled\n"
        "Wifi scanning is only available when wifi is enabled\n"
        "==== Primary ClientModeManager instance ====\n"
        f'Wifi is connected to "{SECRET_SSID}"\n'
        f"WifiInfo: SSID: \"{SECRET_SSID}\", BSSID: {SECRET_BSSID}, MAC: {SECRET_CLIENT_MAC}, "
        f"IP: {SECRET_IP}, Security type: 2, Supplicant state: COMPLETED, Wi-Fi standard: 11be, "
        "RSSI: -55, Link speed: 816Mbps, Tx Link speed: 816Mbps, "
        "Max Supported Tx Link speed: 1200Mbps, Rx Link speed: 816Mbps, "
        "Frequency: 5180MHz, Net ID: 42, Metered hint: false, score: 60\n"
        "successfulTxPackets: 1000\nretriedTxPackets: 25\nlostTxPackets: 4\n"
    )


def conn_agent(
    nid: int,
    transports: str,
    caps: str,
    iface: str,
    *,
    underlying: str = "UnderlyingNetworks: Null",
    underlying_field: str = "",
    extra: str = "",
) -> str:
    return (
        f"  NetworkAgentInfo{{network{{{nid}}} handle{{{nid + 1000}}} ni{{NET CONNECTED}} "
        f"created=2026-12-20T00:00:00Z lp{{{{InterfaceName: {iface} "
        f"LinkAddresses: [{SECRET_IP}/24] DnsAddresses: [{SECRET_DNS}]}}}} "
        f"nc{{{{Transports: {transports} Capabilities: {caps} {underlying}}}}}"
        f"{underlying_field} {extra}}}\n"
    )


def connectivity_dump(*, default: str = "265", vpn_underlay: str = "declared", include_vpn: bool = True) -> str:
    wifi_caps = "NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED&FOREGROUND"
    vpn_caps = "INTERNET&NOT_RESTRICTED&TRUSTED&VALIDATED"
    if vpn_underlay == "declared":
        under = "UnderlyingNetworks: [262]"
        field = " underlying{[262]}"
    elif vpn_underlay == "empty":
        under = "UnderlyingNetworks: []"
        field = " underlying{[]}"
    else:
        under = "UnderlyingNetworks: Null"
        field = ""
    agents = [
        conn_agent(262, "WIFI", wifi_caps, "wlan0"),
        conn_agent(
            264,
            "CELLULAR",
            "INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED&FOREGROUND",
            "rmnet_data0",
        ),
    ]
    if include_vpn:
        agents.append(
            conn_agent(
                265, "VPN", vpn_caps, "tun0", underlying=under, underlying_field=field,
                extra=f"ni{{VPN CONNECTED extra: VPN:com.secret.vpn.SECRET_PACKAGE}} factorySerialNumber=9",
            )
        )
    return (
        f"Active default network: {default}\n\nCurrent Networks:\n"
        + "".join(agents)
        + "\nMetered Interfaces:\n  rmnet_data0\n"
    )


def package_dump(*, local: bool = True, nearby: bool = True) -> str:
    return (
        "Activity Resolver Table:\n  com.fastshare.app.directlab/.MainActivity\n"
        "Packages:\n"
        "  Package [com.fastshare.app.directlab] (a1b2c3):\n"
        "    userId=10234\n"
        "    codePath=/data/app/~~SECRETPATH==/com.fastshare.app-SECRETDIR==\n"
        "    runtime permissions:\n"
        f"      android.permission.ACCESS_LOCAL_NETWORK: granted={'true' if local else 'false'}, flags=[ USER_SET ]\n"
        f"      android.permission.NEARBY_WIFI_DEVICES: granted={'true' if nearby else 'false'}, flags=[ USER_SET ]\n"
        "      android.permission.POST_NOTIFICATIONS: granted=false, flags=[ USER_SET ]\n"
        "    install permissions:\n"
        "      android.permission.INTERNET: granted=true\n"
        "    User 0: ceDataInode=1234\n"
        "      runtime permissions:\n"
        "        android.permission.POST_NOTIFICATIONS: granted=false, flags=[ USER_SET ]\n"
    )


def window_dump(state: str = "foreground") -> str:
    if state == "foreground":
        focus = "Window{abc123 u0 com.fastshare.app.directlab/com.fastshare.app.MainActivity}"
        focused = "ActivityRecord{def456 u0 com.fastshare.app.directlab/.MainActivity t12}"
    elif state == "background":
        focus = "Window{abc123 u0 com.android.launcher3/.Launcher}"
        focused = "ActivityRecord{def456 u0 com.android.launcher3/.Launcher t12}"
    else:
        return "WINDOW MANAGER WINDOWS (dumpsys window windows)\n  no focus markers here\n"
    return (
        "WINDOW MANAGER WINDOWS (dumpsys window windows)\n"
        f"  {SECRET_WINDOW_TITLE}=secret\n"
        f"  mCurrentFocus={focus}\n"
        f"  mFocusedApp={focused}\n"
    )


def ip_routes(*, vpn: bool = True, network_default: bool = True) -> str:
    lines = [
        "default via 192.168.77.1 dev rmnet_data0 table 1003 proto static",
        "192.168.77.0/24 dev wlan0 table 1001 proto kernel scope link src 192.168.77.88",
    ]
    if network_default:
        lines.insert(0, f"default via {SECRET_GATEWAY} dev wlan0 table 1001 proto static")
    if vpn:
        lines.insert(1, f"default via {SECRET_VPN_GATEWAY} dev tun0 table 1002 proto static")
    return "\n".join(lines) + "\n"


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
    "   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 12347 1\n"
)

THERMAL = (
    "IsStatusOverride: false\n"
    "Thermal Status: 0\n"
    "Cached temperatures:\n"
    "        Temperature{mValue=31.5, mType=2, mName=BATTERY, mStatus=0}\n"
    "HAL Ready: true\n"
    "Current temperatures from HAL:\n"
    "        Temperature{mValue=38.25, mType=0, mName=SECRET_ZONE, mStatus=0}\n"
)

WINDOWS = {
    "adapters": {
        "status": "ok",
        "value": [
            {
                "Name": SECRET_ADAPTER_NAME,
                "InterfaceDescription": SECRET_ADAPTER_DESC,
                "Status": "Up",
                "ifIndex": 7,
                "InterfaceGuid": SECRET_GUID,
                "Virtual": False,
                "HardwareInterface": True,
                "MediaType": "Native 802.11",
                "PhysicalMediaType": "Native 802.11",
                "LinkSpeed": "866.7 Mbps",
                "Speed": 866_700_000,
                "ReceiveLinkSpeed": 866_700_000,
                "TransmitLinkSpeed": 780_000_000,
            },
            {
                "Name": SECRET_VPN_NAME,
                "InterfaceDescription": "Secret VPN Desc",
                "Status": "Up",
                "ifIndex": 9,
                "InterfaceGuid": SECRET_VPN_GUID,
                "Virtual": True,
                "HardwareInterface": False,
                "MediaType": "Unknown",
                "PhysicalMediaType": "Unknown",
                "LinkSpeed": "1 Gbps",
                "Speed": 1_000_000_000,
                "ReceiveLinkSpeed": 1_000_000_000,
                "TransmitLinkSpeed": 1_000_000_000,
            },
        ],
    },
    "routes4": {
        "status": "ok",
        "value": [
            {
                "InterfaceIndex": 7, "DestinationPrefix": "0.0.0.0/0",
                "NextHop": SECRET_GATEWAY, "RouteMetric": 0, "InterfaceMetric": 50,
                "Protocol": "NetMgmt", "State": "Alive",
            },
            {
                "InterfaceIndex": 9, "DestinationPrefix": "0.0.0.0/1",
                "NextHop": SECRET_VPN_GATEWAY, "RouteMetric": 0, "InterfaceMetric": 5,
                "Protocol": "NetMgmt", "State": "Alive",
            },
            {
                "InterfaceIndex": 9, "DestinationPrefix": "128.0.0.0/1",
                "NextHop": SECRET_VPN_GATEWAY, "RouteMetric": 0, "InterfaceMetric": 5,
                "Protocol": "NetMgmt", "State": "Alive",
            },
        ],
    },
    "routes6": {"status": "ok", "value": []},
    "tcp": {
        "status": "ok",
        "value": [
            {
                "LocalAddress": SECRET_IP, "LocalPort": 50000,
                "RemoteAddress": SECRET_PEER, "RemotePort": 443, "State": "Established",
            },
            {
                "LocalAddress": SECRET_IP, "LocalPort": 50001,
                "RemoteAddress": SECRET_OTHER_PEER, "RemotePort": 443, "State": "Established",
            },
            {
                "LocalAddress": SECRET_IP, "LocalPort": 50002,
                "RemoteAddress": SECRET_OTHER_PEER, "RemotePort": 80, "State": "TimeWait",
            },
        ],
    },
    "foreground": {"status": "ok", "state": "foreground"},
    "location": {"status": "ok", "mode": "off"},
}


def android_fixtures() -> dict[tuple[str, ...], Any]:
    return {
        lc.ANDROID_COMMANDS["connectivity"]: connectivity_dump(),
        lc.ANDROID_COMMANDS["wifi_status"]: wifi_status(),
        lc.ANDROID_COMMANDS["package"]: package_dump(),
        lc.ANDROID_COMMANDS["window"]: window_dump("foreground"),
        lc.ANDROID_COMMANDS["location"]: "0\n",
        lc.ANDROID_COMMANDS["routes"]: ip_routes(),
        lc.ANDROID_COMMANDS["thermal"]: THERMAL,
        lc.ANDROID_COMMANDS["tcp_ss"]: SS_DUMP,
        lc.ANDROID_COMMANDS["tcp4"]: PROC_TCP,
        lc.ANDROID_COMMANDS["tcp6"]: PROC_TCP,
        lc.ANDROID_COMMANDS["net_dev"]: netdev(),
    }


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = float(start)
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(round(float(seconds), 6))
        self.now += float(seconds)


class FakeAndroid:
    def __init__(self, fixtures: dict[tuple[str, ...], Any] | None = None, *, devices: str | None = None, clock: FakeClock | None = None):
        self.fixtures = dict(android_fixtures() if fixtures is None else fixtures)
        self.devices = devices if devices is not None else f"List of devices attached\r\n{SECRET_SERIAL}\tdevice\r\n"
        self.clock = clock
        self.calls: list[list[str]] = []

    def calls_for(self, remote: tuple[str, ...]) -> int:
        return sum(1 for call in self.calls if tuple(call[4:]) == remote)

    def __call__(self, argv: list[str], timeout: float) -> Any:
        self.calls.append(list(argv))
        if self.clock is not None:
            self.clock.advance(0.004)
        if len(argv) == 2 and argv[1] == "devices":
            return (0, self.devices, "")
        if len(argv) >= 5 and argv[1] == "-s" and argv[3] == "shell":
            remote = tuple(argv[4:])
        else:
            return (1, "", "SECRET unexpected argv")
        if remote not in self.fixtures:
            return (1, "", "SECRET unexpected command")
        value = self.fixtures[remote]
        if callable(value):
            value = value(remote, self.calls_for(remote))
        if isinstance(value, list):
            if not value:
                return (1, "", "SECRET empty queue")
            item = value.pop(0) if len(value) > 1 else value[0]
            return self._return_item(item)
        return self._return_item(value)

    @staticmethod
    def _return_item(item: Any) -> Any:
        if isinstance(item, BaseException):
            raise item
        if item is None:
            return None
        if isinstance(item, tuple):
            return item
        return (0, item, "")


def ap_observer(context: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": "observed",
        "ap_id": f"raw-ap-{SECRET_BSSID}-{context['platform']}",
        "channel": 100,
        "band": "5GHz",
        "association_age_s": 123.4567,
    }


def vpn_policy(context: dict[str, Any]) -> dict[str, Any]:
    return {"status": "observed", "policy": "established", "target_uid_verified": True}


def liveness(context: dict[str, Any]) -> dict[str, Any]:
    return {"status": "passed", "dns": "passed", "external_tcp": "passed"}


def restoration(context: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": "observed",
        "direct_residuals": {"android": [], "windows": []},
        "trial_pairings_present": [],
    }


def make_collector(
    *,
    fixtures: dict[tuple[str, ...], Any] | None = None,
    windows: dict[str, Any] | None = None,
    devices: str | None = None,
    clock: Any | None = None,
    adb: str = "adb",
    with_observers: bool = True,
    **overrides: Any,
) -> tuple[lc.LiveCollector, FakeAndroid, FakeClock]:
    uses_fake_clock = clock is None or isinstance(clock, FakeClock)
    fake_clock = clock if isinstance(clock, FakeClock) else FakeClock()
    android = FakeAndroid(fixtures, devices=devices, clock=fake_clock if uses_fake_clock else None)
    params: dict[str, Any] = dict(
        adb=adb,
        android_runner=android,
        windows_runner=lambda: copy.deepcopy(WINDOWS if windows is None else windows),
        ap_observers={"android": ap_observer, "windows": ap_observer} if with_observers else None,
        foreground_observers=None,
        android_vpn_policy_observer=vpn_policy if with_observers else None,
        liveness_probe=liveness if with_observers else None,
        restoration_observer=restoration if with_observers else None,
        clock=fake_clock.monotonic if uses_fake_clock else clock,
        sleep=fake_clock.sleep if uses_fake_clock else time.sleep,
        android_command_timeout_s=1.0,
        callback_timeout_s=0.5,
        windows_timeout_s=1.0,
        sample_timeout_s=5.0,
        mobile_resample_delay_s=0.05,
    )
    params.update(overrides)
    collector = lc.LiveCollector(**params)
    return collector, android, fake_clock


def checks_by_name(checks: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {item["check"]: item for item in checks}


class CollectorSchemaTests(unittest.TestCase):
    def test_preflight_schema_passes_watchdog_checks(self) -> None:
        collector, _, _ = make_collector(authorization_id="lease-test-1")
        obs = collector.collect("preflight")
        self.assertEqual(obs["schema"], lc.OBSERVATION_SCHEMA)
        self.assertTrue(obs["fresh"])
        self.assertLessEqual(obs["age_ms"], lc.MAX_OBSERVATION_AGE_MS)
        checks = checks_by_name(dw._evaluate_preflight(obs, "lease-test-1", 0))
        for name in (
            "observation_fresh", "monitoring", "authorization", "sta", "vpn",
            "routes", "tcp_sessions", "internet", "mobile", "thermal",
            "foreground", "android_permissions",
        ):
            self.assertEqual(checks[name]["status"], "pass", (name, checks[name]))
        self.assertEqual(obs["vpn"]["default_route_via_vpn"], True)
        self.assertEqual(obs["vpn"]["android_app_policy"], "established")
        self.assertEqual(obs["routes"]["windows"]["split_one_routes_used"], True)
        self.assertEqual(obs["routes"]["android"]["split_one_routes_used"], False)
        self.assertEqual(obs["mobile"]["samples"], 2)
        self.assertEqual(obs["mobile"]["status"], "observed")
        self.assertEqual(obs["tcp_sessions"]["status"], "observed")
        self.assertTrue(obs["tcp_sessions"]["persistent"])
        self.assertEqual(len(obs["tcp_sessions"]["sessions"]), 4)
        self.assertEqual(obs["foreground"], {"status": "observed", "android": "foreground", "windows": "foreground"})
        self.assertEqual(obs["android_permissions"]["local_network"], "granted")
        self.assertEqual(obs["android_permissions"]["nearby_wifi_devices"], "granted")
        self.assertTrue(obs["app_eligibility"]["eligible"])
        self.assertEqual(obs["link_speeds"]["status"], "observed")
        self.assertEqual(obs["link_speeds"]["android"]["link_speed_mbps"], 816.0)
        self.assertEqual(obs["link_speeds"]["android"]["rx_mbps"], 816.0)
        self.assertEqual(obs["link_speeds"]["windows"]["status"], "ok")
        self.assertEqual(obs["location"]["android"]["mode"], 0)
        self.assertEqual(obs["location"]["windows"]["mode"], "off")

    def test_authorization_only_from_supplied_supervisor_value(self) -> None:
        collector, _, _ = make_collector(authorization_id="lease-test-77")
        self.assertEqual(collector.collect("preflight")["authorization_id"], "lease-test-77")
        self.assertEqual(collector.collect("during")["authorization_id"], "lease-test-77")
        self.assertNotIn("authorization_id", collector.collect("restoration"))
        b0 = collector.observe("b0")
        self.assertNotIn("authorization_id", b0)
        self.assertNotIn("lease-test-77", json.dumps(b0))

        no_auth, _, _ = make_collector()
        obs = no_auth.collect("preflight")
        self.assertNotIn("authorization_id", obs)
        checks = checks_by_name(dw._evaluate_preflight(obs, "any-lease", 0))
        self.assertEqual(checks["authorization"]["reason"], "authorization_id_missing")

        provider_clock = FakeClock()

        def timed_provider() -> str:
            provider_clock.advance(0.02)
            return "lease-from-provider"

        provider, _, _ = make_collector(clock=provider_clock, authorization_provider=timed_provider)
        provider_obs = provider.collect("preflight")
        self.assertEqual(provider_obs["authorization_id"], "lease-from-provider")
        self.assertEqual(provider_obs["timing"]["callbacks_ms"], 20)
        provider_report = provider.run_b0(2, interval_s=0.1)
        self.assertGreaterEqual(provider_report["total_duration_ms"], 140)
        self.assertAlmostEqual(
            provider_report["total_duration_ms"],
            sum(o["duration_ms"] for o in provider_report["observations"]) + 100,
            delta=1,
        )
        # B0 never resolves or invokes the lease provider, so its samples have
        # zero authorization callback time and carry no authorization_id.
        self.assertEqual(
            [o["timing"]["callbacks_ms"] for o in provider_report["observations"]],
            [0, 0],
        )
        self.assertTrue(all("authorization_id" not in o for o in provider_report["observations"]))

        failing, _, _ = make_collector(authorization_provider=lambda: (_ for _ in ()).throw(RuntimeError("SECRET lease")))
        obs = failing.collect("preflight")
        self.assertNotIn("authorization_id", obs)
        self.assertNotIn("SECRET", json.dumps(obs))

    def test_direct_watchdog_accepts_collector_live_cycle(self) -> None:
        holder: dict[str, Any] = {}
        collector, _, _ = make_collector(
            authorization_id="lease-watchdog-offline-1",
            clock=time.monotonic,
            sleep=lambda _seconds: None,
            callback_timeout_s=1.0,
            sample_timeout_s=3.0,
        )

        class CollectAndFinish:
            def __init__(self) -> None:
                self.during_calls = 0

            def __call__(self, phase: str) -> dict[str, Any]:
                observation = collector.collect(phase)
                if phase == "during":
                    self.during_calls += 1
                    holder["watchdog"].finish()
                return observation

        lease = dw.issue_role_lease(
            role=dw.ROLE_ANDROID_GO,
            issuer="offline-test",
            approval_reference="offline-fixture-only",
            not_after=time.monotonic() + 30.0,
            clock=time.monotonic,
            lease_id="lease-watchdog-offline-1",
        )
        callback = CollectAndFinish()
        policy = dw.WatchdogPolicy(
            observation_ttl_s=3.0,
            poll_interval_s=0.02,
            preflight_timeout_s=3.0,
            session_limit_s=3.0,
            collector_timeout_s=2.0,
            cleanup_timeout_s=2.0,
            cleanup_step_timeout_s=1.0,
            restoration_timeout_s=3.0,
            max_thermal_level=0,
        )
        watchdog = dw.DirectWatchdog(
            role=dw.ROLE_ANDROID_GO,
            lease=lease,
            collect=callback,
            cleanup_steps=[dw.CleanupStep(name="offline:noop", kind="resource", callback=lambda: "released")],
            policy=policy,
        )
        holder["watchdog"] = watchdog
        self.assertTrue(watchdog.start())
        report = watchdog.wait(timeout=10.0)
        self.assertIsNotNone(report)
        self.assertEqual(report["state"], "completed")
        self.assertTrue(report["ok"])
        self.assertTrue(report["preflight"]["verified"], report["preflight"]["checks"])
        self.assertEqual(report["session"]["observations_accepted"], 1)
        self.assertTrue(report["cleanup"]["verified"])
        self.assertTrue(report["restoration"]["verified"], report["restoration"]["checks"])
        self.assertEqual(callback.during_calls, 1)
        self.assertFalse(report["stage_c_eligibility"]["eligible"])

    def test_explicit_unknowns_fail_closed_without_injected_evidence(self) -> None:
        collector, _, _ = make_collector(with_observers=False)
        pre = collector.collect("preflight")
        self.assertEqual(pre["sta"]["android"], {"status": "unknown", "ap_id": None, "channel": None, "band": None, "association_age_s": None})
        self.assertEqual(pre["sta"]["windows"]["status"], "unknown")
        self.assertEqual(pre["internet"], {"status": "unknown", "dns": "unknown", "external_tcp": "unknown"})
        self.assertEqual(pre["vpn"]["status"], "unknown")
        self.assertEqual(pre["vpn"]["android_app_policy"], "unknown")
        self.assertIsNone(pre["vpn"]["default_route_via_vpn"])
        # Passive local Android/Windows evidence is still observed, not fabricated.
        self.assertEqual(pre["routes"]["status"], "observed")
        self.assertEqual(pre["tcp_sessions"]["status"], "observed")
        self.assertEqual(pre["android_permissions"]["local_network"], "granted")
        checks = checks_by_name(dw._evaluate_preflight(pre, "lease-x", 0))
        self.assertEqual(checks["sta"]["reason"], "sta_unknown:android")
        self.assertEqual(checks["vpn"]["reason"], "vpn_unknown")
        self.assertEqual(checks["internet"]["reason"], "internet_unknown")
        self.assertEqual(checks["authorization"]["reason"], "authorization_id_missing")
        restoration_obs = collector.collect("restoration")
        self.assertIsNone(restoration_obs["direct_residuals"])
        self.assertIsNone(restoration_obs["trial_pairings_present"])
        rchecks = checks_by_name(dw._evaluate_restoration(restoration_obs, {
            "sta": {p: {"ap_id": "x", "channel": 1, "band": "5ghz"} for p in lc.PLATFORMS},
            "routes": {p: {"default_route_id": "r", "gateway_id": "g"} for p in lc.PLATFORMS},
            "tcp_sessions": {"id": "established"},
            "mobile_counter_bytes": 1,
        }, 0))
        self.assertEqual(rchecks["direct_residuals"]["reason"], "direct_residuals_unknown")
        self.assertEqual(rchecks["trial_pairings"]["reason"], "trial_pairings_unknown")

    def test_restoration_evidence_is_redacted_and_evaluated(self) -> None:
        def dirty_restoration(context: dict[str, Any]) -> dict[str, Any]:
            return {
                "status": "observed",
                "direct_residuals": {
                    "android": [f"secret-residual-{SECRET_BSSID}"],
                    "windows": [f"C:\\Users\\Secret\\{SECRET_SSID}"],
                },
                "trial_pairings_present": [f"paired-device-{SECRET_CLIENT_MAC}"],
            }

        collector, _, _ = make_collector(restoration_observer=dirty_restoration, authorization_id="lease-r")
        obs = collector.collect("restoration")
        text = json.dumps(obs)
        for secret in (SECRET_BSSID, SECRET_SSID, SECRET_CLIENT_MAC, "Secret\\"):
            self.assertNotIn(secret, text)
        self.assertEqual(len(obs["direct_residuals"]["android"]), 1)
        self.assertTrue(obs["direct_residuals"]["android"][0].startswith("res_"))
        self.assertTrue(obs["trial_pairings_present"][0].startswith("pair_"))
        self.assertEqual(obs["sources"]["callbacks"]["restoration"]["status"], "ok")
        # Nonempty residual/pairing lists must be rejected by the watchdog.
        baseline = {
            "sta": {p: {"ap_id": "x", "channel": 1, "band": "5ghz"} for p in lc.PLATFORMS},
            "routes": {p: {"default_route_id": "r", "gateway_id": "g"} for p in lc.PLATFORMS},
            "tcp_sessions": {"id": "established"},
            "mobile_counter_bytes": 1,
        }
        rchecks = checks_by_name(dw._evaluate_restoration(obs, baseline, 0))
        self.assertEqual(rchecks["direct_residuals"]["status"], "fail")
        self.assertEqual(rchecks["trial_pairings"]["status"], "fail")

    def test_restoration_observer_timeout_fails_closed(self) -> None:
        release = threading.Event()

        def stuck(context: dict[str, Any]) -> dict[str, Any]:
            release.wait(0.5)
            return restoration(context)

        try:
            collector, _, _ = make_collector(
                restoration_observer=stuck,
                clock=time.monotonic,
                sleep=lambda _seconds: None,
                callback_timeout_s=0.05,
            )
            started = time.monotonic()
            obs = collector.collect("restoration")
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertIsNone(obs["direct_residuals"])
            self.assertIsNone(obs["trial_pairings_present"])
            self.assertEqual(obs["sources"]["callbacks"]["restoration"]["reason"], "timeout")
        finally:
            release.set()


class RedactionAndCliTests(unittest.TestCase):
    SECRETS = (
        SECRET_SERIAL, SECRET_SSID, SECRET_BSSID, SECRET_CLIENT_MAC, SECRET_IP,
        SECRET_GATEWAY, SECRET_VPN_GATEWAY, SECRET_DNS, SECRET_PEER, SECRET_OTHER_PEER,
        SECRET_ADAPTER_NAME, SECRET_ADAPTER_DESC, SECRET_VPN_NAME, SECRET_GUID,
        SECRET_VPN_GUID, SECRET_WINDOW_TITLE, "SECRETPATH", "SECRET_PACKAGE", "SECRET_ZONE",
        "wlan0", "tun0", "rmnet_data0", "com.fastshare.app", "SECRET_ADB_PATH",
    )

    def test_redaction_fixture_never_leaks_raw_identifiers(self) -> None:
        collector, android, _ = make_collector(authorization_id="lease-secret-identifier")
        obs = collector.observe("b0")
        text = json.dumps(obs, ensure_ascii=True)
        for secret in self.SECRETS + ("lease-secret-identifier",):
            self.assertNotIn(secret, text)
        # Useful opaque refs are present and typed.
        self.assertTrue(obs["sta"]["android"]["ap_id"].startswith("ap_"))
        self.assertTrue(obs["routes"]["android"]["default_route_id"].startswith("rt_"))
        self.assertTrue(obs["routes"]["android"]["gateway_id"].startswith("gws_"))
        self.assertTrue(obs["routes"]["windows"]["default_route_id"].startswith("rt_"))
        self.assertTrue(obs["tcp_sessions"]["sessions"][0]["id"].startswith("tcp_"))
        self.assertTrue(all(item["interface_ref"].startswith("if_") for item in obs["interfaces"]["windows"]["items"]))
        # Every device command came from the fixed allowlist with an explicit serial.
        for call in android.calls:
            self.assertTrue(call[1] == "devices" or (call[1:4] == ["-s", SECRET_SERIAL, "shell"]), call)
            if call[1] == "-s":
                self.assertIn(tuple(call[4:]), lc.ALLOWED_REMOTE_COMMANDS)

    def test_cli_writes_redacted_b0_report_without_lease(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "b0.json"
            fake_clock = FakeClock()
            fake_android = FakeAndroid(android_fixtures(), clock=fake_clock)
            windows_data = copy.deepcopy(WINDOWS)

            def factory(args: Any) -> lc.LiveCollector:
                return lc.LiveCollector(
                    adb=args.adb,
                    android_runner=fake_android,
                    windows_runner=lambda: copy.deepcopy(windows_data),
                    ap_observers={"android": ap_observer, "windows": ap_observer},
                    android_vpn_policy_observer=vpn_policy,
                    liveness_probe=liveness,
                    clock=fake_clock.monotonic,
                    sleep=fake_clock.sleep,
                    android_command_timeout_s=1.0,
                    windows_timeout_s=1.0,
                    callback_timeout_s=0.5,
                    sample_timeout_s=5.0,
                )

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = lc.main(
                    ["--json", str(out), "--samples", "2", "--adb", SECRET_ADB_PATH, "--interval-ms", "0"],
                    collector_factory=factory,
                )
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "")
            raw = out.read_text(encoding="utf-8")
            report = json.loads(raw)
            self.assertEqual(report["schema"], lc.REPORT_SCHEMA)
            self.assertEqual(report["mode"], "b0_passive_baseline")
            self.assertTrue(report["b0"])
            self.assertTrue(report["read_only"])
            self.assertFalse(report["lease_issued"])
            self.assertFalse(report["authorization_issued"])
            self.assertFalse(report["payload_authorized"])
            self.assertFalse(report["stage_c_eligible"])
            self.assertFalse(report["external_traffic"])
            self.assertFalse(report["actions"]["app_install"])
            self.assertFalse(report["actions"]["activity_start"])
            self.assertFalse(report["actions"]["permission_prompt"])
            self.assertEqual(report["requested_samples"], 2)
            self.assertEqual(report["collected_samples"], 2)
            self.assertEqual(len(report["observations"]), 2)
            for obs in report["observations"]:
                self.assertEqual(obs["phase"], "b0")
                self.assertNotIn("authorization_id", obs)
            self.assertNotIn("lease_id", raw.lower())
            for secret in self.SECRETS + ("lease-secret",):
                self.assertNotIn(secret, raw)
            # CLI success does not imply authorization; next watchdog gate is absent.
            self.assertEqual(report["summary"]["cellular"]["status"], "no_growth_observed")
            self.assertIsNotNone(report["total_duration_ms"])
            self.assertEqual(report["limits"]["trusted_ap_observers_injected"], {"android": True, "windows": True})

    def test_cli_with_real_default_factory_shape_reports_unknown_callbacks(self) -> None:
        # The factory is still offline; use a fake runner so no real ADB/PowerShell runs.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "b0.json"
            fake_clock = FakeClock()

            def factory(args: Any) -> lc.LiveCollector:
                return lc.LiveCollector(
                    adb=args.adb,
                    android_runner=FakeAndroid(android_fixtures(), clock=fake_clock),
                    windows_runner=lambda: copy.deepcopy(WINDOWS),
                    clock=fake_clock.monotonic,
                    sleep=fake_clock.sleep,
                    android_command_timeout_s=1.0,
                    windows_timeout_s=1.0,
                    sample_timeout_s=5.0,
                )

            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = lc.main(["--json", str(out), "--samples", "2", "--adb", "adb", "--interval-ms", "0"], collector_factory=factory)
            self.assertEqual(code, 0)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertFalse(report["lease_issued"])
            self.assertTrue(report["summary"]["blockers"])
            self.assertIn("samples[0].sta.android:sta_unknown", report["summary"]["blockers"])
            self.assertIn("samples[0].vpn:vpn_unknown", report["summary"]["blockers"])
            self.assertIn("samples[0].internet:internet_unknown", report["summary"]["blockers"])
            self.assertFalse(report["summary"]["baseline_consistent"])

    def test_cli_argument_validation_and_output_failure(self) -> None:
        parser = lc.build_parser()
        with self.assertRaises(SystemExit) as ctx:
            lc.main(["--samples", "2"])
        self.assertEqual(ctx.exception.code, 2)
        for bad in ("1", "0", "101", "not-an-int"):
            with self.assertRaises(SystemExit) as ctx:
                lc.main(["--json", "x.json", "--samples", bad])
            self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(SystemExit) as ctx:
            lc.main(["--json", "x.json", "--samples", "2", "--adb", "  "])
        self.assertEqual(ctx.exception.code, 2)
        self.assertEqual(parser.prog, "direct_live_collector.py")

        collector, _, _ = make_collector()
        with self.assertRaises(ValueError):
            collector.run_b0(1)
        with self.assertRaises(ValueError):
            collector.run_b0(2, -1)

        def broken_factory(args: Any) -> Any:
            raise RuntimeError("SECRET failure text")

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = lc.main(["--json", "unused.json", "--samples", "2"], collector_factory=broken_factory)
        self.assertEqual(code, 1)
        self.assertNotIn("SECRET", stderr.getvalue())
        self.assertIn("collection_or_output_failed", stderr.getvalue())


class AndroidEvidenceTests(unittest.TestCase):
    def test_require_lab_identity(self):
        wrong = package_dump().replace("com.fastshare.app.directlab", "com.fastshare.app")
        self.assertEqual(lc.parse_android_package_dump(wrong)["status"], "unknown")
        for pkg in ("com.fastshare.app", "other.com.fastshare.app.directlab"):
            focus = "mCurrentFocus=Window{abc u0 " + pkg + "/.MainActivity}"
            self.assertEqual(lc.parse_android_foreground(focus)["state"], "background")

    def test_package_permissions_granted_denied_unknown_and_absent(self) -> None:
        granted = lc.parse_android_package_dump(package_dump(local=True, nearby=True))
        self.assertEqual(granted["status"], "ok")
        self.assertEqual(granted["local_network"], "granted")
        self.assertEqual(granted["nearby_wifi_devices"], "granted")
        denied = lc.parse_android_package_dump(package_dump(local=True, nearby=False))
        self.assertEqual(denied["status"], "ok")
        self.assertEqual(denied["nearby_wifi_devices"], "not_granted")
        missing = package_dump().replace(
            "      android.permission.NEARBY_WIFI_DEVICES: granted=true, flags=[ USER_SET ]\n", ""
        )
        unobserved = lc.parse_android_package_dump(missing)
        self.assertEqual(unobserved["status"], "unknown")
        self.assertEqual(unobserved["nearby_wifi_devices"], "unknown")
        absent = lc.parse_android_package_dump("Unable to find package: com.fastshare.app\n")
        self.assertEqual(absent["installed"], False)
        self.assertEqual(absent["status"], "unknown")
        junk = lc.parse_android_package_dump(f"Permission Denial SECRET {SECRET_SSID} {SECRET_BSSID}")
        self.assertEqual(junk["status"], "unknown")
        self.assertNotIn(SECRET_SSID, json.dumps(junk))

        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["package"]] = package_dump(local=True, nearby=False)
        collector, _, _ = make_collector(fixtures=fixtures, authorization_id="lease-perm")
        obs = collector.collect("preflight")
        self.assertEqual(obs["android_permissions"]["local_network"], "granted")
        self.assertEqual(obs["android_permissions"]["nearby_wifi_devices"], "not_granted")
        self.assertFalse(obs["app_eligibility"]["eligible"])
        self.assertIn("permission_nearby_wifi_devices", obs["app_eligibility"]["android"]["missing_requirements"])
        checks = checks_by_name(dw._evaluate_preflight(obs, "lease-perm", 0))
        self.assertEqual(checks["android_permissions"]["reason"], "android_permission_not_granted:nearby_wifi_devices")

    def test_android_location_mode_and_foreground_parsers(self) -> None:
        for raw, mode, label in (("0\n", 0, "off"), ("1\n", 1, "sensors_only"), ("3\n", 3, "high_accuracy")):
            out = lc.parse_android_location_mode(raw)
            self.assertEqual((out["status"], out["mode"], out["label"]), ("ok", mode, label))
        self.assertEqual(lc.parse_android_location_mode("null\n")["status"], "unknown")
        self.assertEqual(lc.parse_android_location_mode("SECRET")["status"], "unknown")
        self.assertEqual(lc.parse_android_foreground(window_dump("foreground"))["state"], "foreground")
        self.assertEqual(lc.parse_android_foreground(window_dump("background"))["state"], "background")
        self.assertEqual(lc.parse_android_foreground(window_dump("unknown"))["status"], "unknown")
        leak = lc.parse_android_foreground(f"mCurrentFocus={SECRET_WINDOW_TITLE}")
        self.assertEqual(leak["state"], "background")
        self.assertNotIn(SECRET_WINDOW_TITLE, json.dumps(leak))

        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["location"]] = "2\n"
        fixtures[lc.ANDROID_COMMANDS["window"]] = window_dump("background")
        collector, _, _ = make_collector(fixtures=fixtures, authorization_id="lease-bg")
        obs = collector.collect("preflight")
        self.assertEqual(obs["location"]["android"]["mode"], 2)
        self.assertEqual(obs["location"]["android"]["label"], "battery_saving")
        self.assertEqual(obs["foreground"]["android"], "background")
        self.assertFalse(obs["app_eligibility"]["eligible"])
        checks = checks_by_name(dw._evaluate_preflight(obs, "lease-bg", 0))
        self.assertEqual(checks["foreground"]["reason"], "foreground_not_foreground:android")

    def test_android_thermal_mobile_and_denied_sources_unknown(self) -> None:
        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["thermal"]] = THERMAL.replace("Thermal Status: 0", "Thermal Status: 2")
        fixtures[lc.ANDROID_COMMANDS["tcp_ss"]] = (1, "", "Permission denied SECRET")
        fixtures[lc.ANDROID_COMMANDS["tcp4"]] = PROC_TCP
        fixtures[lc.ANDROID_COMMANDS["tcp6"]] = PROC_TCP
        collector, _, _ = make_collector(fixtures=fixtures, authorization_id="lease-thermal")
        obs = collector.collect("preflight")
        self.assertEqual(obs["thermal"], {"status": "observed", "level": 2})
        self.assertEqual(obs["tcp_sessions"]["status"], "observed")  # read-only fallback
        self.assertEqual(obs["sources"]["android"]["tcp"], {"status": "ok", "reason": None})
        checks = checks_by_name(dw._evaluate_preflight(obs, "lease-thermal", 0))
        self.assertEqual(checks["thermal"]["reason"], "thermal_limit_exceeded")

        denied = android_fixtures()
        for key in ("connectivity", "wifi_status", "package", "window", "location", "routes", "thermal", "tcp_ss", "tcp4", "tcp6", "net_dev"):
            denied[lc.ANDROID_COMMANDS[key]] = (1, "", f"Permission denied {SECRET_BSSID} {SECRET_IP}")
        collector2, _, _ = make_collector(fixtures=denied, authorization_id="lease-denied")
        obs2 = collector2.collect("preflight")
        self.assertFalse(obs2["monitoring"]["android"]["ready"])
        self.assertEqual(obs2["android_permissions"]["local_network"], "unknown")
        self.assertEqual(obs2["tcp_sessions"]["status"], "unknown")
        self.assertEqual(obs2["mobile"]["status"], "unknown")
        self.assertEqual(obs2["thermal"]["status"], "unknown")
        self.assertNotIn(SECRET_BSSID, json.dumps(obs2))

    def test_android_vpn_rejects_mixed_or_recursive_underlay(self):
        for dump in (
            connectivity_dump().replace("[262]", "[262, 264]"),
            connectivity_dump().replace("Transports: WIFI ", "Transports: WIFI|VPN "),
            connectivity_dump().replace("Transports: WIFI ", "Transports: WIFI|CELLULAR "),
        ):
            fixtures = android_fixtures()
            fixtures[lc.ANDROID_COMMANDS["connectivity"]] = dump
            collector, _, _ = make_collector(fixtures=fixtures, authorization_id="lease-underlay")
            self.assertIsNot(collector.collect("preflight")["vpn"]["default_route_via_vpn"], True)

    def test_android_vpn_underlay_unknown_fails_closed(self) -> None:
        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["connectivity"]] = connectivity_dump(vpn_underlay="system")
        collector, _, _ = make_collector(fixtures=fixtures, authorization_id="lease-underlay")
        obs = collector.collect("preflight")
        self.assertEqual(obs["routes"]["android"]["internet_default_route_present"], True)
        self.assertIsNone(obs["vpn"]["android_default_route_via_vpn"])
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertIsNone(obs["vpn"]["default_route_via_vpn"])
        self.assertEqual(obs["vpn"]["android_default_route_evidence"], "unknown")
        checks = checks_by_name(dw._evaluate_preflight(obs, "lease-underlay", 0))
        self.assertEqual(checks["vpn"]["reason"], "vpn_unknown")

        # Actual B0 shape: default transport is Wi-Fi while some VPN network is
        # present.  Per-app/underlay VPN routing is not observable from shell,
        # so Android default-route-via-VPN and the combined field stay null;
        # they must not be reported as an observed false.
        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["connectivity"]] = connectivity_dump(default="262", include_vpn=True)
        collector_vpn_present, _, _ = make_collector(fixtures=fixtures, authorization_id="lease-wifi-vpn")
        obs_vpn_present = collector_vpn_present.collect("preflight")
        self.assertIsNone(obs_vpn_present["vpn"]["android_default_route_via_vpn"])
        self.assertEqual(obs_vpn_present["vpn"]["android_default_route_evidence"], "unknown")
        self.assertEqual(obs_vpn_present["vpn"]["status"], "unknown")
        self.assertIsNone(obs_vpn_present["vpn"]["default_route_via_vpn"])
        checks_present = checks_by_name(dw._evaluate_preflight(obs_vpn_present, "lease-wifi-vpn", 0))
        self.assertEqual(checks_present["vpn"]["reason"], "vpn_unknown")

        # With no VPN network observed at all, Android default route via VPN is
        # an observed false and the combined check can fail with that reason.
        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["connectivity"]] = connectivity_dump(default="262", include_vpn=False)
        collector2, _, _ = make_collector(fixtures=fixtures, authorization_id="lease-wifi")
        obs2 = collector2.collect("preflight")
        self.assertEqual(obs2["vpn"]["android_default_route_via_vpn"], False)
        self.assertEqual(obs2["vpn"]["android_default_route_evidence"], "observed")
        self.assertEqual(obs2["vpn"]["status"], "observed")
        self.assertIs(obs2["vpn"]["default_route_via_vpn"], False)
        checks2 = checks_by_name(dw._evaluate_preflight(obs2, "lease-wifi", 0))
        self.assertEqual(checks2["vpn"]["reason"], "vpn_default_route_not_preserved")

    def test_android_sta_observer_contradiction_and_band_mismatch(self) -> None:
        def no_ap(context: dict[str, Any]) -> dict[str, Any]:
            data = ap_observer(context)
            if context["platform"] == "windows":
                data["band"] = "5GHz"
            return data

        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["wifi_status"]] = (
            "Wifi is enabled\nWifi is not connected\n"
        )
        collector, _, _ = make_collector(fixtures=fixtures, ap_observers={"android": no_ap, "windows": no_ap}, authorization_id="lease-disc")
        obs = collector.collect("preflight")
        self.assertEqual(obs["sta"]["android"]["status"], "unknown")
        self.assertEqual(obs["sta"]["windows"]["status"], "observed")
        self.assertEqual(obs["sources"]["callbacks"]["ap_android"]["reason"], "contradiction")

        wrong_band_fixtures = android_fixtures()
        wrong_band_fixtures[lc.ANDROID_COMMANDS["connectivity"]] = connectivity_dump(default="262")
        def wrong_band(context: dict[str, Any]) -> dict[str, Any]:
            data = ap_observer(context)
            data["band"] = "2.4GHz"
            return data

        collector2, _, _ = make_collector(fixtures=wrong_band_fixtures, ap_observers={"android": wrong_band, "windows": ap_observer})
        obs2 = collector2.collect("preflight")
        self.assertEqual(obs2["sta"]["android"]["status"], "unknown")
        self.assertEqual(obs2["sources"]["callbacks"]["ap_android"]["reason"], "contradiction")

    def test_android_link_speed_ignores_max_supported_only(self) -> None:
        text = (
            "WifiInfo: SSID: \"x\", Link speed: 433Mbps, Tx Link speed: 390Mbps, "
            "Max Supported Tx Link speed: 2400Mbps, Max Supported Rx Link speed: 2400Mbps, "
            "Rx Link speed: 433Mbps, Frequency: 5745MHz\n"
        )
        out = lc.parse_android_link_speeds(text)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["link_speed_mbps"], 433.0)
        self.assertEqual(out["rx_mbps"], 433.0)
        self.assertEqual(out["tx_mbps"], 390.0)
        only_max = "Max Supported Tx Link speed: 2400Mbps\n"
        self.assertEqual(lc.parse_android_link_speeds(only_max)["status"], "unknown")
        self.assertEqual(lc.parse_android_link_speeds("no speed")["reason"], "not_advertised")

    def test_usb_adb_selection_fails_closed_on_zero_multiple_or_network(self) -> None:
        for devices in (
            "List of devices attached\n",
            f"List of devices attached\n{SECRET_SERIAL}\tdevice\nSECOND\tdevice\n",
            "List of devices attached\n192.168.1.50:5555\tdevice\n",
            "List of devices attached\nemulator-5554\tdevice\n",
            f"List of devices attached\n{SECRET_SERIAL}\tunauthorized\n",
        ):
            collector, android, _ = make_collector(devices=devices)
            obs = collector.collect("preflight")
            self.assertFalse(obs["monitoring"]["android"]["ready"])
            self.assertTrue(all(call[1] == "devices" for call in android.calls))
            self.assertNotIn(SECRET_SERIAL, json.dumps(obs))
        # An emulator is ignored; a single ordinary USB device is selected.
        collector, android, _ = make_collector(devices=f"List of devices attached\nemulator-5554\tdevice\n{SECRET_SERIAL}\tdevice\n")
        obs = collector.collect("preflight")
        self.assertTrue(obs["monitoring"]["android"]["ready"])
        self.assertTrue(all(call[1:4] != ["-s", "emulator-5554", "shell"] for call in android.calls))
        collector, android, _ = make_collector(devices=f"List of devices attached\n{SECRET_SERIAL}\tdevice\n")
        obs = collector.collect("preflight")
        self.assertTrue(obs["monitoring"]["android"]["ready"])
        self.assertGreater(len(android.calls), 1)
        self.assertEqual(android.calls[0], ["adb", "devices"])
        self.assertNotIn(SECRET_SERIAL, json.dumps(obs))
        with self.assertRaises(ValueError):
            lc.LiveCollector(serial="192.168.1.50:5555", android_runner=lambda a, t: None, windows_runner=lambda: {})
        with self.assertRaises(ValueError):
            lc.LiveCollector(serial="emulator-5554", android_runner=lambda a, t: None, windows_runner=lambda: {})


class TcpPersistenceTests(unittest.TestCase):
    def test_ss_and_proc_tcp_parsers_tokenize_not_count(self) -> None:
        refs = lc.OpaqueRefs(b"K" * 32)
        ss = lc.parse_android_tcp_ss(SS_DUMP, refs)
        self.assertEqual(ss["status"], "ok")
        self.assertEqual(len(ss["sessions"]), 2)
        self.assertTrue(all(token.startswith("tcp_") for token in ss["sessions"]))
        proc = lc.parse_proc_net_tcp(PROC_TCP, refs)
        self.assertEqual(proc["status"], "ok")
        self.assertEqual(len(proc["sessions"]), 2)
        self.assertNotEqual(ss["sessions"], proc["sessions"])  # different raw endpoints
        for raw in (SECRET_IP, SECRET_PEER, "0101A8C0"):
            self.assertNotIn(raw, json.dumps(ss) + json.dumps(proc))
        self.assertEqual(lc.parse_android_tcp_ss("Permission denied SECRET", refs)["status"], "unknown")
        self.assertEqual(lc.parse_android_tcp_ss("garbage", refs)["reason"], "unrecognized")
        self.assertEqual(lc.parse_proc_net_tcp("garbage", refs)["reason"], "unrecognized")

    def test_b0_tracks_individual_sessions_across_samples(self) -> None:
        window_calls = {"n": 0}

        def tcp_windows() -> dict[str, Any]:
            window_calls["n"] += 1
            data = copy.deepcopy(WINDOWS)
            value = data["tcp"]["value"]
            if window_calls["n"] >= 2:
                # Reorder, add one new session, keep both baseline sessions.
                value[:] = [value[1], value[0], {
                    "LocalAddress": SECRET_IP, "LocalPort": 50009,
                    "RemoteAddress": SECRET_PEER, "RemotePort": 8443, "State": "Established",
                }]
            return data

        collector, _, _ = make_collector(windows=None)
        collector._windows_runner = tcp_windows
        report = collector.run_b0(2, interval_s=0.0)
        first, second = report["observations"]
        first_ids = set(first["tcp_sessions"]["by_platform"]["windows"])
        second_ids = set(second["tcp_sessions"]["by_platform"]["windows"])
        self.assertEqual(len(first_ids), 2)
        self.assertTrue(first_ids.issubset(second_ids))
        self.assertEqual(len(second_ids), 3)
        persistence = report["summary"]["persistence"]["windows"]
        self.assertTrue(persistence["persistent_across_samples"])
        self.assertEqual(persistence["missing"], [])
        self.assertEqual(set(persistence["baseline_sessions"]), first_ids)
        self.assertEqual(report["summary"]["cellular"]["status"], "no_growth_observed")
        self.assertFalse(any("tcp_sessions" in b for b in report["summary"]["blockers"]))

    def test_missing_baseline_session_is_reported(self) -> None:
        window_calls = {"n": 0}

        def changing_windows() -> dict[str, Any]:
            window_calls["n"] += 1
            data = copy.deepcopy(WINDOWS)
            if window_calls["n"] >= 2:
                data["tcp"]["value"] = [data["tcp"]["value"][0]]  # drop second baseline entry
            return data

        collector, _, _ = make_collector()
        collector._windows_runner = changing_windows
        report = collector.run_b0(2, interval_s=0.0)
        persistence = report["summary"]["persistence"]["windows"]
        self.assertFalse(persistence["persistent_across_samples"])
        self.assertEqual(len(persistence["missing"]), 1)
        second_ids = set(report["observations"][1]["tcp_sessions"]["by_platform"]["windows"])
        dropped = set(persistence["baseline_sessions"]) - second_ids
        self.assertEqual(len(dropped), 1)
        self.assertEqual(set(persistence["missing"][0]["missing"]), dropped)
        self.assertTrue(any("tcp_sessions" in b and "windows" in b for b in report["summary"]["blockers"]))

    def test_empty_tcp_and_windows_parse_errors_never_pass(self) -> None:
        win = copy.deepcopy(WINDOWS)
        win["tcp"]["value"] = []
        collector, _, _ = make_collector(windows=win, authorization_id="lease-empty-tcp")
        obs = collector.collect("preflight")
        self.assertEqual(obs["tcp_sessions"]["status"], "observed")
        self.assertFalse(obs["tcp_sessions"]["persistent"])
        checks = checks_by_name(dw._evaluate_preflight(obs, "lease-empty-tcp", 0))
        self.assertEqual(checks["tcp_sessions"]["reason"], "tcp_sessions_not_persistent")

        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["tcp_ss"]] = "State header missing\n"
        fixtures[lc.ANDROID_COMMANDS["tcp4"]] = "garbage\n"
        fixtures[lc.ANDROID_COMMANDS["tcp6"]] = (1, "", "Permission denied")
        collector2, _, _ = make_collector(fixtures=fixtures, authorization_id="lease-tcp-unk")
        obs2 = collector2.collect("preflight")
        self.assertEqual(obs2["tcp_sessions"]["status"], "unknown")
        checks2 = checks_by_name(dw._evaluate_preflight(obs2, "lease-tcp-unk", 0))
        self.assertEqual(checks2["tcp_sessions"]["reason"], "tcp_sessions_unknown")


class WindowsEvidenceTests(unittest.TestCase):
    def test_vpn_default_route_detected_for_split_one_routes(self) -> None:
        refs = lc.OpaqueRefs(b"W" * 32)
        adapters = lc._normalize_windows_adapters(WINDOWS, refs)
        state = lc._derive_windows_route_state(WINDOWS, adapters, refs)
        self.assertEqual(state["routes_status"], "ok")
        self.assertIs(state["vpn_state"], True)
        self.assertTrue(state["split_one_routes_used"])
        self.assertTrue(state["routes_entry"]["internet_default_route_present"])
        self.assertTrue(state["routes_entry"]["default_route_id"].startswith("rt_"))
        self.assertTrue(state["routes_entry"]["gateway_id"].startswith("gws_"))
        self.assertNotIn(SECRET_GATEWAY, json.dumps(state))
        self.assertNotIn(SECRET_VPN_GATEWAY, json.dumps(state))
        # A single /1 half does not cover the Internet.
        half = copy.deepcopy(WINDOWS)
        half["routes4"]["value"] = [half["routes4"]["value"][1], half["routes4"]["value"][0]]
        # Lower half VPN, upper half falls to non-VPN /0 -> full route exists but leaks.
        state_half = lc._derive_windows_route_state(half, lc._normalize_windows_adapters(half, refs), refs)
        self.assertTrue(state_half["routes_entry"]["internet_default_route_present"])
        self.assertIs(state_half["vpn_state"], False)
        # Remove both /1 routes and the non-VPN /0 wins -> observed but not VPN.
        wifi_only = copy.deepcopy(WINDOWS)
        wifi_only["routes4"]["value"] = [wifi_only["routes4"]["value"][0]]
        state_wifi = lc._derive_windows_route_state(wifi_only, lc._normalize_windows_adapters(wifi_only, refs), refs)
        self.assertTrue(state_wifi["routes_entry"]["internet_default_route_present"])
        self.assertIs(state_wifi["vpn_state"], False)
        self.assertFalse(state_wifi["split_one_routes_used"])
        # No default at all is observed absent, not fabricated.
        none = copy.deepcopy(WINDOWS)
        none["routes4"]["value"] = []
        st_none = lc._derive_windows_route_state(none, lc._normalize_windows_adapters(none, refs), refs)
        self.assertFalse(st_none["routes_entry"]["internet_default_route_present"])
        self.assertIs(st_none["vpn_state"], False)

    def test_windows_ipv6_route_leak_prevents_vpn_pass(self) -> None:
        refs = lc.OpaqueRefs(b"V" * 32)
        leak = copy.deepcopy(WINDOWS)
        leak["routes6"]["value"] = [{
            "InterfaceIndex": 7, "DestinationPrefix": "::/0", "NextHop": "fe80::1",
            "RouteMetric": 0, "InterfaceMetric": 25, "State": "Alive", "Protocol": "NetMgmt",
        }]
        state = lc._derive_windows_route_state(leak, lc._normalize_windows_adapters(leak, refs), refs)
        self.assertIs(state["vpn_state"], False)
        self.assertFalse(state["split_one_routes_used"])
        # IPv6 split /1 routes both on VPN still pass and include IPv6 in identity.
        both = copy.deepcopy(WINDOWS)
        both["routes6"]["value"] = [
            {"InterfaceIndex": 9, "DestinationPrefix": "::/1", "NextHop": "fe80::9", "RouteMetric": 0, "InterfaceMetric": 5, "State": "Alive"},
            {"InterfaceIndex": 9, "DestinationPrefix": "8000::/1", "NextHop": "fe80::9", "RouteMetric": 0, "InterfaceMetric": 5, "State": "Alive"},
        ]
        good = lc._derive_windows_route_state(both, lc._normalize_windows_adapters(both, refs), refs)
        self.assertIs(good["vpn_state"], True)
        self.assertTrue(good["split_one_routes_used"])
        self.assertNotEqual(good["routes_entry"]["default_route_id"], state["routes_entry"]["default_route_id"])

    def test_windows_interface_state_speeds_and_redaction(self) -> None:
        collector, _, _ = make_collector(authorization_id="lease-win")
        obs = collector.collect("preflight")
        items = obs["interfaces"]["windows"]["items"]
        self.assertEqual(len(items), 2)
        kinds = {item["kind"]: item for item in items}
        self.assertIn("wlan", kinds)
        self.assertIn("vpn_virtual", kinds)
        self.assertEqual(kinds["wlan"]["status"], "up")
        self.assertEqual(kinds["wlan"]["link_speed_mbps"], 866.7)
        self.assertEqual(kinds["wlan"]["rx_link_speed_mbps"], 866.7)
        self.assertEqual(kinds["wlan"]["tx_link_speed_mbps"], 780.0)
        self.assertEqual(kinds["vpn_virtual"]["link_speed_mbps"], 1000.0)
        self.assertEqual(obs["routes"]["windows"]["split_one_routes_used"], True)
        text = json.dumps(obs)
        for secret in (SECRET_ADAPTER_NAME, SECRET_ADAPTER_DESC, SECRET_VPN_NAME, SECRET_GUID, SECRET_VPN_GUID):
            self.assertNotIn(secret, text)

    def test_operator_enabled_location_requires_stable_mode_and_ap(self):
        win = copy.deepcopy(WINDOWS)
        win["location"] = {"status": "ok", "mode": "on"}
        collector, _, _ = make_collector(windows=win, expected_windows_location="on")
        self.assertTrue(collector.collect("preflight")["app_eligibility"]["windows"]["eligible"])
        win["location"]["mode"] = "off"
        self.assertFalse(collector.collect("during")["app_eligibility"]["windows"]["eligible"])
        win["location"]["mode"] = "on"
        collector, _, _ = make_collector(windows=win, expected_windows_location="on", ap_observers={})
        self.assertFalse(collector.collect("preflight")["app_eligibility"]["windows"]["eligible"])
        with self.assertRaises(ValueError):
            make_collector(expected_windows_location="unknown")

    def test_windows_location_on_or_unknown_blocks_app_eligibility(self) -> None:
        for mode, expect_reason in (("on", "windows_location_not_off"), ("unknown", "windows_location")):
            win = copy.deepcopy(WINDOWS)
            if mode == "unknown":
                win["location"] = {"status": "unknown", "reason": "permission_denied"}
            else:
                win["location"] = {"status": "ok", "mode": mode}
            collector, _, _ = make_collector(windows=win)
            obs = collector.collect("preflight")
            self.assertFalse(obs["app_eligibility"]["eligible"])
            win_elig = obs["app_eligibility"]["windows"]
            self.assertIn(expect_reason, win_elig["missing_requirements"] + win_elig["unknown_requirements"])
            self.assertEqual(obs["location"]["windows"]["mode"], mode if mode == "on" else "unknown")
        # Windows route still passes on location-on, proving location is not conflated with route truth.
        win = copy.deepcopy(WINDOWS)
        win["location"] = {"status": "ok", "mode": "on"}
        collector, _, _ = make_collector(windows=win, authorization_id="lease-loc")
        obs = collector.collect("preflight")
        self.assertEqual(obs["vpn"]["windows_default_route_via_vpn"], True)
        self.assertFalse(obs["app_eligibility"]["eligible"])

    def test_windows_runner_error_or_timeout_is_fixed_unknown_without_leak(self) -> None:
        secret_message = f"boom {SECRET_IP} {SECRET_ADAPTER_NAME}"
        for runner, expected in (
            (lambda: (_ for _ in ()).throw(RuntimeError(secret_message)), "source_unknown"),
            (lambda: "not a mapping " + secret_message, "invalid_evidence"),
        ):
            collector, _, _ = make_collector()
            collector._windows_runner = runner
            obs = collector.collect("preflight")
            self.assertFalse(obs["monitoring"]["windows"]["ready"])
            self.assertEqual(obs["vpn"]["windows_default_route_via_vpn"], None)
            self.assertEqual(obs["routes"]["windows"]["internet_default_route_present"], None)
            self.assertEqual(obs["sources"]["windows"]["adapters"]["reason"], expected)
            self.assertNotIn(secret_message, json.dumps(obs))
            self.assertNotIn(SECRET_IP, json.dumps(obs))

        release = threading.Event()

        def stuck() -> dict[str, Any]:
            release.wait(0.5)
            return copy.deepcopy(WINDOWS)

        try:
            collector, _, _ = make_collector(clock=time.monotonic, sleep=lambda _s: None, windows_timeout_s=0.05, callback_timeout_s=0.05, sample_timeout_s=0.5)
            collector._windows_runner = stuck
            started = time.monotonic()
            obs = collector.collect("preflight")
            self.assertLess(time.monotonic() - started, 0.4)
            self.assertEqual(obs["sources"]["windows"]["adapters"]["reason"], "timeout")
            self.assertFalse(obs["monitoring"]["windows"]["ready"])
        finally:
            release.set()

    def test_windows_partial_direct_list_and_missing_routes6(self) -> None:
        # Single Mapping value from PowerShell must be accepted as one item.
        win = copy.deepcopy(WINDOWS)
        win["adapters"]["value"] = win["adapters"]["value"][0]
        win["routes4"]["value"] = {
            "InterfaceIndex": 9, "DestinationPrefix": "0.0.0.0/0",
            "NextHop": SECRET_VPN_GATEWAY, "RouteMetric": 0, "InterfaceMetric": 5,
            "Protocol": "NetMgmt", "State": "Alive",
        }
        win["routes6"] = {"status": "unknown", "reason": "powershell_query_failed"}
        collector, _, _ = make_collector(windows=win)
        obs = collector.collect("preflight")
        self.assertEqual(obs["interfaces"]["windows"]["status"], "ok")
        self.assertEqual(len(obs["interfaces"]["windows"]["items"]), 1)
        self.assertTrue(obs["routes"]["windows"]["internet_default_route_present"])
        self.assertIsNone(obs["vpn"]["windows_default_route_via_vpn"])
        self.assertFalse(obs["monitoring"]["windows"]["ready"])


class MobileAndTimingTests(unittest.TestCase):
    def test_mobile_requires_two_equal_reads_inside_observation(self) -> None:
        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["net_dev"]] = [netdev((("rmnet_data0", 1000, 500),)), netdev((("rmnet_data0", 1000, 500),))]
        collector, android, _ = make_collector(fixtures=fixtures, authorization_id="lease-mob")
        obs = collector.collect("preflight")
        self.assertEqual(obs["mobile"], {"status": "observed", "samples": 2, "counter_bytes": 1500})
        self.assertEqual(android.calls_for(lc.ANDROID_COMMANDS["net_dev"]), 2)
        self.assertEqual(collector.collect("preflight")["mobile"]["counter_bytes"], 1500)

        changed = android_fixtures()
        changed[lc.ANDROID_COMMANDS["net_dev"]] = [netdev((("rmnet_data0", 1000, 500),)), netdev((("rmnet_data0", 1001, 500),))]
        collector2, _, _ = make_collector(fixtures=changed, authorization_id="lease-mob2")
        obs2 = collector2.collect("preflight")
        self.assertEqual(obs2["mobile"]["status"], "unknown")
        self.assertEqual(obs2["mobile"]["reason"], "cellular_counter_changed")
        self.assertEqual(obs2["mobile"]["samples"], 2)
        checks = checks_by_name(dw._evaluate_preflight(obs2, "lease-mob2", 0))
        self.assertEqual(checks["mobile"]["reason"], "mobile_unknown")

        # Same aggregate sum but different direction counters still cannot pass.
        offset = android_fixtures()
        offset[lc.ANDROID_COMMANDS["net_dev"]] = [netdev((("rmnet_data0", 1000, 501),)), netdev((("rmnet_data0", 1001, 500),))]
        collector_off, _, _ = make_collector(fixtures=offset)
        obs_off = collector_off.collect("preflight")
        self.assertEqual(obs_off["mobile"]["status"], "unknown")
        self.assertEqual(obs_off["mobile"]["reason"], "cellular_counter_changed")

        no_cell = android_fixtures()
        no_cell[lc.ANDROID_COMMANDS["net_dev"]] = netdev((("lo", 10, 10), ("wlan0", 100, 100)))
        collector3, _, _ = make_collector(fixtures=no_cell)
        obs3 = collector3.collect("preflight")
        self.assertEqual(obs3["mobile"], {"status": "observed", "samples": 2, "counter_bytes": 0})

    def test_b0_cellular_growth_detected_across_samples(self) -> None:
        def netdev_seq(remote: tuple[str, ...], call_number: int) -> Any:
            # calls 1,2 = sample 0; calls 3,4 = sample 1
            if call_number <= 2:
                return netdev((("rmnet_data0", 1000, 500),))
            return netdev((("rmnet_data0", 1000, 501),))

        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["net_dev"]] = netdev_seq
        collector, _, _ = make_collector(fixtures=fixtures)
        report = collector.run_b0(2, interval_s=0.0)
        self.assertEqual([o["mobile"]["counter_bytes"] for o in report["observations"]], [1500, 1501])
        self.assertEqual(report["summary"]["cellular"]["status"], "growth_detected")
        self.assertTrue(report["summary"]["cellular"]["growth_detected"])
        self.assertIn("mobile:mobile_growth_detected", report["summary"]["blockers"])
        # The watchdog baseline also rejects the changed counter.
        baseline_obs = report["observations"][0]
        second = report["observations"][1]
        baseline = dw._extract_baseline({**baseline_obs, "authorization_id": "lease-growth"})
        second = {**second, "authorization_id": "lease-growth"}
        checks = checks_by_name(dw._evaluate_during(second, baseline, "lease-growth", 0))
        self.assertEqual(checks["mobile"]["reason"], "mobile_growth_detected")

    def test_mobile_interface_set_change_is_unknown(self) -> None:
        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["net_dev"]] = [
            netdev((("rmnet_data0", 1000, 500),)),
            netdev((("rmnet_data0", 1000, 500), ("rmnet_data1", 0, 0))),
        ]
        collector, _, _ = make_collector(fixtures=fixtures)
        obs = collector.collect("preflight")
        self.assertEqual(obs["mobile"]["status"], "unknown")
        self.assertEqual(obs["mobile"]["reason"], "cellular_interfaces_changed")

    def test_explicit_durations_freshness_and_budget_exhaustion(self) -> None:
        clock = FakeClock()

        def timed_liveness(context: dict[str, Any]) -> dict[str, Any]:
            clock.advance(0.01)
            return liveness(context)

        collector, _, _ = make_collector(
            clock=clock,
            liveness_probe=timed_liveness,
            authorization_id="lease-time",
        )
        obs = collector.collect("preflight")
        self.assertGreater(obs["age_ms"], 0)
        self.assertEqual(obs["duration_ms"], obs["age_ms"])
        self.assertEqual(obs["timing"]["age_ms"], obs["age_ms"])
        self.assertEqual(obs["timing"]["sample_budget_ms"], 5000)
        self.assertGreater(obs["timing"]["android_ms"], 0)
        self.assertGreater(obs["timing"]["callbacks_ms"], 0)
        self.assertTrue(obs["fresh"])

        # A callback consuming >15s makes the observation explicitly stale.
        def slow_callback(context: dict[str, Any]) -> dict[str, Any]:
            clock.advance(16.0)
            return liveness(context)

        collector2, _, _ = make_collector(clock=clock, liveness_probe=slow_callback, sample_timeout_s=30.0)
        obs2 = collector2.collect("preflight")
        self.assertGreater(obs2["age_ms"], lc.MAX_OBSERVATION_AGE_MS)
        self.assertFalse(obs2["fresh"])
        self.assertFalse(obs2["monitoring"]["android"]["fresh"])
        checks = checks_by_name(dw._evaluate_preflight({**obs2, "authorization_id": "l"}, "l", 0))
        self.assertEqual(checks["observation_fresh"]["reason"], "observation_not_fresh")

        # Budget exhaustion turns remaining probes into explicit timeout unknowns.
        fake_clock2 = FakeClock()

        def slow_connectivity(remote: tuple[str, ...], n: int) -> str:
            fake_clock2.advance(0.06)
            return connectivity_dump()

        fixtures = android_fixtures()
        fixtures[lc.ANDROID_COMMANDS["connectivity"]] = slow_connectivity
        collector3, _, _ = make_collector(fixtures=fixtures, clock=fake_clock2, sample_timeout_s=0.05)
        obs3 = collector3.collect("preflight")
        self.assertFalse(obs3["monitoring"]["android"]["ready"])
        self.assertIn("timeout", {entry.get("reason") for entry in obs3["sources"]["android"].values()})
        self.assertEqual(obs3["timing"]["sample_budget_ms"], 50)


class CallbackAndInjectionTests(unittest.TestCase):
    def test_callback_exception_timeout_and_invalid_evidence_are_unknown(self) -> None:
        release = threading.Event()

        def stuck_ap(context: dict[str, Any]) -> dict[str, Any]:
            release.wait(0.5)
            return ap_observer(context)

        try:
            collector, _, _ = make_collector(
                ap_observers={"android": stuck_ap, "windows": ap_observer},
                clock=time.monotonic,
                sleep=lambda _s: None,
                callback_timeout_s=0.05,
            )
            started = time.monotonic()
            obs = collector.collect("preflight")
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertEqual(obs["sta"]["android"]["status"], "unknown")
            self.assertEqual(obs["sources"]["callbacks"]["ap_android"]["reason"], "timeout")
            self.assertEqual(obs["sta"]["windows"]["status"], "observed")
        finally:
            release.set()

        bad_values = [
            "not-a-mapping",
            {"status": "observed", "ap_id": "", "channel": 100, "band": "5GHz", "association_age_s": 1},
            {"status": "observed", "ap_id": "x", "channel": 0, "band": "5GHz", "association_age_s": 1},
            {"status": "observed", "ap_id": "x", "channel": 100, "band": SECRET_SSID, "association_age_s": 1},
            {"status": "observed", "ap_id": "x", "channel": 100, "band": "5GHz", "association_age_s": -1},
        ]
        for bad in bad_values:
            collector, _, _ = make_collector(ap_observers={"android": lambda ctx, value=bad: value, "windows": ap_observer})
            obs = collector.collect("preflight")
            self.assertEqual(obs["sta"]["android"]["status"], "unknown")
            self.assertIn(obs["sources"]["callbacks"]["ap_android"]["reason"], ("invalid_evidence",))
            if isinstance(bad, dict) and isinstance(bad.get("band"), str) and bad["band"] == SECRET_SSID:
                self.assertNotIn(SECRET_SSID, json.dumps(obs))

        secret_error = f"callback exploded with {SECRET_IP} {SECRET_SSID}"
        collector, _, _ = make_collector(
            ap_observers={"android": lambda ctx: (_ for _ in ()).throw(RuntimeError(secret_error)), "windows": ap_observer},
            liveness_probe=lambda ctx: (_ for _ in ()).throw(RuntimeError(secret_error)),
            android_vpn_policy_observer=lambda ctx: (_ for _ in ()).throw(RuntimeError(secret_error)),
        )
        obs = collector.collect("preflight")
        text = json.dumps(obs)
        self.assertNotIn(secret_error, text)
        self.assertNotIn(SECRET_IP, text)
        self.assertEqual(obs["sources"]["callbacks"]["ap_android"]["reason"], "callback_error")
        self.assertEqual(obs["sources"]["callbacks"]["liveness"]["reason"], "callback_error")
        self.assertEqual(obs["sources"]["callbacks"]["android_vpn_policy"]["reason"], "callback_error")
        self.assertEqual(obs["internet"]["status"], "unknown")

    def test_ap_identity_is_opaque_stable_within_run_and_changes_between_runs(self) -> None:
        def raw_ap(context: dict[str, Any]) -> dict[str, Any]:
            return {"status": "observed", "ap_id": SECRET_BSSID, "channel": 100, "band": "5GHz", "association_age_s": 10}

        c1, _, _ = make_collector(ap_observers={"android": raw_ap, "windows": raw_ap})
        a1 = c1.collect("preflight")["sta"]["android"]["ap_id"]
        a2 = c1.collect("preflight")["sta"]["android"]["ap_id"]
        c2, _, _ = make_collector(ap_observers={"android": raw_ap, "windows": raw_ap})
        a3 = c2.collect("preflight")["sta"]["android"]["ap_id"]
        self.assertEqual(a1, a2)
        self.assertNotEqual(a1, a3)
        self.assertNotIn(SECRET_BSSID, a1)
        # Same raw AP on both endpoints maps to the same opaque token inside one run.
        obs = c1.collect("preflight")
        self.assertEqual(obs["sta"]["android"]["ap_id"], obs["sta"]["windows"]["ap_id"])

    def test_foreground_override_supplies_app_evidence_without_replacing_probes(self) -> None:
        win = copy.deepcopy(WINDOWS)
        win["foreground"] = {"status": "ok", "state": "background"}

        def fg_obs(context: dict[str, Any]) -> dict[str, Any]:
            return {"status": "observed", "state": "foreground"}

        collector, _, _ = make_collector(
            windows=win,
            foreground_observers={"windows": fg_obs},
            authorization_id="lease-fg",
        )
        obs = collector.collect("preflight")
        self.assertEqual(obs["foreground"], {"status": "observed", "android": "foreground", "windows": "foreground"})
        self.assertTrue(obs["monitoring"]["windows"]["ready"])
        self.assertTrue(obs["routes"]["windows"]["internet_default_route_present"])
        self.assertTrue(obs["app_eligibility"]["eligible"])
        checks = checks_by_name(dw._evaluate_preflight(obs, "lease-fg", 0))
        self.assertEqual(checks["foreground"]["status"], "pass")
        self.assertEqual(checks["monitoring"]["status"], "pass")

        release = threading.Event()

        def stuck(ctx: dict[str, Any]) -> dict[str, Any]:
            release.wait(0.5)
            return {"status": "observed", "state": "foreground"}

        try:
            collector2, _, _ = make_collector(
                windows=win,
                foreground_observers={"windows": stuck},
                clock=time.monotonic,
                sleep=lambda _s: None,
                callback_timeout_s=0.05,
            )
            obs2 = collector2.collect("preflight")
            self.assertEqual(obs2["foreground"]["windows"], "unknown")
            self.assertEqual(obs2["foreground"]["status"], "unknown")
            self.assertFalse(obs2["monitoring"]["windows"]["ready"])
        finally:
            release.set()
        collector3, _, _ = make_collector(
            windows=win,
            foreground_observers={"windows": lambda ctx: {"status": "observed", "state": SECRET_SSID}},
        )
        obs3 = collector3.collect("preflight")
        self.assertEqual(obs3["foreground"]["windows"], "unknown")
        self.assertNotIn(SECRET_SSID, json.dumps(obs3))

    def test_activity_override_is_explicit_and_keeps_visibility_diagnostic(self) -> None:
        win = copy.deepcopy(WINDOWS)
        win["foreground"] = {"status": "ok", "state": "background"}

        def active(context: dict[str, Any]) -> dict[str, Any]:
            return {"status": "observed", "state": "active"}

        def background(context: dict[str, Any]) -> dict[str, Any]:
            return {"status": "observed", "state": "background"}

        collector, _, _ = make_collector(
            windows=win,
            foreground_observers={"android": background, "windows": background},
            activity_observers={"android": active, "windows": active},
            authorization_id="lease-act",
        )
        obs = collector.collect("preflight")
        self.assertEqual(obs["activity"], {
            "status": "observed", "android": "active", "windows": "active",
            "evidence": "explicit",
        })
        self.assertEqual(obs["foreground"], {
            "status": "observed", "android": "background", "windows": "background",
        })
        checks = checks_by_name(dw._evaluate_preflight(obs, "lease-act", 0))
        self.assertEqual(checks["activity"]["status"], "pass")
        self.assertNotIn("foreground", checks)
        self.assertTrue(obs["app_eligibility"]["eligible"])

        inactive = lambda ctx: {"status": "observed", "state": "inactive"}
        collector2, _, _ = make_collector(
            windows=win,
            activity_observers={"android": active, "windows": inactive},
            authorization_id="lease-act",
        )
        obs2 = collector2.collect("preflight")
        checks2 = checks_by_name(dw._evaluate_preflight(obs2, "lease-act", 0))
        self.assertEqual(checks2["activity"]["reason"], "worker_inactive:windows")
        self.assertFalse(obs2["app_eligibility"]["eligible"])

        # Legacy non-lab diagnostics without activity observers are unchanged.
        collector3, _, _ = make_collector(authorization_id="lease-legacy")
        obs3 = collector3.collect("preflight")
        self.assertNotIn("activity", obs3)
        checks3 = checks_by_name(dw._evaluate_preflight(obs3, "lease-legacy", 0))
        self.assertEqual(checks3["foreground"]["status"], "pass")
        self.assertNotIn("activity", checks3)

    def test_vpn_policy_evidence_is_strict(self) -> None:
        cases = [
            (True, "unknown"),
            ("established", "unknown"),
            ({"status": "observed", "policy": "established"}, "unknown"),
            ({"status": "observed", "policy": "established", "target_uid_verified": True}, "established"),
            ({"status": "observed", "policy": "established", "target_uid_verified": False}, "unknown"),
            ({"status": "observed", "policy": "established", "bypass": True}, "unknown"),
            ({"status": "observed", "policy": "not_established", "target_uid_verified": True}, "unknown"),
            ({"status": "unknown", "reason": SECRET_WINDOW_TITLE}, "unknown"),
            ({"status": "observed", "policy": SECRET_SSID + "_established"}, "unknown"),
        ]
        for value, expected in cases:
            collector, _, _ = make_collector(android_vpn_policy_observer=lambda ctx, v=value: v, authorization_id="lease-vpn")
            obs = collector.collect("preflight")
            self.assertEqual(obs["vpn"]["android_app_policy"], expected)
            self.assertEqual(obs["vpn"]["status"], "observed" if expected == "established" else "unknown")
            self.assertEqual(
                obs["vpn"]["default_route_via_vpn"],
                True if expected == "established" else None,
            )
            self.assertNotIn(SECRET_WINDOW_TITLE, json.dumps(obs))
            self.assertNotIn(SECRET_SSID, json.dumps(obs))

    def test_liveness_requires_both_controls_and_never_implies_probe(self) -> None:
        cases = [
            (True, "passed", "passed", "passed"),
            ({"status": "passed", "dns": "passed", "external_tcp": "passed"}, "passed", "passed", "passed"),
            ({"status": "passed", "dns": "passed", "external_tcp": "unknown"}, "unknown", "passed", "unknown"),
            ({"status": "passed", "dns": "failed", "external_tcp": "passed"}, "failed", "failed", "passed"),
            ({"status": "failed", "dns": "passed", "external_tcp": "passed"}, "failed", "passed", "passed"),
            ({"status": "passed", "dns": "passed"}, "unknown", "unknown", "unknown"),
            (SECRET_SSID, "unknown", "unknown", "unknown"),
        ]
        for value, status, dns, tcp in cases:
            collector, _, _ = make_collector(liveness_probe=lambda ctx, v=value: v)
            obs = collector.collect("preflight")
            self.assertEqual(obs["internet"], {"status": status, "dns": dns, "external_tcp": tcp})
            self.assertNotIn(SECRET_SSID, json.dumps(obs))
        collector, _, _ = make_collector(with_observers=False)
        self.assertEqual(collector.collect("preflight")["sources"]["callbacks"]["liveness"]["reason"], "not_injected")

    def test_constructor_validation(self) -> None:
        base = {"android_runner": lambda a, t: None, "windows_runner": lambda: {}}
        with self.assertRaises(ValueError):
            lc.LiveCollector(adb=" ", **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(serial="-bad", **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(sample_timeout_s=0, **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(callback_timeout_s=float("nan"), **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(android_command_timeout_s=float("inf"), **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(mobile_resample_delay_s=-1, **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(max_thermal_level=True, **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(ap_observers=[], **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(ap_observers={"android": "not-callable"}, **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(foreground_observers=[], **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(foreground_observers={"windows": "not-callable"}, **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(authorization_id="", **base)
        with self.assertRaises(ValueError):
            lc.LiveCollector(clock=None, **base)

    def test_command_surface_is_passive_and_bounded(self) -> None:
        for remote in lc.ALLOWED_REMOTE_COMMANDS:
            joined = " ".join(remote).lower()
            self.assertNotIn("pm grant", joined)
            self.assertNotIn("pm revoke", joined)
            self.assertNotIn("am start", joined)
            self.assertNotIn("settings put", joined)
            self.assertNotIn("cmd wifi connect", joined)
            self.assertNotIn("svc ", joined)
            self.assertNotIn("reboot", joined)
            self.assertNotIn("wifi-direct", joined)
            self.assertNotIn("p2p", joined)
            for token in (";", "|", "&", ">", "<", "$", chr(96)):
                self.assertFalse(any(token in part for part in remote))
        self.assertEqual(len(lc.ALLOWED_REMOTE_COMMANDS), 11)
        # No lease issuance or network/socket module is used by the collector.
        source = (HERE / "direct_live_collector.py").read_text(encoding="utf-8")
        for forbidden in ("issue_role_lease(", "import socket", "from socket", "urllib.request", "http.client", "requests."):
            self.assertNotIn(forbidden, source)


class B0SummaryTests(unittest.TestCase):
    def test_b0_summary_consistent_with_fixture_evidence(self) -> None:
        collector, _, clock = make_collector()
        report = collector.run_b0(2, interval_s=0.25)
        self.assertEqual(report["collected_samples"], 2)
        self.assertEqual(report["sample_interval_ms"], 250)
        self.assertGreater(report["total_duration_ms"], 0)
        self.assertGreaterEqual(report["total_duration_ms"], 250)
        expected_total = sum(o["duration_ms"] for o in report["observations"]) + 250
        self.assertAlmostEqual(report["total_duration_ms"], expected_total, delta=1)
        self.assertGreaterEqual(len(clock.sleeps), 1)
        self.assertIn(0.25, clock.sleeps)
        summary = report["summary"]
        self.assertTrue(summary["baseline_consistent"], summary["blockers"])
        self.assertEqual(summary["blocker_count"], 0)
        self.assertTrue(summary["persistence"]["android"]["persistent_across_samples"])
        self.assertTrue(summary["persistence"]["windows"]["persistent_across_samples"])
        self.assertTrue(summary["stable_across_samples"]["sta_android"])
        self.assertTrue(summary["stable_across_samples"]["sta_windows"])
        self.assertTrue(summary["stable_across_samples"]["routes_android"])
        self.assertTrue(summary["stable_across_samples"]["routes_windows"])
        self.assertEqual(summary["durations_ms"]["samples"][0], report["observations"][0]["duration_ms"])
        self.assertTrue(all("lease" not in o for o in report["observations"]))
        self.assertEqual(report["limits"]["mobile_resample_delay_ms"], 50)
        self.assertEqual(report["limits"]["callback_timeout_ms"], 500)
        self.assertEqual(report["limits"]["sample_timeout_ms"], 5000)

    def test_b0_detects_changed_sta_route(self) -> None:
        ap_calls = {"n": 0}

        def changing_ap(context: dict[str, Any]) -> dict[str, Any]:
            data = ap_observer(context)
            if context["platform"] == "android":
                ap_calls["n"] += 1
                if ap_calls["n"] >= 2:
                    data["channel"] = 149
            return data

        win_calls = {"n": 0}

        def changing_route() -> dict[str, Any]:
            win_calls["n"] += 1
            data = copy.deepcopy(WINDOWS)
            if win_calls["n"] >= 2:
                for item in data["routes4"]["value"]:
                    if item["DestinationPrefix"].endswith("/1"):
                        item["NextHop"] = "10.9.0.1"
            return data

        collector, _, _ = make_collector(ap_observers={"android": changing_ap, "windows": ap_observer})
        collector._windows_runner = changing_route
        report = collector.run_b0(2, interval_s=0.0)
        self.assertFalse(report["summary"]["stable_across_samples"]["sta_android"])
        self.assertFalse(report["summary"]["stable_across_samples"]["routes_windows"])
        self.assertTrue(report["summary"]["stable_across_samples"]["sta_windows"])
        self.assertTrue(report["summary"]["stable_across_samples"]["routes_android"])
        self.assertTrue(report["summary"]["blockers"])

    def test_timeout_observation_never_raises_or_leaks(self) -> None:
        collector, _, _ = make_collector(
            sample_timeout_s=0.0001,
            windows_runner=lambda: (_ for _ in ()).throw(RuntimeError("SECRET")),
            android_command_timeout_s=0.0001,
            callback_timeout_s=0.0001,
        )
        obs = collector.collect("preflight")
        self.assertEqual(obs["phase"], "preflight")
        self.assertFalse(obs["monitoring"]["android"]["ready"])
        self.assertFalse(obs["monitoring"]["windows"]["ready"])
        self.assertEqual(obs["vpn"]["status"], "unknown")
        self.assertEqual(obs["routes"]["status"], "unknown")
        self.assertNotIn("SECRET", json.dumps(obs))


if __name__ == "__main__":
    unittest.main(verbosity=2)
