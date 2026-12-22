import copy
import json
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import direct_preservation_live as dpl
import direct_restoration as dr

SECRET_PAIRED = "WiFiDirect#SECRET-PAIR-ID-7f3a"
SECRET_IFACE = "SECRET-IFACE-GUID-91b2"
SECRET_PGROUP_NAME = "DIRECT-SECRET-AndroidGroup-a1"
SECRET_PGROUP_ADDR = "02:aa:bb:cc:dd:ee"


def windows_clean(**overrides):
    out = {
        "status": "observed",
        "paired": [SECRET_PAIRED],
        "interfaces": [],
    }
    out.update(overrides)
    return out


def android_clean(**overrides):
    out = {
        "status": "observed",
        "group_active": False,
        "group_formed": False,
        "listen": False,
        "discovery": False,
        "persistent_groups": [],
    }
    out.update(overrides)
    return out


def android_dump(
    *,
    group_formed=False,
    group_line="mGroup null",
    groups_block="",
    listen=False,
    discovery=False,
    extra="",
):
    return (
        "WifiP2pService:\n"
        " total records=1\n"
        " curState=P2pDisabledState\n"
        f"mWifiP2pInfo groupFormed: {'true' if group_formed else 'false'} "
        f"isGroupOwner: false groupOwnerIpAddress: none\n"
        f"{group_line}\n"
        "mSavedPeerConfig \n"
        " address: \n"
        "mGroups \n"
        f"{groups_block}"
        "mExternalGatewayAddress null\n"
        "\n"
        "WifiP2pMetrics:\n"
        f"mAutonomousGroup true\n"
        f"mDiscoveryStarted {'true' if discovery else 'false'}\n"
        f"mListenStarted {'true' if listen else 'false'}\n"
        f"mDetailedState IDLE\n"
        f"{extra}"
        "isP2pGcNetworkAgentEnabled false\n"
    )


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


class ObserverFixture(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.holder = {
            "windows": windows_clean(),
            "android": android_clean(),
            "windows_calls": 0,
            "android_calls": 0,
        }
        self.observer = None

    def tearDown(self):
        if self.observer is not None:
            self.observer.close()

    def make_observer(self, **overrides):
        def windows_probe():
            self.holder["windows_calls"] += 1
            value = self.holder["windows"]
            if callable(value):
                value = value()
            return copy.deepcopy(value)

        def android_probe():
            self.holder["android_calls"] += 1
            value = self.holder["android"]
            if callable(value):
                value = value()
            return copy.deepcopy(value)

        kwargs = dict(
            windows_probe=windows_probe,
            android_probe=android_probe,
            background=False,
            callback_wait_s=0.02,
            max_sample_age_s=5.0,
            windows_probe_timeout_s=0.2,
            android_probe_timeout_s=0.2,
            clock=self.clock.monotonic,
            wall_clock=lambda: self.clock.now + 1_700_000_000.0,
        )
        kwargs.update(overrides)
        self.observer = dr.PhysicalRestorationObserver(**kwargs)
        return self.observer

    def prepared(self, **overrides):
        observer = self.make_observer(**overrides)
        self.assertTrue(observer.prepare_baseline(), observer.report())
        return observer

    def post_sample(self, observer, advance=1.0):
        if observer._post_boundary is None:
            observer.mark_cleanup_complete()
        self.clock.advance(advance)
        result = observer.sample_once()
        return result

    def restoration(self, observer):
        return observer({"phase": "restoration", "run_id": "run-test"})


class AndroidDumpParserTests(unittest.TestCase):
    def test_clean_real_shape_dump_is_observed_clean(self):
        evidence = dr.parse_android_wifip2p(android_dump(), salt="01" * 32)
        self.assertEqual(evidence["status"], "observed")
        self.assertFalse(evidence["group_active"])
        self.assertFalse(evidence["group_formed"])
        self.assertFalse(evidence["listen"])
        self.assertFalse(evidence["discovery"])
        self.assertEqual(evidence["persistent_groups"], [])

    def test_active_group_listen_and_discovery_are_parsed(self):
        active_block = (
            "networkName: DIRECT-SECRET-Group\n"
            " isGroupOwner: true\n"
            f" deviceAddress: {SECRET_PGROUP_ADDR}\n"
            " clientList: \n"
        )
        evidence = dr.parse_android_wifip2p(
            android_dump(
                group_formed=True,
                group_line="mGroup " + "networkName: DIRECT-SECRET-Group\n isGroupOwner: true\n",
                listen=True,
                discovery=True,
            ),
            salt="02" * 32,
        )
        self.assertEqual(evidence["status"], "observed")
        self.assertTrue(evidence["group_active"])
        self.assertTrue(evidence["group_formed"])
        self.assertTrue(evidence["listen"])
        self.assertTrue(evidence["discovery"])
        self.assertNotIn("SECRET", json.dumps(evidence))
        self.assertIn("networkName", active_block)  # fixture sanity only

    def test_persistent_groups_are_private_salted_tokens(self):
        block = (
            "networkName: " + SECRET_PGROUP_NAME + "\n"
            " isGroupOwner: true\n"
            f" deviceAddress: {SECRET_PGROUP_ADDR}\n"
            " clientList: \n"
            "\n"
            "networkName: DIRECT-OTHER\n"
            " isGroupOwner: false\n"
            " deviceAddress: 00:11:22:33:44:55\n"
        )
        one = dr.parse_android_wifip2p(android_dump(groups_block=block), salt="03" * 32)
        two = dr.parse_android_wifip2p(android_dump(groups_block=block), salt="03" * 32)
        other_salt = dr.parse_android_wifip2p(android_dump(groups_block=block), salt="04" * 32)
        self.assertEqual(one["status"], "observed")
        self.assertEqual(len(one["persistent_groups"]), 2)
        self.assertEqual(one["persistent_groups"], two["persistent_groups"])
        self.assertNotEqual(one["persistent_groups"], other_salt["persistent_groups"])
        blob = json.dumps(one)
        self.assertNotIn(SECRET_PGROUP_NAME, blob)
        self.assertNotIn(SECRET_PGROUP_ADDR, blob)
        self.assertNotIn("DIRECT-OTHER", blob)
        # Changed persistent pairing changes tokens.
        changed = dr.parse_android_wifip2p(
            android_dump(groups_block=block.replace(SECRET_PGROUP_NAME, "DIRECT-CHANGED")),
            salt="03" * 32,
        )
        self.assertNotEqual(one["persistent_groups"], changed["persistent_groups"])

    def test_missing_or_ambiguous_dump_is_unknown(self):
        clean = android_dump()
        cases = {
            "empty": "",
            "no_service": clean.replace("WifiP2pService:", "OtherService:"),
            "no_info": clean.replace(
                "mWifiP2pInfo groupFormed: false isGroupOwner: false groupOwnerIpAddress: none\n", ""
            ),
            "duplicate_info": clean + "mWifiP2pInfo groupFormed: false isGroupOwner: false\n",
            "no_group": clean.replace("mGroup null\n", ""),
            "no_groups": clean.replace("mGroups \n", ""),
            "duplicate_group": clean + "mGroup null\n",
            "no_listen": clean.replace("mListenStarted false\n", ""),
            "no_discovery": clean.replace("mDiscoveryStarted false\n", ""),
            "duplicate_listen": clean + "mListenStarted false\n",
            "group_inconsistent": android_dump(group_formed=True, group_line="mGroup null"),
            "group_inconsistent2": android_dump(group_formed=False, group_line="mGroup networkName: X"),
            "group_empty_block": android_dump(group_formed=True, group_line="mGroup \n"),
            "groups_inline": android_dump(groups_block="", extra="").replace(
                "mGroups \n", "mGroups something-unexpected\n"
            ),
            "groups_malformed": android_dump(groups_block="unexpected persistent text\n"),
            "group_missing_name": android_dump(groups_block="networkName: \n isGroupOwner: true\n"),
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                result = dr.parse_android_wifip2p(text, salt="05" * 32)
                self.assertEqual(result["status"], "unknown", (name, result))
                self.assertNotIn("SECRET", json.dumps(result))

    def test_invalid_type_is_unknown(self):
        self.assertEqual(dr.parse_android_wifip2p(None)["status"], "unknown")


class ObserverRestorationTests(ObserverFixture):
    def test_clean_restoration_passes_with_empty_evidence(self):
        observer = self.prepared()
        self.assertEqual(self.post_sample(observer)["status"], "observed")
        result = self.restoration(observer)
        self.assertEqual(result["status"], "observed")
        self.assertIsNone(result["reason"])
        self.assertEqual(result["direct_residuals"], {"android": [], "windows": []})
        self.assertEqual(result["trial_pairings_present"], [])
        self.assertIsInstance(result["observed_at"], float)
        self.assertEqual(result["observed_at"], observer._latest_sample.started_at)
        self.assertGreaterEqual(result["observed_at"], 100.0)

    def test_pre_callback_provider_accepts_and_tokenizes_evidence(self):
        observer = self.prepared()
        self.post_sample(observer)
        provider = dpl.PreservationLiveProvider(
            restoration_observer=observer, callback_timeout_s=0.2,
            clock=self.clock.monotonic, run_id="test"
        )
        try:
            started_real = time.monotonic()
            restoration, _started = provider._collect_restoration("restoration")
            elapsed = time.monotonic() - started_real
            self.assertEqual(restoration["status"], "observed")
            self.assertEqual(restoration["direct_residuals"], {"android": [], "windows": []})
            self.assertEqual(restoration["trial_pairings_present"], [])
            self.assertLess(elapsed, 0.2)
        finally:
            provider.close()

    def test_windows_pairing_change_is_trial_pairing_not_identifier(self):
        observer = self.prepared()
        self.holder["windows"] = windows_clean(paired=[SECRET_PAIRED, "WiFiDirect#SECRET-ADDED"])
        self.post_sample(observer)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["direct_residuals"], {"android": [], "windows": []})
        self.assertEqual(result["trial_pairings_present"], ["windows:paired_aep_changed"])
        blob = json.dumps(result) + json.dumps(observer.report()) + repr(observer)
        for secret in (SECRET_PAIRED, "SECRET-ADDED", SECRET_IFACE, SECRET_PGROUP_NAME):
            self.assertNotIn(secret, blob)

    def test_android_persistent_group_change_is_trial_pairing(self):
        self.holder["android"] = android_clean(persistent_groups=["hashed-pg-a"])
        observer = self.prepared()
        self.holder["android"] = android_clean(persistent_groups=["hashed-pg-b"])
        self.post_sample(observer)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["trial_pairings_present"], ["android:persistent_groups_changed"])

    def test_android_active_group_listen_discovery_are_direct_residuals(self):
        observer = self.prepared()
        cases = (
            ({"group_active": True, "group_formed": True}, ["group_active"]),
            ({"listen": True}, ["listen_active"]),
            ({"discovery": True}, ["discovery_active"]),
            (
                {"group_active": True, "group_formed": True, "listen": True, "discovery": True},
                ["discovery_active", "group_active", "listen_active"],
            ),
        )
        for overrides, expected in cases:
            with self.subTest(overrides=overrides):
                # Re-prepare clean baseline for each case.
                if observer._baseline_status == "ready":
                    observer.close()
                self.holder["android"] = android_clean()
                observer = self.prepared()
                self.holder["android"] = android_clean(**overrides)
                self.post_sample(observer)
                result = self.restoration(observer)
                self.assertEqual(result["status"], "observed")
                self.assertEqual(result["direct_residuals"]["android"], expected)
                self.assertEqual(result["direct_residuals"]["windows"], [])

    def test_windows_interface_active_and_state_change_are_direct_residuals(self):
        observer = self.prepared()
        self.holder["windows"] = windows_clean(interfaces=[{
            "id": SECRET_IFACE, "status": "Up", "connected": True, "virtual": True,
        }])
        self.post_sample(observer)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "observed")
        self.assertIsInstance(result["observed_at"], float)
        self.assertEqual(
            result["direct_residuals"]["windows"],
            ["direct_interface_active", "direct_interface_state_changed"],
        )
        self.assertNotIn(SECRET_IFACE, json.dumps(result) + json.dumps(observer.report()))

    def test_windows_disconnected_virtual_interface_change_is_residual(self):
        observer = self.prepared()
        self.holder["windows"] = windows_clean(interfaces=[{
            "id": SECRET_IFACE, "status": "Disconnected", "connected": False, "virtual": True,
        }])
        self.post_sample(observer)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["direct_residuals"]["windows"], ["direct_interface_state_changed"])

    def test_unchanged_disconnected_virtual_interface_in_baseline_allowed(self):
        interface = [{"id": SECRET_IFACE, "status": "Disconnected", "connected": False, "virtual": True}]
        self.holder["windows"] = windows_clean(interfaces=interface)
        observer = self.prepared()
        self.holder["windows"] = windows_clean(interfaces=interface)
        self.post_sample(observer)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["direct_residuals"], {"android": [], "windows": []})

    def test_baseline_with_active_direct_residual_is_rejected(self):
        self.holder["windows"] = windows_clean(interfaces=[{
            "id": SECRET_IFACE, "status": "Up", "connected": True, "virtual": True,
        }])
        observer = self.make_observer()
        self.assertFalse(observer.prepare_baseline())
        report = observer.report()
        self.assertEqual(report["baseline"]["status"], "invalid")
        self.assertEqual(report["baseline"]["reason"], "baseline_direct_residual")
        observer.mark_cleanup_complete()
        self.clock.advance(1.0)
        observer.sample_once()
        self.assertEqual(self.restoration(observer)["status"], "unknown")

    def test_missing_baseline_is_unknown(self):
        observer = self.make_observer()
        observer.mark_cleanup_complete()
        self.clock.advance(1.0)
        observer.sample_once()
        result = self.restoration(observer)
        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["direct_residuals"])
        self.assertIsNone(result["trial_pairings_present"])
        self.assertNotIn("observed_at", result)

    def test_probe_error_and_malformed_evidence_are_unknown(self):
        observer = self.prepared()

        def boom():
            raise RuntimeError("secret exception text " + SECRET_PAIRED)

        self.holder["windows"] = boom
        self.post_sample(observer)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "windows_probe_error")
        self.assertNotIn("secret exception", json.dumps(result))

        # Next sample is clean; then malformed newer sample must not fall back.
        self.holder["windows"] = windows_clean()
        self.clock.advance(1.0)
        observer.sample_once()
        self.assertEqual(self.restoration(observer)["status"], "observed")
        self.holder["windows"] = {"status": "observed", "paired": "not-a-list", "interfaces": []}
        self.clock.advance(1.0)
        observer.sample_once()
        result = self.restoration(observer)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "windows_probe_invalid")

    def test_probe_unknown_reason_is_preserved_and_no_identifiers(self):
        observer = self.prepared()
        self.holder["android"] = {"status": "unknown", "reason": "android_service_missing",
                                  "raw": SECRET_PAIRED}
        self.post_sample(observer)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "android_service_missing")
        self.assertNotIn(SECRET_PAIRED, json.dumps(result) + json.dumps(observer.report()))

    def test_probe_timeout_is_bounded_latched_and_does_not_leak(self):
        observer = self.prepared(windows_probe_timeout_s=0.1)
        release = threading.Event()
        calls = {"windows": 0}

        def slow_windows():
            calls["windows"] += 1
            release.wait(0.5)
            return windows_clean()

        self.holder["windows"] = slow_windows
        start = time.monotonic()
        sample = self.post_sample(observer)
        elapsed = time.monotonic() - start
        self.assertEqual(sample["status"], "unknown")
        self.assertEqual(sample["reason"], "windows_timeout")
        self.assertLess(elapsed, 0.25)
        self.assertEqual(observer.report()["probe_latches"]["windows"], "windows_timeout")
        result = self.restoration(observer)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "windows_timeout")
        first_calls = calls["windows"]
        self.clock.advance(1.0)
        observer.sample_once()
        self.assertEqual(calls["windows"], first_calls)
        release.set()

    def test_pre_cleanup_sample_is_never_reused_even_if_completed_after_boundary(self):
        observer = self.make_observer()
        self.assertTrue(observer.prepare_baseline())

        def sample_spans_boundary():
            self.clock.advance(10.0)
            return windows_clean()

        # The pre-cleanup sample starts at t=100 and completes at t=110.
        self.holder["windows"] = sample_spans_boundary
        started_at = self.clock.now
        self.assertEqual(observer.sample_once()["status"], "observed")
        self.clock.advance(1.0)
        # Boundary t=105 is after the sample STARTED, even though it completed at 125.
        observer.mark_cleanup_complete(timestamp=started_at + 5.0)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "restoration_sample_pending")
        # A sample started after the boundary qualifies.
        self.holder["windows"] = windows_clean()
        self.clock.advance(1.0)
        observer.sample_once()
        self.assertEqual(self.restoration(observer)["status"], "observed")

    def test_observed_at_is_original_sample_start_not_completion_or_callback_time(self):
        observer = self.prepared()
        observer.mark_cleanup_complete()
        self.clock.advance(1.0)
        started = self.clock.now

        def slow_windows():
            self.clock.advance(2.0)
            return windows_clean()

        self.holder["windows"] = slow_windows
        observer.sample_once()
        self.clock.advance(1.0)
        self.assertGreater(self.clock.now, started + 2.0)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["observed_at"], started)
        completed = observer._latest_sample.completed_at
        self.assertLess(result["observed_at"], completed)
        self.assertLess(result["observed_at"], self.clock.now)

    def test_unknown_watcher_dirty_is_fail_closed(self):
        observer = self.prepared()
        self.holder["windows"] = {"status": "unknown", "reason": "paired_watcher_dirty"}
        self.post_sample(observer)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "paired_watcher_dirty")
        self.assertIsNone(result["direct_residuals"])

    def test_enormously_late_callback_is_stale(self):
        observer = self.prepared()
        self.post_sample(observer)
        self.clock.advance(6.0)
        result = self.restoration(observer)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "restoration_sample_stale")

    def test_callback_wait_budget_is_below_0_2s(self):
        observer = self.prepared(callback_wait_s=0.1)
        observer.mark_cleanup_complete()
        start = time.monotonic()
        result = self.restoration(observer)
        elapsed = time.monotonic() - start
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "restoration_sample_missing")
        self.assertLess(elapsed, 0.2)

    def test_phase_and_context_validation(self):
        observer = self.prepared()
        self.assertEqual(observer({"phase": "during"})["reason"], "invalid_phase")
        self.assertEqual(observer(None)["reason"], "invalid_phase")
        self.assertEqual(observer({"phase": "restoration"})["reason"], "cleanup_boundary_missing")

    def test_redaction_report_has_no_tokens_only_counts_and_times(self):
        observer = self.prepared()
        self.holder["windows"] = windows_clean(
            paired=[SECRET_PAIRED],
            interfaces=[{"id": SECRET_IFACE, "status": "Up", "connected": True, "virtual": True}],
        )
        self.holder["android"] = android_clean(
            group_active=True, group_formed=True, discovery=True,
            persistent_groups=["hashed-secret-pg-token"],
        )
        self.post_sample(observer)
        result = self.restoration(observer)
        report = observer.report()
        blob = json.dumps({"result": result, "report": report}) + repr(observer)
        for secret in (SECRET_PAIRED, SECRET_IFACE, "hashed-secret-pg-token", SECRET_PGROUP_NAME):
            self.assertNotIn(secret, blob)
        self.assertEqual(report["last_result"]["android_residuals"], 2)
        self.assertEqual(report["last_result"]["windows_residuals"], 2)
        self.assertEqual(report["last_result"]["trial_pairings"], 1)


class ObserverBackgroundTests(ObserverFixture):
    def test_background_pending_returns_unknown_fast_then_ready(self):
        gate = threading.Event()
        started = threading.Event()
        first = {"baseline": True}

        def windows_probe():
            self.holder["windows_calls"] += 1
            if not first["baseline"]:
                started.set()
                gate.wait(2.0)
            return copy.deepcopy(self.holder["windows"])

        def android_probe():
            self.holder["android_calls"] += 1
            return copy.deepcopy(self.holder["android"])

        observer = self.make_observer(
            windows_probe=windows_probe,
            android_probe=android_probe,
            background=True,
            sample_interval_s=0.01,
        )
        self.assertTrue(observer.prepare_baseline())
        first["baseline"] = False
        observer.mark_cleanup_complete()
        self.assertTrue(started.wait(1.0))
        start = time.monotonic()
        pending = self.restoration(observer)
        elapsed = time.monotonic() - start
        self.assertEqual(pending["status"], "unknown")
        self.assertLess(elapsed, 0.2)
        self.assertTrue(observer.report()["background_running"])
        gate.set()
        self.assertTrue(observer.wait_ready(2.0), observer.report())
        result = self.restoration(observer)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["direct_residuals"], {"android": [], "windows": []})
        report = observer.report()
        self.assertTrue(report["latest_sample"]["post_cleanup"])
        self.assertIsNotNone(report["latest_sample"]["started_at_utc"])
        observer.close()
        observer.close()
        self.assertTrue(observer.report()["closed"])
        self.assertEqual(self.restoration(observer)["status"], "unknown")

    def test_start_background_and_mark_cleanup_complete_idempotent(self):
        observer = self.prepared(background=True, sample_interval_s=0.01)
        self.assertIs(observer.start(), observer)
        observer.start()
        observer.mark_cleanup_complete()
        self.assertTrue(observer.wait_ready(2.0), observer.report())
        self.assertEqual(self.restoration(observer)["status"], "observed")


class ObserverConfigTests(unittest.TestCase):
    def test_invalid_configuration_fails_closed(self):
        for kwargs in (
            dict(android_serial="emulator-5554"),
            dict(android_serial="192.168.1.2:5555"),
            dict(android_serial="bad serial"),
            dict(android_serial="a" * 80),
            dict(adb_path=""),
            dict(windows_probe="not-callable"),
            dict(android_probe="not-callable"),
            dict(windows_probe_timeout_s=0),
            dict(android_probe_timeout_s=-1),
            dict(helper_startup_timeout_s=0.1),
            dict(sample_interval_s=-1),
            dict(max_sample_age_s=0),
            dict(callback_wait_s=0.19),
            dict(background="yes"),
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(dr.RestorationConfigError):
                    dr.PhysicalRestorationObserver(**kwargs)

    def test_probe_helper_is_read_only_prewarmed_watcher_no_mutations(self):
        text = Path(dr.DEFAULT_WINDOWS_HELPER).read_text(encoding="utf-8")
        for expected in (
            "CreateWatcher",
            "0407d24e-53de-4c9a-9ba1-9ced54641188",
            "IsPaired:=System.StructuredQueryType.Boolean#True",
            "EnumerationCompleted",
            "StartupTimeoutMs",
            "OnAdded",
            "OnRemoved",
        ):
            self.assertIn(expected, text)
        for forbidden in (
            "PairAsync", "ConnectAsync", "StartDiscovery", "DiscoverPeers",
            "Get-NetAdapter", "Enable-PnpDevice", "Disable-PnpDevice",
            "Set-NetAdapter", "netsh wlan connect", "netsh wlan start",
        ):
            self.assertNotIn(forbidden, text)

    def test_import_has_no_side_effects_default_probe_not_called_until_sample(self):
        calls = {"windows": 0, "android": 0}

        def w():
            calls["windows"] += 1
            return windows_clean()

        def a():
            calls["android"] += 1
            return android_clean()

        observer = dr.PhysicalRestorationObserver(windows_probe=w, android_probe=a, background=True)
        self.assertEqual(calls, {"windows": 0, "android": 0})
        self.assertFalse(observer.report()["background_running"])
        observer.close()


if __name__ == "__main__":
    unittest.main()
