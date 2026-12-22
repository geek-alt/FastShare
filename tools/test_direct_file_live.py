"""Full coordinator with mock OS boundaries only. No device or radio commands."""
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

import direct_file_live as live
import test_direct_bridge as fixture
from direct_ledger import create
from test_direct_file_session import Channel, signed_fixture


class App(Channel):
    def __init__(self, end, pins, done, *, offer=None):
        super().__init__()
        self.end, self.pins, self.done = end, pins, done
        self.offer, self.offered = offer, False

    def write(self, request):
        super().write(request)
        op = request["op"]
        if op == "open":
            self.result = "pin " + self.pins[self.end]
        elif op == "start" and not request["send"]:
            self.result = "listening"
        elif op == "renew" and not request["send"] and self.offer is not None and not self.offered:
            self.offered = True
            self.result = self.offer
        elif op in ("renew", "start"):
            self.result = self.done
        elif op == "close":
            self.result = "ok"

    def close(self):
        pass


class LiveTests(unittest.TestCase):
    def test_radio_file_and_restoration(self):
        harness = fixture.TestFastMonitorSupervisorIntegration()
        monitor, _, _ = harness.make_fast_manager()
        bridge, _, _, android, windows = harness.make_supervisor(fast_monitor=monitor)
        size = 65536
        pins, done = signed_fixture(size)
        apps = {name: App(name, pins, done) for name in live.ENDS}
        for i, endpoint in enumerate((android, windows)):
            endpoint.evidence = dict(local_ip=f"192.168.49.{i+1}", peer_ip=f"192.168.49.{2-i}",
                                     interface_index=i+4, frequency_mhz=5180 if not i else None,
                                     route_check="matched", group_member=True, tx_bytes=1, rx_bytes=1)
        def advance(*_args):
            if any(c["op"] == "start" for c in apps["android"].commands):
                for ep in (android, windows):
                    ep.evidence.update(tx_bytes=size+1, rx_bytes=size+1)
            return fixture._FALLBACK
        android.transact_hook = advance
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"budget.sqlite"
            create(path)
            run = live.LiveFile.__new__(live.LiveFile)
            run.consent = live.FileConsent(bridge.session, bridge.config, "android", size,
                                           45000, time.monotonic()+5, "test-selected-peer")
            run.channels, run.bridge = apps, bridge
            run.file = live.FileSession(run.consent, live.Ledger(path, bridge.config), apps)
            run.report, run.used, run.done = None, False, threading.Event()
            result = run.run()
            self.assertTrue(result["signatures_verified"])
            self.assertTrue(run.report["ok"])
            self.assertTrue(run.report["bridge"]["cleanup"]["cleanup_verified"])
            self.assertIsNone(bridge.current_path())
            self.assertEqual(run.file.charge, size)
            self.assertNotIn(pins["windows"], json.dumps(result))
            with self.assertRaises(live.Stop):
                run.run()

    def test_selected_radio_file_and_restoration(self):
        harness = fixture.TestFastMonitorSupervisorIntegration()
        monitor, _, _ = harness.make_fast_manager()
        bridge, _, _, android, windows = harness.make_supervisor(fast_monitor=monitor)
        size = 65536
        name = "Holiday Photo 01.JPG"
        name_hex = name.encode("ascii").hex()
        digest = "cd" * 32
        pins, done = signed_fixture(size, name=name, digest=digest, sender="android")
        offer = f"offer {name_hex} {size}"
        apps = {end: App(end, pins, done, offer=offer) for end in live.ENDS}
        for i, endpoint in enumerate((android, windows)):
            endpoint.evidence = dict(local_ip=f"192.168.49.{i+1}", peer_ip=f"192.168.49.{2-i}",
                                     interface_index=i+4, frequency_mhz=5180 if not i else None,
                                     route_check="matched", group_member=True, tx_bytes=1, rx_bytes=1)
        def advance(*_args):
            if any(c["op"] == "start" for c in apps["android"].commands):
                for ep in (android, windows):
                    ep.evidence.update(tx_bytes=size+1, rx_bytes=size+1)
            return fixture._FALLBACK
        android.transact_hook = advance
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"budget.sqlite"
            create(path)
            run = live.LiveFile.__new__(live.LiveFile)
            run.consent = live.FileConsent(bridge.session, bridge.config, "android", size,
                                           45000, time.monotonic()+5, "test-selected-peer",
                                           name_hex=name_hex, sha256=digest)
            run.channels, run.bridge = apps, bridge
            run.file = live.FileSession(run.consent, live.Ledger(path, bridge.config), apps)
            run.report, run.used, run.done = None, False, threading.Event()
            result = run.run()
            self.assertEqual(result["sha256"], digest)
            self.assertEqual(result["bytes"], size)
            self.assertTrue(result["signatures_verified"])
            self.assertTrue(run.report["ok"])
            self.assertTrue(run.report["bridge"]["cleanup"]["cleanup_verified"])
            self.assertIsNone(bridge.current_path())
            self.assertEqual(run.file.charge, size)
            self.assertTrue(apps["windows"].offered)
            for app in apps.values():
                for request in app.commands:
                    self.assertEqual(request["name_hex"], name_hex)
                    self.assertEqual(request["sha256"], digest)
            with self.assertRaises(live.Stop):
                run.run()

    def test_clock_mapping_rejects_old_first_status(self):
        from test_direct_fast_monitor import GuardHarness, make_sample, FIXED_CLOCK
        from direct_fast_monitor import FastMonitorError
        h = GuardHarness(start=False)
        self.addCleanup(h.guard.close)
        h.guard.calibrate(lambda: 10000, 10)
        with self.assertRaises(FastMonitorError):
            h.guard.calibrate(lambda: 10000, 10)
        h.guard.start()
        h.emit(make_sample(sampled_ms=9200), FIXED_CLOCK)
        self.assertEqual(h.guard.report()["failure_reason"], "sample_stale")

    def test_clock_mapping_rejects_bad_intersection(self):
        from test_direct_fast_monitor import GuardHarness
        from direct_fast_monitor import FastMonitorError
        h = GuardHarness(start=False)
        self.addCleanup(h.guard.close)
        samples = iter([10000, 10500])
        with self.assertRaises(FastMonitorError):
            h.guard.calibrate(lambda: next(samples), 10, attempts=2)

    def test_mailbox_pair_is_separate_with_one_clock_each(self):
        apk = "/data/app/~~abc/com.fastshare.app.directlab-def/base.apk"
        radio = live.AndroidRunAsBridgeTransport(serial="USB-1", lab_apk_path=apk)
        data = live.AndroidChannel("adb", "USB-1", apk)
        self.addCleanup(radio.close)
        self.addCleanup(data.close)
        self.assertIs(data.pipe, data.clock)
        self.assertIs(radio._session, radio._clock_session)
        self.assertNotEqual(data.pipe.process_args(), radio._session.process_args())

    def test_strict_mailbox(self):
        with self.assertRaises(live.Stop):
            live._decode('{"seq":1,"seq":2}')
        with self.assertRaises(live.Stop):
            live._decode('x'*68001)
        self.assertIsNone(live._decode(None))

    def test_file_mailbox_cannot_write_radio_inbox(self):
        session = live.FileUsbSession(serial="USB-1")
        try:
            command = session.process_args()[-1]
            self.assertNotIn("/request.json", command)
            self.assertNotIn("/status.json", command)
            self.assertIn("/file-request.json", command)
            self.assertIn("/file-status.json", command)
        finally:
            session.close()

    def test_path_binding_includes_session_and_device(self):
        args = ["s", "B1-A", "serial", "id"]
        ref = live.peer_reference(*args)
        for i in range(len(args)):
            changed = list(args)
            changed[i] += "2"
            self.assertNotEqual(ref, live.peer_reference(*changed))


if __name__ == "__main__":
    unittest.main()
