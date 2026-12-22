"""Private FastShare device-lab coordinator. No standalone radio/approval CLI.

The radio lease authorizes association only. File consent must be separately
confirmed by the operator and by both active lab monitors/services (actual UI
visibility is optional diagnostics). The same paired path must remain live
while waiting for the offer and through counter collection.
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import threading
import time

from direct_android_transport import (ANDROID_REMOTE_SESSION_SCRIPT, AndroidRunAsUsbSession,
                                      AndroidUsbClockSession, android_remote_session_tokens)
from direct_bridge import DirectBridgeSupervisor, AndroidRunAsBridgeTransport, WindowsDirectBridgeTransport
from direct_fast_monitor import DIRECT_LAB_FOREGROUND_APP

from direct_file_session import ENDS, FileConsent, FileSession, Pair, Stop, require
from direct_ledger import Ledger


def calibrated_monitor(*, adb_path, serial, windows_pid):
    """Use only the lab active monitor and paired clock bounds before activation."""
    from direct_fast_monitor import FastMonitorPolicy, build_fast_monitor
    manager = build_fast_monitor(
        active_mode=True,
        adb_path=adb_path, android_serial=serial, interval_ms=25, windows_interval_ms=75,
        # Six minutes of samples at 75 ms covers warm-up and a 180 s lease.
        windows_samples=4800,
        windows_policy=FastMonitorPolicy(startup_timeout_ms=38000, clock_uncertainty_ms=20),
        policy=FastMonitorPolicy(startup_timeout_ms=6000, clock_uncertainty_ms=20),
        windows_foreground_pid=windows_pid, windows_foreground_app_path=DIRECT_LAB_FOREGROUND_APP,
        windows_verify_association=True, android_builtin_read=True)
    clock = AndroidUsbClockSession(adb_path=adb_path, serial=serial)
    try:
        manager.guards["android"].calibrate(lambda: clock.read_uptime(2), 10)
        tick = ctypes.WinDLL("kernel32").GetTickCount64
        tick.restype = ctypes.c_uint64
        manager.guards["windows"].calibrate(tick, 16)
    finally:
        clock.close()
    return manager


class LabVpnPolicy:
    """Bind the foreground app's VPN + default route checks to its USB UID.

    The native guard accepts a monitor frame only if *all* checks are true.
    Its input comes from the lab UID's private mailbox. The independent
    platform collector must still validate the VPN underlay and route state.
    """
    def __init__(self, manager, *, serial, adb_path):
        from direct_fast_monitor import AndroidMonitorConsumer
        from direct_android_transport import validate_usb_serial
        import subprocess
        import re
        validate_usb_serial(serial)
        guard = manager.guards["android"]
        package = "com.fastshare.app.directlab"
        prefix = [adb_path, "-d", "-s", serial, "shell"]
        require(type(guard.consumer) is AndroidMonitorConsumer
                and guard.consumer.args[:-1] == prefix + ["run-as", package, "sh", "-c"]
                and guard._clock_offset_ms is not None
                and getattr(guard, "active_mode", None) is True, "unverified_monitor")
        def read(*args):
            return subprocess.check_output(prefix + list(args), timeout=3, text=True,
                                           stderr=subprocess.DEVNULL).strip()
        require(read("getprop", "ro.serialno") == serial, "device_changed")
        uid = read("run-as", package, "id", "-u")
        require(re.fullmatch(r"[1-9][0-9]{4,8}", uid) and
                read("cmd", "package", "list", "packages", "--user", "0", "-U", package)
                == f"package:{package} uid:{uid}", "package_uid_changed")
        self.guard = guard
        self.uid = uid
        self.last = 0

    def __call__(self, context):
        if context.get("platform") != "android":
            return {"status": "unknown"}
        sample = self.guard.current_sample()
        # A stale duplicate (including 264 ms) is never proof by itself. Only
        # while the current sample is live inside its 500 ms guard lifetime
        # may we wait once for a newly published replacement: any duplicate of
        # the last proof, or a near-expiry frame at/after 190 ms. The wait is
        # capped at 150 ms and cannot cross this original sample's 500 ms
        # deadline, keeping the callback under the provider's 200 ms bound.
        now = time.monotonic()
        age = now - sample[1] if sample else None
        if (sample and self.guard.healthy and sample[0] >= self.last
                and 0 <= age < .500
                and (sample[0] == self.last or age >= .190)):
            # The Android collector ticks every 100 ms. Allow one full tick
            # plus the 50 ms publisher interval, capped by the original
            # sample's remaining 500 ms lifetime.
            previous_seq, previous_at = sample[0], sample[1]
            original_deadline = previous_at + .500
            wait_timeout = min(.150, original_deadline - now)
            sample = self.guard.wait_for_next_sample(previous_seq, wait_timeout)
            after_wait = time.monotonic()
            # A replacement must advance the sequence and original timestamp,
            # remain healthy, finish inside the original 500 ms lifetime, and
            # be fresh at <250 ms. Never re-date verified_at to callback time.
            if (not sample or not self.guard.healthy
                    or after_wait >= original_deadline
                    or sample[0] <= previous_seq or sample[0] <= self.last
                    or sample[1] <= previous_at
                    or not 0 <= after_wait - sample[1] < .25):
                return {"status": "unknown"}
        if (not sample or not self.guard.healthy
                or sample[0] <= self.last or not 0 <= time.monotonic()-sample[1] < .25):
            return {"status": "unknown"}
        self.last = sample[0]
        return {"status": "observed", "target_uid_verified": True, "policy": "established",
                "uid": self.uid, "verified_at": sample[1]}


def _decode(text):
    if not text:
        return None
    require(len(text) <= 68000, "oversized_status")

    def unique(items):
        result = dict(items)
        require(len(result) == len(items), "duplicate_field")
        return result

    data = json.loads(text, object_pairs_hook=unique)
    require(isinstance(data, dict), "invalid_status")
    return data


class FileUsbSession(AndroidRunAsUsbSession):
    """Fixed private file mailbox, distinct from radio request/status."""
    def _remote_tokens(self):
        tokens = android_remote_session_tokens()
        command = ANDROID_REMOTE_SESSION_SCRIPT.replace(
            "/request.json", "/file-request.json").replace("/status.json", "/file-status.json")
        return tokens[:-1] + [shlex.quote(command)]


class AndroidChannel:
    def __init__(self, adb_path, serial, lab_apk_path=None):
        if lab_apk_path is not None:
            from direct_java_mailbox import AndroidJavaFileMailboxSession
            self.clock = self.pipe = AndroidJavaFileMailboxSession(
                lab_apk_path=lab_apk_path, adb_path=adb_path, serial=serial)
            return
        self.clock = AndroidUsbClockSession(adb_path=adb_path, serial=serial)
        self.pipe = FileUsbSession(adb_path=adb_path, serial=serial)

    def issued_ms(self):
        return self.clock.read_uptime(.25)

    def read(self):
        return _decode(self.pipe.read_status(.25))

    def write(self, request):
        self.pipe.write_request(json.dumps(request, separators=(",", ":")), .25)

    def close(self):
        try:
            self.pipe.close()
        finally:
            if self.clock is not self.pipe:
                self.clock.close()


class WindowsChannel:
    def __init__(self):
        self.root = Path(os.environ["LOCALAPPDATA"]) / "FastShare/direct-bridge"
        require(self.root.is_dir() and self.root.resolve() == self.root, "app_not_armed")
        self.request = self.root / "file-request.json"
        self.status = self.root / "file-status.json"
        self._tick = ctypes.WinDLL("kernel32").GetTickCount64
        self._tick.restype = ctypes.c_uint64

    def issued_ms(self):
        return self._tick()

    def read(self):
        try:
            require(not self.status.is_symlink(), "indirect_status")
            with self.status.open("rb") as stream:
                return _decode(stream.read(68001).decode("utf-8-sig"))
        except FileNotFoundError:
            return None

    def write(self, request):
        tmp = self.root / ("file-" + secrets.token_hex(16) + ".tmp")
        with tmp.open("x", encoding="ascii") as stream:
            json.dump(request, stream, separators=(",", ":"))
        try:
            if request["op"] in ("close", "cancel"):
                os.replace(tmp, self.request)
            else:
                # On Windows rename fails if the destination still exists.
                tmp.rename(self.request)
        finally:
            tmp.unlink(missing_ok=True)

    def close(self):
        pass


def peer_reference(session, config, serial, selected_aep):
    """Correlate an independently authenticated peer selection; never auto-select."""
    fields = [session, config, serial, selected_aep]
    require(all(type(s) is str and s and "\x00" not in s for s in fields), "peer_identity")
    return hashlib.sha256("\x00".join(fields).encode()).hexdigest()


class LiveFile:
    """One-use wrapper around a separately authorized radio supervisor.

    The caller must authenticate the selected OS pairing and USB device before
    prepare. No public defaults, fabricated monitor samples or automatic approval.
    """
    def __init__(self, bridge, consent, ledger, *, serial, adb_path, confirm_selection):
        require(isinstance(bridge, DirectBridgeSupervisor) and isinstance(consent, FileConsent)
                and isinstance(ledger, Ledger) and ledger.config == consent.config, "configuration")
        require(bridge.session == consent.session and bridge.config == consent.config, "binding")
        require(bridge._fast_monitor_required and bridge._fast_monitor is not None, "monitor")
        android, windows = (bridge._transports[k] for k in ENDS)
        require(isinstance(android, AndroidRunAsBridgeTransport) and android._serial == serial
                and android._adb_path == adb_path and android._session is not None, "usb_identity")
        require(isinstance(windows, WindowsDirectBridgeTransport)
                and "--verify-association" in windows._host_args
                and str(DIRECT_LAB_FOREGROUND_APP) in windows._host_args, "windows_identity")
        expected = peer_reference(consent.session, consent.config, serial, bridge._windows_peer_id)
        require(expected == consent.peer_reference, "selection_changed")
        require(callable(confirm_selection) and confirm_selection(consent, serial, bridge._windows_peer_id)
                is True, "selection_unconfirmed")
        require(0 < consent.expires-time.monotonic() <= 180, "expired")
        ledger.totals()  # A missing or unreadable ledger blocks before radio activation.
        self.bridge, self.consent = bridge, consent
        self.channels = {"windows": WindowsChannel(), "android": AndroidChannel(adb_path, serial, android._lab_apk_path)}
        self.file = FileSession(consent, ledger, self.channels, recheck=self._still_valid)
        self.used = False
        self.done = threading.Event()
        self.report = None

    def _still_valid(self, pair):
        # IPC and durable reservations can block. Recheck the live path at
        # dispatch without substituting new times into an old observation.
        path = self.bridge.current_path()
        if path is None or self.done.is_set():
            return False
        _, _, samples, guards = path
        for i, end in enumerate(ENDS):
            if guards[end][0] < pair.sequences[i]:
                return False
            for key in ("group_member", "interface_index", "local_ip", "peer_ip",
                        "frequency_mhz", "route_check"):
                if samples[end][2].get(key) != pair.evidence[end].get(key):
                    return False
        return True

    def _radio(self):
        try:
            self.report = self.bridge.run()
        finally:
            self.done.set()

    def run(self):
        require(not self.used, "already_used")
        self.used = True
        thread = threading.Thread(target=self._radio, name="direct-file-association")
        last = None
        result = None
        try:
            require(self.consent.expires > time.monotonic(), "expired")
            # Resolve startup and clock failures before the radio lease begins.
            channel = self.channels["android"]
            if isinstance(channel, AndroidChannel):
                channel.clock.read_uptime(3)
                channel.pipe.read_status(3)
                self.bridge._transports["android"].read_issued_ms()
            thread.start()
            while not self.done.wait(.005):
                now = time.monotonic()
                require(now < self.consent.expires, "consent_expired")
                status = self.bridge.status()
                require(not status["failure"] and not status["fast_monitor_failure"], "radio_fault")
                if last is not None:
                    require(now - self.file.last_pair.oldest < .5, "file_gap")
                path = self.bridge.current_path()
                if path is None:
                    require(last is None, "path_lost")
                    continue
                oldest, observation, samples, guards = path
                seqs = tuple(guards[k][0] for k in ENDS)
                current = (observation, *seqs, *(samples[k][1] for k in ENDS))
                if last is not None:
                    require(all(a >= b for a, b in zip(current, last)), "sequence_regression")
                    if any(a == b for a, b in zip(current, last)):
                        continue
                pair = Pair(self.consent.session, self.consent.config, self.consent.peer_reference,
                            oldest, seqs, {k: samples[k][2] for k in ENDS}, True)
                result = self.file.advance(pair)
                last = current
                if result:
                    require(self.bridge.finish(), "finish_refused")
                    break
        finally:
            if not result:
                self.bridge.cancel("file_stopped")
            try:
                self.file.stop()
            finally:
                for channel in self.channels.values():
                    channel.close()
                if thread.ident is not None:
                    thread.join(130)
        require(result and self.done.is_set() and self.report and self.report["ok"] is True
                and self.report["bridge"]["cleanup"]["cleanup_verified"] is True
                and self.report["restoration"]["verified"] is True,
                "transfer_or_restoration_unverified")
        return result
