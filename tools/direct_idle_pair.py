"""Measure paired idle native guards for the user-armed Windows lab worker.

Requires a live, fresh worker heartbeat in direct-bridge/worker.json; no UI
focus is required. No group, transfer, pairing or liveness requests.
"""
import argparse
import os
from pathlib import Path
import time

from direct_file_live import LabVpnPolicy, calibrated_monitor
from direct_lab_focus import windows_worker_active


def measure(serial, pid):
    if windows_worker_active(pid) is not True:
        raise RuntimeError("windows_worker_unverified")
    adb = str(Path(os.environ["ANDROID_HOME"], "platform-tools/adb.exe"))
    manager = calibrated_monitor(adb_path=adb, serial=serial, windows_pid=pid)
    policy = LabVpnPolicy(manager, adb_path=adb, serial=serial)
    paired = []
    previous = (0, 0)
    try:
        manager.start()
        if not manager.wait_ready(39):
            raise RuntimeError(manager.failure_reason or "monitor_not_ready")
        deadline = time.monotonic() + 20
        while len(paired) < 100:
            if not manager.healthy or time.monotonic() >= deadline:
                raise RuntimeError(manager.failure_reason or "observation_timeout")
            readings = tuple(manager.guards[k].current_sample() for k in ("android", "windows"))
            if all(readings) and all(s[0] > n for s, n in zip(readings, previous)):
                started = time.monotonic()
                proof = policy({"platform": "android"})
                returned = time.monotonic()
                latest = tuple(manager.guards[k].current_sample() for k in ("android", "windows"))
                if proof.get("policy") != "established":
                    print("UID proof unavailable: completed=%d initial_age_ms=%.1f callback_ms=%.1f advanced=%s"
                          % (len(paired), (started - readings[0][1]) * 1000,
                             (returned - started) * 1000,
                             bool(latest[0] and latest[0][0] > readings[0][0])))
                    raise RuntimeError(manager.failure_reason or "uid_proof_missing")
                if not manager.healthy or not all(latest):
                    raise RuntimeError(manager.failure_reason or "monitor_failed")
                # The policy may have consumed a newer Android sample. Like
                # qualification, retain the original age bound and measure the
                # latest verified pair, never counting that proof twice.
                now = time.monotonic()
                if any(not 0 <= now - s[1] < .500 for s in readings + latest):
                    raise RuntimeError("sample_stale")
                if any(b[0] < a[0] or b[1] < a[1] for a, b in zip(readings, latest)):
                    raise RuntimeError("sample_regressed")
                paired.append((now - min(s[1] for s in latest)) * 1000)
                previous = tuple(s[0] for s in latest)
            time.sleep(.005)
        if not manager.healthy:
            raise RuntimeError("monitor_failed")
        p99 = sorted(paired)[98]
        print("100 idle pairs: p99 %.1f ms; max %.1f ms" % (p99, max(paired)))
        for end, guard in manager.guards.items():
            report = guard.report()
            print(end, "max collection (ms):", report["latency"]["collection_ms"]["max"])
        if p99 > 250:
            raise RuntimeError("paired_latency_exceeded")
        print("Idle monitoring passed. No radio authorization or transfer.")
    finally:
        manager.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial", help="physical phone USB serial")
    parser.add_argument("pid", type=int, help="user-armed bin-direct-file/FastShare.exe PID matching live direct-bridge/worker.json")
    args = parser.parse_args()
    measure(args.serial, args.pid)
