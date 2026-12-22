import datetime as dt
import hashlib
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from direct_ledger import Ledger, create
from direct_file_session import ENDS, FileConsent, FileSession, Pair, Stop, fixture_hash, verify_result


class Channel:
    def __init__(self):
        self.commands = []
        self.result = None
        self.close_result = "ok"

    def issued_ms(self):
        return 42000

    def write(self, request):
        self.commands.append(request)
        self.result = self.close_result if request["op"] == "close" else None

    def read(self):
        if self.result is None:
            return None
        req = self.commands[-1]
        return dict(session=req["session"], seq=req["seq"], result=self.result)


class StaleChannel(Channel):
    def read(self):
        if self.commands and self.commands[-1]["op"] == "close":
            req = self.commands[-1]
            return dict(session=req["session"], seq=req["seq"] - 1, result="ok")
        return super().read()


class WrongSessionChannel(Channel):
    def read(self):
        if self.commands and self.commands[-1]["op"] == "close":
            req = self.commands[-1]
            return dict(session="22"*16, seq=req["seq"], result="ok")
        return super().read()


def signed_fixture(size, *, name="direct-test.bin", digest=None, sender="android"):
    now = dt.datetime.now(dt.timezone.utc)
    pins, keys, certs = {}, {}, {}
    for end in ENDS:
        key = ec.generate_private_key(ec.SECP256R1())
        keys[end] = key
        common = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, end)])
        cert = (x509.CertificateBuilder().subject_name(common).issuer_name(common)
                .serial_number(x509.random_serial_number()).public_key(key.public_key())
                .not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=1))
                .sign(key, hashes.SHA256()))
        certs[end] = cert.public_bytes(ser.Encoding.DER).hex()
        pins[end] = hashlib.sha256(key.public_key().public_bytes(
            ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
    receiver = next(end for end in ENDS if end != sender)
    if digest is None:
        digest = fixture_hash(size)
    text = "\n".join(["FastShare signed manifest v1", "ab"*16, certs[sender], certs[receiver],
                      "X25519", f"{name.encode('ascii').hex()} {size} {digest}", ""])
    for role, end in (("sender", sender), ("receiver", receiver)):
        sig = keys[end].sign(text.encode(), ec.ECDSA(hashes.SHA256()))
        text += role + " " + sig.hex() + "\n"
        if role == "sender":
            text += "FastShare verified completion v1\n"
    return pins, f"done {size} 12345678 {digest} {text.encode().hex()}"


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "direct.sqlite"
        create(path)
        self.ledger = Ledger(path, "B1-C")
        self.c = FileConsent("11"*16, "B1-C", "android", 65536, 40201, 60., "peer")
        self.ch = {e: Channel() for e in ENDS}
        self.t = 1.
        self.slept = 0.

        def sleep(seconds):
            self.slept += seconds
            self.t += seconds

        self.s = FileSession(self.c, self.ledger, self.ch, clock=lambda: self.t, sleep=sleep)

    def sample(self, n, delta=0):
        self.t += .1
        evidence = {}
        for i, end in enumerate(ENDS):
            evidence[end] = dict(local_ip=f"192.168.49.{i+1}", peer_ip=f"192.168.49.{2-i}",
                                 interface_index=3+i, group_member=True, frequency_mhz=5180 if not i else None,
                                 route_check="matched", tx_bytes=1+delta, rx_bytes=2+delta)
        return Pair(self.c.session, self.c.config, self.c.peer_reference, self.t-.02,
                    (n, n+1), evidence, True)

    def reach_done(self, done_override=None):
        pins, done = signed_fixture(self.c.size)
        if done_override is not None:
            done = done_override
        self.s.advance(self.sample(1))
        for end in ENDS:
            self.ch[end].result = "pending"
        self.s.advance(self.sample(2))
        for end in ENDS:
            self.ch[end].result = "pin " + pins[end]
        self.s.advance(self.sample(3))
        self.ch["windows"].result = "listening"
        self.s.advance(self.sample(4))
        self.ch["android"].result = "pending"
        self.ch["windows"].result = "ok"
        self.s.advance(self.sample(5))
        for end in ENDS:
            self.ch[end].result = done
        self.s.advance(self.sample(6))

    def assert_close_failed_with_cancel(self):
        with self.assertRaisesRegex(Stop, "close_failed"):
            self.s.advance(self.sample(7, self.c.size))
        for end in ENDS:
            self.assertEqual(self.ch[end].commands[-2]["op"], "close")
            self.assertEqual(self.ch[end].commands[-1]["op"], "cancel")

    def test_close_rejects_non_ok_ack(self):
        self.ch["windows"].close_result = "done not-ok"
        self.reach_done()
        self.assert_close_failed_with_cancel()
        self.assertEqual(self.ledger.totals(), (self.c.size, 0))

    def test_close_rejects_error_ack_without_wait(self):
        self.ch["android"].close_result = "error busy"
        self.reach_done()
        self.assert_close_failed_with_cancel()
        self.assertEqual(self.slept, 0)

    def test_close_rejects_stale_ack(self):
        self.ch["android"] = StaleChannel()
        self.s.channels["android"] = self.ch["android"]
        self.reach_done()
        self.assert_close_failed_with_cancel()
        self.assertGreaterEqual(self.slept, .39)
        self.assertLessEqual(self.slept, .400001)

    def test_close_rejects_wrong_session_ack(self):
        self.ch["android"] = WrongSessionChannel()
        self.s.channels["android"] = self.ch["android"]
        self.reach_done()
        self.assert_close_failed_with_cancel()
        self.assertLessEqual(self.slept, .400001)

    def test_close_missing_ack_is_bounded_total(self):
        for end in ENDS:
            self.ch[end].close_result = None
        self.reach_done()
        self.assert_close_failed_with_cancel()
        self.assertGreaterEqual(self.slept, .39)
        self.assertLessEqual(self.slept, .400001)

    def test_close_rejects_late_final_ack(self):
        self.reach_done()
        read = self.ch["windows"].read
        def delayed():
            self.t += .41
            return read()
        self.ch["windows"].read = delayed
        self.assert_close_failed_with_cancel()

    def test_signed_transfer(self):
        pins, done = signed_fixture(self.c.size)
        self.s.advance(self.sample(1))
        for end in ENDS:
            self.ch[end].result = "pending"
        self.s.advance(self.sample(2))
        self.assertEqual(self.ledger.totals(), (0, 0))
        for end in ENDS:
            self.ch[end].result = "pin " + pins[end]
        self.s.advance(self.sample(3))
        self.assertEqual(self.ledger.totals(), (self.c.size, 0))
        self.assertEqual(self.ch["windows"].commands[-1]["op"], "start")
        self.assertEqual(self.ch["android"].commands[-1]["op"], "open")
        self.ch["windows"].result = "listening"
        self.s.advance(self.sample(4))
        self.assertEqual(self.ch["android"].commands[-1]["peer_pin"], pins["windows"])
        self.ch["android"].result = "pending"
        self.ch["windows"].result = "ok"
        self.s.advance(self.sample(5))
        for end in ENDS:
            self.assertEqual(self.ch[end].commands[-1]["op"], "renew")
            self.ch[end].result = done
        self.s.advance(self.sample(6))
        result = self.s.advance(self.sample(7, self.c.size))
        self.assertTrue(result["signatures_verified"])
        self.assertFalse(result["sustained_benchmark"])
        for end in ENDS:
            self.assertEqual(self.ch[end].commands[-1]["op"], "close")
        with self.assertRaises(sqlite3.IntegrityError):
            self.ledger.reserve_file(bytes.fromhex(self.c.session), "windows_to_android", 1)

    def test_done_counters_settle_on_later_fresh_pairs(self):
        self.reach_done()
        before = {end: len(self.ch[end].commands) for end in ENDS}
        self.assertIsNone(self.s.advance(self.sample(7)))
        self.assertIsNone(self.s.advance(self.sample(8, 1)))
        self.assertFalse(self.s.closed)
        for end in ENDS:
            self.assertEqual(len(self.ch[end].commands), before[end])
            self.assertNotIn(self.ch[end].commands[-1]["op"], ("close", "cancel"))
        result = self.s.advance(self.sample(9, self.c.size))
        self.assertTrue(result["signatures_verified"])
        self.assertTrue(result["direct_counters_verified"])
        for end in ENDS:
            self.assertEqual(self.ch[end].commands[-1]["op"], "close")
        self.assertEqual(self.ledger.totals(), (self.c.size, 0))

    def test_counter_growth_after_deadline_cannot_rescue_transfer(self):
        self.reach_done()
        for n in range(7, 11):
            self.assertIsNone(self.s.advance(self.sample(n)))
        self.t += .01
        with self.assertRaisesRegex(Stop, "insufficient_direct_counters"):
            self.s.advance(self.sample(11, self.c.size))
        self.assertTrue(self.s.closed)

    def test_done_settlement_is_bounded(self):
        self.reach_done()
        for n in range(7, 11):
            self.assertIsNone(self.s.advance(self.sample(n)))
            self.assertFalse(self.s.closed)
        with self.assertRaisesRegex(Stop, "insufficient_direct_counters"):
            self.s.advance(self.sample(11))
        self.assertTrue(self.s.closed)
        for end in ENDS:
            ops = [item["op"] for item in self.ch[end].commands]
            self.assertEqual(ops[-1], "cancel")
            self.assertNotIn("close", ops)
        self.assertEqual(self.ledger.totals(), (self.c.size, 0))

    def test_done_settlement_rejects_replay_immediately(self):
        self.reach_done()
        self.assertIsNone(self.s.advance(self.sample(7)))
        with self.assertRaisesRegex(Stop, "sample_replay"):
            self.s.advance(self.sample(7))
        self.assertTrue(self.s.closed)
        for end in ENDS:
            self.assertEqual(self.ch[end].commands[-1]["op"], "cancel")

    def test_done_settlement_keeps_freshness_deadline(self):
        self.reach_done()
        self.assertIsNone(self.s.advance(self.sample(7)))
        stale = self.sample(8)
        stale = replace(stale, oldest=stale.oldest - .6)
        with self.assertRaisesRegex(Stop, "guard_expired"):
            self.s.advance(stale)
        self.assertTrue(self.s.closed)
        for end in ENDS:
            self.assertEqual(self.ch[end].commands[-1]["op"], "cancel")

    def test_done_settlement_rejects_counter_regression_immediately(self):
        self.reach_done()
        self.assertIsNone(self.s.advance(self.sample(7, 10)))
        with self.assertRaisesRegex(Stop, "counter_reset"):
            self.s.advance(self.sample(8, 5))
        self.assertTrue(self.s.closed)
        for end in ENDS:
            self.assertEqual(self.ch[end].commands[-1]["op"], "cancel")

    def test_done_settlement_rejects_invalid_done_immediately(self):
        self.reach_done("done malformed")
        with self.assertRaisesRegex(Stop, "result"):
            self.s.advance(self.sample(7))
        self.assertTrue(self.s.closed)
        for end in ENDS:
            ops = [item["op"] for item in self.ch[end].commands]
            self.assertEqual(ops[-1], "cancel")
            self.assertNotIn("close", ops)

    def test_no_membership_no_open(self):
        p = self.sample(1)
        p.evidence["windows"]["group_member"] = None
        with self.assertRaises(Stop):
            self.s.advance(p)
        self.assertFalse(self.ch["android"].commands)

    def test_replay_revokes_both(self):
        self.s.advance(self.sample(1))
        with self.assertRaises(Stop):
            self.s.advance(self.sample(1))
        for ch in self.ch.values():
            self.assertEqual(ch.commands[-1]["op"], "cancel")
        with self.assertRaises(Stop):
            self.s.advance(self.sample(2))

    def test_stale_guard_never_recovers(self):
        self.s.advance(self.sample(1))
        self.t += .5
        with self.assertRaises(Stop):
            self.s.advance(self.sample(2))

    def test_pin_change_or_failed_approval(self):
        self.s.advance(self.sample(1))
        self.ch["android"].result = "pin " + "ab"*32
        self.s.advance(self.sample(2))
        self.ch["android"].result = "pin " + "ac"*32
        with self.assertRaises(Stop):
            self.s.advance(self.sample(3))
        self.assertEqual(self.ledger.totals(), (0, 0))

    def test_fault_after_durable_reservation_blocks_dispatch(self):
        self.s.recheck = lambda pair: self.ledger.totals() == (0, 0)
        self.s.advance(self.sample(1))
        for i, end in enumerate(ENDS):
            self.ch[end].result = "pin " + str(i+1)*64
        with self.assertRaisesRegex(Stop, "guard_revoked_before_dispatch"):
            self.s.advance(self.sample(2))
        self.assertEqual(self.ledger.totals(), (self.c.size, 0))
        for channel in self.ch.values():
            self.assertEqual([x["op"] for x in channel.commands], ["open", "cancel"])

    def test_changed_route(self):
        self.s.advance(self.sample(1))
        p = self.sample(2)
        p.evidence["android"]["interface_index"] += 1
        with self.assertRaises(Stop):
            self.s.advance(p)

    def test_inadequate_counters_and_mismatched_results(self):
        pins, done = signed_fixture(self.c.size)
        with self.assertRaises(Stop):
            verify_result(self.c, pins, dict.fromkeys(ENDS, done), (0,)*4, (1,)*4)
        with self.assertRaises(Stop):
            verify_result(self.c, pins, dict(android=done, windows=done[:-2]+"00"), (0,)*4, (99999,)*4)

    def test_peer_mismatch(self):
        with self.assertRaises(Stop):
            self.s.advance(replace(self.sample(1), peer_reference="other"))

    def test_reverse_direction_and_no_refund(self):
        self.s = FileSession(replace(self.c, sender="windows"), self.ledger, self.ch, clock=lambda: self.t)
        self.s.advance(self.sample(1))
        self.ch["android"].result = "pin " + "01"*32
        self.ch["windows"].result = "pin " + "02"*32
        self.s.advance(self.sample(2))
        self.ch["android"].result = "error declined"
        with self.assertRaises(Stop):
            self.s.advance(self.sample(3))
        for channel in self.ch.values():
            self.assertEqual(channel.commands[-1]["op"], "cancel")
        self.assertEqual(self.ledger.totals(), (0, self.c.size))


if __name__ == "__main__":
    unittest.main()