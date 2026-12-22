"""Selected single-file transfers over the simulated FileSession boundary."""
from dataclasses import fields, replace
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from direct_file_session import (ENDS, FileConsent, FileSession, Pair, Stop, fixture_hash,
                                 offer_status, validate_selection, verify_result)
from direct_ledger import CAP, FILE_CAP, CapExceeded, Ledger, create
from test_direct_file_session import Channel, signed_fixture

SELECTED_NAME = "Quarterly Report Final.v2.PDF"
SELECTED_HEX = SELECTED_NAME.encode("ascii").hex()
SELECTED_DIGEST = hashlib.sha256(b"selected file contents").hexdigest()
OTHER_DIGEST = hashlib.sha256(b"different file contents").hexdigest()
GENERATED_HEX = b"direct-test.bin".hex()
BASE_KEYS = frozenset({
    "session", "seq", "op", "send", "local_ip", "peer_ip", "port", "peer_pin",
    "bytes", "android_seq", "windows_seq", "issued_ms", "age_ms", "flags",
})


class SelectionValidationTests(unittest.TestCase):
    digest = "ab" * 32

    def assert_rejected(self, name_hex, sha256):
        with self.assertRaises(Stop):
            validate_selection(name_hex, sha256)

    def test_valid_names_return_original_filename(self):
        for name in ("a", "A", "photo.jpg", SELECTED_NAME, "COM10.txt", "LPT10.log",
                     "auxiliary.log", "direct-test.bin.txt", "x" * 120, "a..b",
                     "a_b-c.d", "file name with spaces .txt"):
            with self.subTest(name=name):
                self.assertEqual(validate_selection(name.encode("ascii").hex(), self.digest), name)

    def test_rejects_noncanonical_or_malformed_name_hex(self):
        valid = SELECTED_NAME.encode("ascii").hex()
        for bad in (valid.upper(), "616", "0" + valid, " " + valid, valid + "\n", "0x" + valid,
                    "zz", "", None, b"hello", 123, b"abc", "ab cd"):
            with self.subTest(name_hex=bad):
                self.assert_rejected(bad, self.digest)

    def test_rejects_unportable_or_non_ascii_filenames(self):
        for raw in (b"", b" a.txt", b".hidden", b"a/b.txt", b"a\\b.txt", b"a:b.txt",
                    b"a*b.txt", b"a?b.txt", b"a|b.txt", b"a<b.txt", b"a>b.txt", b'a"b.txt',
                    b"a\tb.txt", b"a\x00b.txt", b"a\x7fb.txt", b"caf\xc3\xa9.txt",
                    b"a" * 121, b"a.", b"a ", b"a. ", b"a .", b"a.\t"):
            with self.subTest(raw=raw):
                self.assert_rejected(raw.hex(), self.digest)

    def test_rejects_reserved_windows_device_stems(self):
        for name in ("CON", "con", "Con.txt", "PRN.log", "aux", "NUL.txt",
                     "COM1", "com1.txt", "COM9.dat", "LPT1", "lpt9.tar.gz",
                     "CON .txt", "con  .log", "COM1 . .txt", "LPT9 .x"):
            with self.subTest(name=name):
                self.assert_rejected(name.encode("ascii").hex(), self.digest)

    def test_rejects_generated_fixture_name_case_insensitively(self):
        for name in ("direct-test.bin", "DIRECT-TEST.BIN", "Direct-Test.Bin"):
            with self.subTest(name=name):
                self.assert_rejected(name.encode("ascii").hex(), self.digest)

    def test_rejects_invalid_sha256(self):
        name_hex = SELECTED_HEX
        for bad in ("A" * 64, "a" * 63, "a" * 65, "g" * 64, "", " " + "a" * 64,
                    "a" * 64 + " ", None, 123, b"a" * 32, "ab" * 31 + "AB"):
            with self.subTest(sha256=bad):
                self.assert_rejected(name_hex, bad)


class ConsentTests(unittest.TestCase):
    session = "11" * 16

    def test_selected_fields_are_appended_with_defaults(self):
        names = [item.name for item in fields(FileConsent)]
        self.assertEqual(names[-2:], ["name_hex", "sha256"])
        generated = FileConsent(self.session, "B1-C", "android", 65536, 40201, 60., "peer")
        self.assertIsNone(generated.name_hex)
        self.assertIsNone(generated.sha256)
        positional = FileConsent(self.session, "B1-C", "android", 65536, 40201, 60., "peer",
                                 SELECTED_HEX, SELECTED_DIGEST)
        keyword = FileConsent(self.session, "B1-C", "android", 65536, 40201, 60., "peer",
                              name_hex=SELECTED_HEX, sha256=SELECTED_DIGEST)
        self.assertEqual(positional, keyword)
        self.assertEqual(positional.name_hex, SELECTED_HEX)
        self.assertEqual(positional.sha256, SELECTED_DIGEST)

    def test_requires_both_selected_fields(self):
        with self.assertRaises(Stop):
            FileConsent(self.session, "B1-C", "android", 65536, 40201, 60., "peer",
                        name_hex=SELECTED_HEX)
        with self.assertRaises(Stop):
            FileConsent(self.session, "B1-C", "android", 65536, 40201, 60., "peer",
                        sha256=SELECTED_DIGEST)
        valid = FileConsent(self.session, "B1-C", "android", 65536, 40201, 60., "peer",
                            SELECTED_HEX, SELECTED_DIGEST)
        with self.assertRaises(Stop):
            replace(valid, name_hex=None)
        with self.assertRaises(Stop):
            replace(valid, sha256=None)

    def test_rejects_invalid_selection_and_changed_values(self):
        valid = FileConsent(self.session, "B1-C", "android", 65536, 40201, 60., "peer",
                            SELECTED_HEX, SELECTED_DIGEST)
        for kwargs in ({"name_hex": "CON.txt".encode().hex(), "sha256": SELECTED_DIGEST},
                       {"name_hex": "direct-test.bin".encode().hex(), "sha256": SELECTED_DIGEST},
                       {"name_hex": SELECTED_HEX.upper(), "sha256": SELECTED_DIGEST},
                       {"name_hex": b"ok.txt".hex(), "sha256": SELECTED_DIGEST.upper()},
                       {"name_hex": "bad/name.txt".encode().hex(), "sha256": SELECTED_DIGEST},
                       {"name_hex": b"x".hex(), "sha256": "ab" * 31},
                       {"name_hex": None, "sha256": None, "size": 0},
                       {"name_hex": None, "sha256": None, "size": CAP + 1},
                       {"name_hex": None, "sha256": None, "size": True}):
            with self.subTest(kwargs=kwargs):
                args = dict(name_hex=SELECTED_HEX, sha256=SELECTED_DIGEST)
                args.update(kwargs)
                size = args.pop("size", 65536)
                with self.assertRaises(Stop):
                    FileConsent(self.session, "B1-C", "android", size, 40201, 60., "peer", **args)
        for kwargs in ({"name_hex": "COM1.log".encode().hex()}, {"sha256": "A" * 64}):
            with self.subTest(changed=kwargs):
                with self.assertRaises(Stop):
                    replace(valid, **kwargs)

    def test_selected_size_limits(self):
        for size in (1, CAP, 2**31, FILE_CAP):
            with self.subTest(size=size):
                c = FileConsent(self.session, "B1-C", "windows", size, 40201, 60., "peer",
                                SELECTED_HEX, SELECTED_DIGEST)
                self.assertEqual(c.size, size)
        for size in (0, -1, FILE_CAP + 1, 1.0, "1"):
            with self.subTest(size=size):
                with self.assertRaises(Stop):
                    FileConsent(self.session, "B1-C", "windows", size, 40201, 60., "peer",
                                SELECTED_HEX, SELECTED_DIGEST)


class SelectedApp(Channel):
    """Simulated endpoint with an explicit offer before signed completion."""
    def __init__(self, end, pins, done, name_hex, size, *, offer=None):
        super().__init__()
        self.end, self.pins, self.done = end, pins, done
        self.name_hex, self.size = name_hex, size
        self.offer = offer if offer is not None else f"offer {name_hex} {size}"
        self.offered = False

    def write(self, request):
        super().write(request)
        op = request["op"]
        if op == "open":
            self.result = "pin " + self.pins[self.end]
        elif op == "start" and not request["send"]:
            self.result = "listening"
        elif op == "renew" and not request["send"] and not self.offered:
            self.offered = True
            self.result = self.offer
        elif op in ("renew", "start"):
            self.result = self.done
        elif op == "close":
            self.result = "ok"


class SelectedSessionTests(unittest.TestCase):
    def setUp(self):
        self.ledger = self.fresh_ledger()
        self.c = self.selected_consent()
        self.ch = {}
        self.t = 1.
        self.slept = 0.

        def sleep(seconds):
            self.slept += seconds
            self.t += seconds

        self.sleep = sleep

    def fresh_ledger(self, config="B1-C"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "direct.sqlite"
        create(path)
        return Ledger(path, config)

    def selected_consent(self, *, sender="android", size=4096, config="B1-C"):
        return FileConsent("11" * 16, config, sender, size, 40201, 60., "peer",
                           SELECTED_HEX, SELECTED_DIGEST)

    def start_session(self, consent, *, offer=None, fixture=None):
        if consent.name_hex is not None:
            filename = validate_selection(consent.name_hex, consent.sha256)
            digest, name_hex = consent.sha256, consent.name_hex
        else:
            filename, digest = "direct-test.bin", fixture_hash(consent.size)
            name_hex = GENERATED_HEX
        if fixture is None:
            fixture = signed_fixture(consent.size, name=filename, digest=digest,
                                     sender=consent.sender)
        pins, done = fixture
        self.pins, self.done = pins, done
        self.ch = {end: SelectedApp(end, pins, done, name_hex, consent.size, offer=offer)
                   for end in ENDS}
        self.s = FileSession(consent, self.ledger, self.ch, clock=lambda: self.t, sleep=self.sleep)
        return self.s

    def sample(self, n, delta=0):
        self.t += .1
        evidence = {}
        for i, end in enumerate(ENDS):
            evidence[end] = dict(local_ip=f"192.168.49.{i+1}", peer_ip=f"192.168.49.{2-i}",
                                 interface_index=3+i, group_member=True,
                                 frequency_mhz=5180 if not i else None, route_check="matched",
                                 tx_bytes=1+delta, rx_bytes=2+delta)
        return Pair(self.c.session, self.c.config, self.c.peer_reference, self.t-.02,
                    (n, n+1), evidence, True)

    def reach_done(self):
        for n in (1, 2, 3, 4, 5):
            self.assertIsNone(self.s.advance(self.sample(n)))

    def assert_selected_requests(self, name_hex=SELECTED_HEX, digest=SELECTED_DIGEST):
        for end in ENDS:
            for request in self.ch[end].commands:
                self.assertEqual(set(request), BASE_KEYS | {"name_hex", "sha256"})
                self.assertEqual(request["name_hex"], name_hex)
                self.assertEqual(request["sha256"], digest)
                self.assertEqual(request["bytes"], self.c.size)

    def assert_failed_with_cancel(self, reason, *, ledger_totals):
        self.assertTrue(self.s.closed)
        self.assertEqual(self.ledger.totals(), ledger_totals)
        for end in ENDS:
            ops = [item["op"] for item in self.ch[end].commands]
            self.assertEqual(ops[-1], "cancel")
            self.assertNotIn("close", ops)
        self.assert_selected_requests()

    def test_selected_android_to_windows_full_lifecycle(self):
        self.start_session(self.c)
        self.assertIsNone(self.s.advance(self.sample(1)))
        self.assertIsNone(self.s.advance(self.sample(2)))
        self.assertEqual(self.ledger.totals(), (self.c.size, 0))
        self.assertEqual(self.ch["windows"].commands[-1]["op"], "start")
        self.assertIsNone(self.s.advance(self.sample(3)))
        self.assertEqual(self.ch["windows"].commands[-1]["op"], "renew")
        self.assertEqual(self.ch["windows"].result, offer_status(self.c))
        self.assertEqual(self.ch["android"].commands[-1]["op"], "start")
        self.assertIsNone(self.s.advance(self.sample(4)))
        self.assertEqual(self.ch["windows"].result, self.done)
        self.assertIsNone(self.s.advance(self.sample(5)))
        self.assertFalse(self.s.closed)
        result = self.s.advance(self.sample(6, self.c.size))
        self.assertEqual(result, {
            "bytes": self.c.size, "sender": "android", "sha256": SELECTED_DIGEST,
            "signatures_verified": True, "direct_counters_verified": True,
            "endpoint_elapsed_ns": {"android": 12345678, "windows": 12345678},
            "sustained_benchmark": False})
        self.assertTrue(self.s.closed)
        self.assert_selected_requests()
        self.assertEqual([r["op"] for r in self.ch["android"].commands],
                         ["open", "start", "close"])
        self.assertEqual([r["op"] for r in self.ch["windows"].commands],
                         ["open", "start", "renew", "renew", "close"])
        self.assertEqual(self.ledger.totals(), (self.c.size, 0))
        self.assertEqual(self.s.charge, self.c.size)
        with self.assertRaises(sqlite3.IntegrityError):
            self.ledger.reserve_file(bytes.fromhex(self.c.session), "android_to_windows", 1)

    def test_selected_windows_to_android_full_lifecycle(self):
        self.c = self.selected_consent(sender="windows")
        self.start_session(self.c)
        self.reach_done()
        result = self.s.advance(self.sample(6, self.c.size))
        self.assertEqual(result["sender"], "windows")
        self.assertEqual(result["sha256"], SELECTED_DIGEST)
        self.assertEqual(result["bytes"], self.c.size)
        self.assertTrue(result["signatures_verified"])
        self.assertTrue(result["direct_counters_verified"])
        self.assert_selected_requests()
        self.assertEqual([r["op"] for r in self.ch["windows"].commands],
                         ["open", "start", "close"])
        self.assertEqual([r["op"] for r in self.ch["android"].commands],
                         ["open", "start", "renew", "renew", "close"])
        self.assertEqual(self.ledger.totals(), (0, self.c.size))
        with self.assertRaises(sqlite3.IntegrityError):
            self.ledger.reserve_file(bytes.fromhex(self.c.session), "windows_to_android", 1)

    def test_generated_mode_requests_and_result_are_unchanged(self):
        self.c = FileConsent("11" * 16, "B1-C", "android", 65536, 40201, 60., "peer")
        self.start_session(self.c)
        self.reach_done()
        result = self.s.advance(self.sample(6, self.c.size))
        self.assertEqual(result["sha256"], fixture_hash(self.c.size))
        self.assertEqual(result["bytes"], self.c.size)
        self.assertTrue(result["signatures_verified"])
        for end in ENDS:
            for request in self.ch[end].commands:
                self.assertEqual(set(request), BASE_KEYS)
                self.assertNotIn("name_hex", request)
                self.assertNotIn("sha256", request)
        self.assertEqual(self.ledger.totals(), (self.c.size, 0))

    def test_selected_offer_must_match_exact_name_and_bytes(self):
        wrong_offers = (
            f"offer {GENERATED_HEX} {self.c.size}",
            f"offer {SELECTED_HEX.upper()} {self.c.size}",
            f"offer {SELECTED_HEX} {self.c.size + 1}",
            f"offer {SELECTED_HEX} 0{self.c.size}",
            f"offer {SELECTED_HEX} {self.c.size} extra",
            f"offer {SELECTED_HEX}  {self.c.size}",
            f"offer {SELECTED_HEX}",
            f"offer {SELECTED_NAME} {self.c.size}",
            f"offered {SELECTED_HEX} {self.c.size}",
        )
        for offer in wrong_offers:
            with self.subTest(offer=offer):
                self.ledger = self.fresh_ledger()
                self.start_session(self.c, offer=offer)
                self.s.advance(self.sample(1))
                self.s.advance(self.sample(2))
                self.s.advance(self.sample(3))
                with self.assertRaisesRegex(Stop, "unexpected_status"):
                    self.s.advance(self.sample(4))
                self.assert_failed_with_cancel("unexpected_status",
                                               ledger_totals=(self.c.size, 0))

    def test_selected_done_must_report_expected_digest_and_signed_file(self):
        size = self.c.size
        cases = {}
        cases["done_digest_changed"] = (
            signed_fixture(size, name=SELECTED_NAME, digest=OTHER_DIGEST, sender="android"),
            "result")
        pins, done = signed_fixture(size, name=SELECTED_NAME, digest=OTHER_DIGEST,
                                    sender="android")
        fields_ = done.split(" ")
        fields_[3] = SELECTED_DIGEST
        cases["signed_digest_changed"] = ((pins, " ".join(fields_)), "signed_file_mismatch")
        cases["signed_generated_name"] = (
            signed_fixture(size, name="direct-test.bin", digest=SELECTED_DIGEST,
                           sender="android"), "signed_file_mismatch")
        cases["signed_changed_name_case"] = (
            signed_fixture(size, name=SELECTED_NAME.lower(), digest=SELECTED_DIGEST,
                           sender="android"), "signed_file_mismatch")
        cases["signed_other_name"] = (
            signed_fixture(size, name="Other Report.PDF", digest=SELECTED_DIGEST,
                           sender="android"), "signed_file_mismatch")
        cases["signed_size_changed"] = (
            signed_fixture(size + 1, name=SELECTED_NAME, digest=SELECTED_DIGEST,
                           sender="android"), "result")
        for label, (fixture, reason) in cases.items():
            with self.subTest(case=label):
                self.ledger = self.fresh_ledger()
                self.start_session(self.c, fixture=fixture)
                for n in (1, 2, 3, 4, 5):
                    self.assertIsNone(self.s.advance(self.sample(n)))
                with self.assertRaisesRegex(Stop, reason):
                    self.s.advance(self.sample(6, size))
                self.assert_failed_with_cancel(reason, ledger_totals=(size, 0))

    def test_verify_result_selected_signatures_and_counters(self):
        size = self.c.size
        pins, done = signed_fixture(size, name=SELECTED_NAME, digest=SELECTED_DIGEST,
                                    sender="android")
        good = verify_result(self.c, pins, dict.fromkeys(ENDS, done), (0, 0, 0, 0),
                             (size, size, size, size))
        self.assertEqual(good["sha256"], SELECTED_DIGEST)
        self.assertEqual(good["bytes"], size)
        with self.assertRaisesRegex(Stop, "insufficient_direct_counters"):
            verify_result(self.c, pins, dict.fromkeys(ENDS, done), (0, 0, 0, 0),
                          (size-1, size, size, size))
        with self.assertRaisesRegex(Stop, "insufficient_direct_counters"):
            verify_result(self.c, pins, dict.fromkeys(ENDS, done), (size, size, size, size),
                          (size, size, size, size-1))
        with self.assertRaisesRegex(Stop, "receipt_mismatch"):
            changed = done[:-2] + ("00" if done[-2:] != "00" else "11")
            verify_result(self.c, pins, dict(android=done, windows=changed),
                          (0, 0, 0, 0), (size, size, size, size))
        with self.assertRaisesRegex(Stop, "result"):
            verify_result(self.c, pins, dict.fromkeys(ENDS, done.replace(SELECTED_DIGEST,
                                                                         OTHER_DIGEST, 1)),
                          (0, 0, 0, 0), (size, size, size, size))

    def test_selected_counter_shortfall_is_bounded_and_no_refund(self):
        self.start_session(self.c)
        self.reach_done()
        for n in range(6, 10):
            self.assertIsNone(self.s.advance(self.sample(n)))
            self.assertFalse(self.s.closed)
        with self.assertRaisesRegex(Stop, "insufficient_direct_counters"):
            self.s.advance(self.sample(10, self.c.size))
        self.assert_failed_with_cancel("insufficient_direct_counters",
                                       ledger_totals=(self.c.size, 0))
        self.assertEqual(self.s.charge, self.c.size)

    def test_selected_endpoint_refusal_cancels_with_selection_fields(self):
        self.start_session(self.c)
        for n in (1, 2, 3):
            self.assertIsNone(self.s.advance(self.sample(n)))
        self.ch["android"].result = "error declined"
        with self.assertRaisesRegex(Stop, "endpoint_refused"):
            self.s.advance(self.sample(4))
        self.assert_failed_with_cancel("endpoint_refused",
                                       ledger_totals=(self.c.size, 0))
        with self.assertRaisesRegex(Stop, "session_closed"):
            self.s.advance(self.sample(5))

    def test_selected_guard_revocation_after_reservation_blocks_dispatch(self):
        self.s = None
        self.start_session(self.c)
        self.s.recheck = lambda pair: self.ledger.totals() == (0, 0)
        self.assertIsNone(self.s.advance(self.sample(1)))
        with self.assertRaisesRegex(Stop, "guard_revoked_before_dispatch"):
            self.s.advance(self.sample(2))
        self.assertTrue(self.s.closed)
        self.assertEqual(self.ledger.totals(), (self.c.size, 0))
        for end in ENDS:
            self.assertEqual([r["op"] for r in self.ch[end].commands], ["open", "cancel"])
        self.assert_selected_requests()

    def test_selected_changed_path_and_replay_cancel_with_selection_fields(self):
        self.start_session(self.c)
        self.assertIsNone(self.s.advance(self.sample(1)))
        changed = self.sample(2)
        changed.evidence["android"]["interface_index"] += 1
        with self.assertRaisesRegex(Stop, "path_changed"):
            self.s.advance(changed)
        self.assert_failed_with_cancel("path_changed", ledger_totals=(0, 0))

        self.ledger = self.fresh_ledger()
        self.start_session(self.c)
        self.assertIsNone(self.s.advance(self.sample(1)))
        with self.assertRaisesRegex(Stop, "sample_replay"):
            self.s.advance(self.sample(1))
        self.assert_failed_with_cancel("sample_replay", ledger_totals=(0, 0))

    def test_selected_ledger_guardrails(self):
        self.ledger = self.fresh_ledger("B1-D")
        self.c = self.selected_consent(config="B1-D")
        self.ledger.reserve_send("windows_to_android", CAP - self.c.size + 1)
        before = self.ledger.totals()
        self.start_session(self.c)
        self.assertIsNone(self.s.advance(self.sample(1)))
        with self.assertRaises(CapExceeded):
            self.s.advance(self.sample(2))
        self.assertTrue(self.s.closed)
        self.assertIsNone(self.s.charge)
        self.assertEqual(self.ledger.totals(), before)
        for end in ENDS:
            self.assertEqual([r["op"] for r in self.ch[end].commands], ["open", "cancel"])
        self.assert_selected_requests()

        with self.assertRaises(Stop):
            FileSession(self.c, Ledger(self.ledger.path, "B1-A"),
                        {end: Channel() for end in ENDS})


if __name__ == "__main__":
    unittest.main()
