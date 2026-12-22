import sqlite3
from contextlib import closing
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from direct_ledger import CAP, FILE_CAP, EACH, Ledger, CapExceeded, create


class LedgerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "trial #1.sqlite"
        create(self.path)
        self.c = Ledger(self.path, "B1-C")

    def test_restart_replay_and_retry(self):
        self.assertEqual(self.c.reserve_trial(b"a"*16), EACH*2)
        reopened = Ledger(self.path, "B1-C")
        with self.assertRaises(sqlite3.IntegrityError):
            reopened.reserve_trial(b"a"*16)
        self.assertEqual(reopened.reserve_trial(b"b"*16), EACH*4)
        self.assertEqual(self.c.totals(), (EACH*2, EACH*2))
        self.assertEqual(Ledger(self.path, "B1-A").totals(), (0, 0))

    def test_upgrade_preserves_prior_charges_and_replay_tokens(self):
        other = Ledger(self.path, "B1-D")
        other.reserve_trial(b"d"*16)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE totals SET aw=123,wa=456 WHERE config='B1-C'")
        with self.assertRaises(sqlite3.IntegrityError):
            self.c.reserve_file(b"d"*16, "windows_to_android", FILE_CAP)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (1,))
        for i in (1, 2):
            self.c.reserve_file(bytes([i])*16, "windows_to_android", FILE_CAP)
        self.assertEqual(Ledger(self.path, "B1-C").totals(), (123, 456 + FILE_CAP*2))
        self.assertEqual(other.totals(), (EACH, EACH))
        with self.assertRaises(sqlite3.IntegrityError):
            self.c.reserve_file(b"d"*16, "windows_to_android", 1)
        with self.assertRaises(CapExceeded):
            self.c.reserve_file(b"x"*16, "android_to_windows", FILE_CAP + 1)
        with self.assertRaises(CapExceeded):
            other.reserve_send("android_to_windows", CAP)

    def test_atomic_cap(self):
        self.c = Ledger(self.path, "B1-D")
        self.c.reserve_send("windows_to_android", CAP-2*EACH)
        def charge(i):
            try:
                Ledger(self.path, "B1-D").reserve_trial(bytes([i])*16)
                return True
            except CapExceeded:
                return False
        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(sum(pool.map(charge, range(1,5))), 1)
        self.assertEqual(self.c.totals(), (EACH, CAP-EACH))
        with self.assertRaises(CapExceeded):
            self.c.reserve_send("android_to_windows", 1)

    def test_invalid_inputs(self):
        for size in (True, -1, 0, 1.5):
            with self.assertRaises(ValueError):
                self.c.reserve_send("android_to_windows", size)
        for token in (None, bytes(16), b"short"):
            with self.assertRaises(ValueError):
                self.c.reserve_trial(token)
        self.assertEqual(self.c.totals(), (0,0))

    def test_never_reset(self):
        with self.assertRaises(FileExistsError):
            create(self.path)
        self.path.unlink()
        with self.assertRaises(sqlite3.OperationalError):
            self.c.reserve_trial(b"x"*16)
        self.assertFalse(self.path.exists())
        self.path.touch()
        with self.assertRaises(RuntimeError):
            self.c.reserve_trial(b"x"*16)


if __name__ == "__main__":
    unittest.main()