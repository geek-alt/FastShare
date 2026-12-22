import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from direct_ledger import CAP, EACH, Ledger, CapExceeded, create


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

    def test_atomic_cap(self):
        self.c.reserve_send("windows_to_android", CAP-2*EACH)
        def charge(i):
            try:
                Ledger(self.path, "B1-C").reserve_trial(bytes([i])*16)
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