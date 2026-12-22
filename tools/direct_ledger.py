"""One local SQLite ledger for all Direct diagnostic configurations and retries.

Provision once with create(). Reopening never creates a missing database. Keep
the file in supervisor-private storage outside the checkout. No peer IDs or
credentials are recorded. Only the coordinator charges a two-ended attempt.
"""
import sqlite3
from contextlib import closing
from hashlib import sha256
from pathlib import Path

CAP = 10_000_000  # aggregate limit for configurations other than B1-C
FILE_CAP = 100_000_000_000  # decimal GB; one B1-C selected file
EACH = 65_536
CONFIGS = ("B1-A", "B1-B", "B1-C", "B1-D")


class CapExceeded(RuntimeError):
    pass


def create(path):
    path = Path(path).resolve()
    # Exclusive creation prevents accidental reprovisioning. Even an interrupted
    # installation must be inspected before any further trial can start.
    with path.open("xb"):
        pass
    with closing(_open(path)) as db, db:
        db.execute("""CREATE TABLE totals(
            config TEXT PRIMARY KEY, aw INTEGER NOT NULL CHECK(aw>=0),
            wa INTEGER NOT NULL CHECK(wa>=0), CHECK(aw+wa<=10000000)
        ) STRICT""")
        db.execute("CREATE TABLE attempts(token BLOB PRIMARY KEY) STRICT")
        db.executemany("INSERT INTO totals VALUES (?,0,0)", [(c,) for c in CONFIGS])
        db.execute("PRAGMA user_version=1")


def _open(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=rw", uri=True,
                         timeout=0.1, isolation_level=None)
    try:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        return db
    except BaseException:
        db.close()
        raise


class Ledger:
    def __init__(self, path, config):
        if config not in CONFIGS:
            raise ValueError("invalid configuration")
        self.path = Path(path).resolve()
        self.config = config

    def _read(self, db):
        version = db.execute("PRAGMA user_version").fetchone()
        if version not in ((1,), (2,)):
            raise RuntimeError("unknown ledger version")
        rows = db.execute("SELECT config,aw,wa FROM totals ORDER BY config").fetchall()
        if tuple(r[0] for r in rows) != CONFIGS:
            raise RuntimeError("incomplete ledger")
        for config, aw, wa in rows:
            capped = version == (1,) or config != "B1-C"
            if (type(aw) is not int or type(wa) is not int or min(aw, wa) < 0
                    or (capped and aw + wa > CAP)):
                raise RuntimeError("invalid ledger totals")
        return rows[CONFIGS.index(self.config)][1:]

    def totals(self):
        with closing(_open(self.path)) as db, db:
            return self._read(db)

    def reserve_trial(self, session):
        """One irrevocable charge before either endpoint opens a socket."""
        if type(session) is not bytes or len(session) != 16 or not any(session):
            raise ValueError("invalid session")
        return self._reserve(EACH, EACH, sha256(session).digest())

    def reserve_file(self, session, direction, size):
        if type(session) is not bytes or len(session) != 16 or not any(session):
            raise ValueError("invalid session")
        return self._send(direction, size, sha256(session).digest())

    def reserve_send(self, direction, size):
        return self._send(direction, size, None)

    def _send(self, direction, size, token):
        if type(size) is not int or size <= 0:
            raise ValueError("invalid size")
        if direction == "android_to_windows":
            return self._reserve(size, 0, token)
        if direction == "windows_to_android":
            return self._reserve(0, size, token)
        raise ValueError("invalid direction")

    def _reserve(self, aw, wa, token=None):
        with closing(_open(self.path)) as db, db:
            a, w = self._read(db)
            if self.config == "B1-C":
                if aw + wa > FILE_CAP:
                    raise CapExceeded("per-file payload cap exceeded")
                if db.execute("PRAGMA user_version").fetchone() == (1,):
                    # Upgrade only on a real reservation, inside BEGIN IMMEDIATE.
                    # Never touch the attempts table. Any failure rolls back both
                    # the migration and charge, including a duplicate session.
                    db.execute("""CREATE TABLE totals_v2(
                        config TEXT PRIMARY KEY, aw INTEGER NOT NULL CHECK(aw>=0),
                        wa INTEGER NOT NULL CHECK(wa>=0),
                        CHECK(config='B1-C' OR aw+wa<=10000000)
                    ) STRICT""")
                    db.execute("INSERT INTO totals_v2 SELECT config,aw,wa FROM totals")
                    db.execute("DROP TABLE totals")
                    db.execute("ALTER TABLE totals_v2 RENAME TO totals")
                    db.execute("PRAGMA user_version=2")
            elif a + w + aw + wa > CAP:
                raise CapExceeded("aggregate payload cap exceeded")
            if token is not None:
                db.execute("INSERT INTO attempts VALUES (?)", (token,))
            if db.execute("UPDATE totals SET aw=?,wa=? WHERE config=?",
                          (a + aw, w + wa, self.config)).rowcount != 1:
                raise RuntimeError("ledger update failed")
            if self._read(db) != (a + aw, w + wa):
                raise RuntimeError("ledger mismatch")
        return a + w + aw + wa