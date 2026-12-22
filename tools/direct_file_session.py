"""One supervised generated file. Separate consent from radio formation.

No CLI or socket creation. A trusted controller supplies a live, authorized
pair of endpoints, current preservation samples and a pre-provisioned ledger.
The endpoints themselves enforce local user consent, role and application route.
"""
from dataclasses import dataclass
import hashlib
import io
import ipaddress
import math
import re
import time

from direct_ledger import CAP, FILE_CAP, CONFIGS, Ledger
from verify_receipt import verify

ENDS = ("android", "windows")
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
# After both endpoints report done, verification may wait this long (on fresh
# paired observations only) for asynchronous direct-interface counters to
# reflect the completed transfer.
SETTLEMENT_WINDOW_S = 0.5


class Stop(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise Stop(reason)


GENERATED_NAME = "direct-test.bin"
GENERATED_NAME_HEX = GENERATED_NAME.encode("ascii").hex()
PORTABLE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,119}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
_RESERVED_WINDOWS_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def validate_selection(name_hex, sha256):
    """Validate a selected portable basename hex and lowercase digest."""
    require(isinstance(name_hex, str) and re.fullmatch(r"[0-9a-f]+", name_hex) is not None
            and len(name_hex) % 2 == 0, "name_hex")
    try:
        raw = bytes.fromhex(name_hex)
    except ValueError:
        raise Stop("name_hex") from None
    require(raw.hex() == name_hex, "name_hex")
    try:
        name = raw.decode("ascii")
    except UnicodeDecodeError:
        raise Stop("name") from None
    require(PORTABLE_NAME_RE.fullmatch(name) is not None
            and not name.endswith((" ", ".")), "name")
    # Windows reserves device names even with a trailing space before the
    # first extension (for example "CON .txt").
    stem = name.split(".", 1)[0].strip(" ").upper()
    require(stem not in _RESERVED_WINDOWS_STEMS, "name_reserved")
    require(name.lower() != GENERATED_NAME, "name_fixture")
    require(isinstance(sha256, str) and SHA256_RE.fullmatch(sha256) is not None, "sha256")
    return name


@dataclass(frozen=True)
class FileConsent:
    session: str
    config: str
    sender: str
    size: int
    port: int
    expires: float
    # Authenticated binding to the explicitly selected endpoint, never a name.
    peer_reference: str
    # Optional selected single file; both omitted selects the generated fixture.
    name_hex: str | None = None
    sha256: str | None = None

    def __post_init__(self):
        require(isinstance(self.session, str) and re.fullmatch("[0-9a-f]{32}", self.session)
                and int(self.session, 16), "session")
        require(self.config in CONFIGS and self.sender in ENDS, "role")
        limit = FILE_CAP if self.config == "B1-C" and self.name_hex is not None else CAP
        require(type(self.size) is int and 0 < self.size <= limit, "size")
        require(type(self.port) is int and 1024 <= self.port <= 65535, "port")
        require(type(self.expires) in (float, int) and math.isfinite(self.expires), "expiry")
        require(isinstance(self.peer_reference, str) and self.peer_reference.strip(), "peer")
        require((self.name_hex is None) == (self.sha256 is None), "selection")
        if self.name_hex is not None:
            validate_selection(self.name_hex, self.sha256)


@dataclass(frozen=True)
class Pair:
    session: str
    config: str
    peer_reference: str
    # Earliest trustworthy collection time (host monotonic seconds), including
    # clock and IPC uncertainty. Never substitute the time of a status poll.
    oldest: float
    sequences: tuple
    evidence: dict
    preservation: bool


def validate(pair, consent, now):
    require(now < consent.expires, "approval_expired")
    require(pair.session == consent.session and pair.config == consent.config
            and pair.peer_reference == consent.peer_reference, "peer_or_session_changed")
    require(pair.preservation is True and 0 <= now - pair.oldest < .5, "guard_expired")
    require(len(pair.sequences) == 2 and all(type(n) is int and n > 0 for n in pair.sequences),
            "sequence")
    binding, counters = [], []
    for end in ENDS:
        e = pair.evidence[end]
        require(e["group_member"] is True, "membership")
        if end == "windows":
            require(e.get("route_check") == "matched", "route")
        else:
            f = e.get("frequency_mhz")
            require(type(f) is int and (2400 <= f <= 2500 or 4900 <= f <= 5895
                    or 5925 <= f <= 7125), "unknown_radio")
            if consent.config in ("B1-A", "B1-B"):
                require(4900 <= f <= 5895, "wrong_band")
        local, peer = e["local_ip"], e["peer_ip"]
        for ip in (local, peer):
            require(type(ip) is str and any(ipaddress.IPv4Address(ip) in net for net in PRIVATE),
                    "address")
        require(local != peer and type(e["interface_index"]) is int and e["interface_index"] > 0,
                "interface")
        binding.append((local, peer, e["interface_index"], e.get("frequency_mhz")))
        for key in ("tx_bytes", "rx_bytes"):
            require(type(e[key]) is int and e[key] >= 0, "counter_missing")
            counters.append(e[key])
    require(binding[0][:2] == binding[1][1::-1], "endpoint_mismatch")
    return tuple(binding), tuple(counters)


def fixture_hash(size):
    block = bytes(range(251)) * 1024
    h = hashlib.sha256()
    for offset in range(0, size, len(block)):
        h.update(block[:size-offset])
    return h.hexdigest()


def expected_selection(consent):
    """Return the exact filename and digest bound to this consent."""
    if consent.name_hex is None:
        return GENERATED_NAME, fixture_hash(consent.size)
    return validate_selection(consent.name_hex, consent.sha256), consent.sha256


def offer_status(consent):
    name_hex = consent.name_hex if consent.name_hex is not None else GENERATED_NAME_HEX
    return f"offer {name_hex} {consent.size}"


class Receipt:
    """Supply in-memory receipt bytes to the standalone verifier."""
    def __init__(self, data):
        self.data = data

    def open(self, mode):
        require(mode == "rb", "receipt_mode")
        return io.BytesIO(self.data)


def verify_result(consent, pins, results, before, after):
    filename, digest = expected_selection(consent)
    receipts, times = [], {}
    for end in ENDS:
        fields = results[end].split(" ")
        require(len(fields) == 5 and fields[0] == "done" and fields[1] == str(consent.size)
                and re.fullmatch(r"[1-9][0-9]{0,18}", fields[2])
                and fields[3] == digest and re.fullmatch("[0-9a-f]{2,65536}", fields[4]), "result")
        times[end] = int(fields[2])
        receipts.append(bytes.fromhex(fields[4]))
    require(receipts[0] == receipts[1], "receipt_mismatch")
    receiver = "windows" if consent.sender == "android" else "android"
    _, files = verify(Receipt(receipts[0]), pins[consent.sender], pins[receiver])
    require(files == [(filename, consent.size, digest)], "signed_file_mismatch")
    deltas = [end-start for start, end in zip(before, after)]
    tx, rx = (0, 3) if consent.sender == "android" else (2, 1)
    require(len(deltas) == 4 and min(deltas) >= 0 and min(deltas[tx], deltas[rx]) >= consent.size,
            "insufficient_direct_counters")
    return {"bytes": consent.size, "sender": consent.sender, "sha256": digest,
            "signatures_verified": True, "direct_counters_verified": True,
            "endpoint_elapsed_ns": times, "sustained_benchmark": False}


class FileSession:
    """Advance only on fresh paired observations. Endpoints support issue and read.

    The caller owns radio shutdown, independent restoration and final reporting.
    A result here is provisional until both cleanup and restoration pass.

    After both endpoints report done, verification is attempted only on each
    subsequent fresh paired observation, for at most SETTLEMENT_WINDOW_S while
    direct-interface counters catch up. Invalid results, stale/replayed pairs,
    changed paths and counter regressions still fail immediately.
    """
    def __init__(self, consent, ledger, channels, *, clock=time.monotonic, recheck=None,
                 sleep=time.sleep):
        require(isinstance(consent, FileConsent) and isinstance(ledger, Ledger)
                and consent.config == ledger.config and set(channels) == set(ENDS), "setup")
        self.c, self.ledger, self.channels, self.clock = consent, ledger, channels, clock
        self.recheck = recheck
        self.sleep = sleep
        self.sender = consent.sender
        self.receiver = next(e for e in ENDS if e != self.sender)
        self.binding = self.initial = self.previous = None
        self.seq = dict.fromkeys(ENDS, 0)
        self.pins, self.results, self.started = {}, {}, set()
        self.operations = {}
        self.closed = False
        self.last_pair = None
        self.charge = None
        self._settle_deadline = None

    def issue(self, end, op, pair):
        c = self.c
        issuing = self.channels[end].issued_ms()
        age = math.ceil((self.clock() - pair.oldest) * 1000)
        if op not in ("close", "cancel"):
            if self.recheck is not None:
                require(self.recheck(pair) is True, "guard_revoked_before_dispatch")
            now = self.clock()
            require(now < c.expires and 0 <= now - pair.oldest < .5 and 0 <= age < 500,
                    "expired_before_dispatch")
        self.seq[end] += 1
        self.operations[end] = op
        e = pair.evidence[end]
        other = self.receiver if end == self.sender else self.sender
        request = dict(
            session=c.session, seq=self.seq[end], op=op, send=end == self.sender,
            local_ip=e["local_ip"], peer_ip=e["peer_ip"], port=c.port,
            peer_pin=self.pins.get(other, "") if op != "open" else "",
            bytes=c.size, android_seq=pair.sequences[0], windows_seq=pair.sequences[1],
            issued_ms=issuing, age_ms=max(0, age), flags="11111")
        if c.name_hex is not None:
            request["name_hex"] = c.name_hex
            request["sha256"] = c.sha256
        self.channels[end].write(request)

    def read(self, end):
        reply = self.channels[end].read()
        if reply is None or reply.get("session") != self.c.session:
            return None
        require(set(reply) == {"session", "seq", "result"} and type(reply["seq"]) is int
                and 0 < reply["seq"] <= self.seq[end], "invalid_response")
        value = reply["result"]
        require(type(value) is str and len(value) <= 66000 and not value.startswith("error"),
                "endpoint_refused")
        if reply["seq"] != self.seq[end]:
            # Completion can win a race against a renewal in the inbox.
            # Only accept a final signed result for the immediately preceding
            # command; this exception never extends a lease.
            if not (reply["seq"] + 1 == self.seq[end] and self.operations[end] == "renew"
                    and end in self.started and value.startswith("done ")):
                return None
        return value

    def advance(self, pair):
        require(not self.closed, "session_closed")
        try:
            return self._step(pair)
        except BaseException:
            self.stop()
            raise

    def _verify_or_settle(self, counters, now):
        require(self._settle_deadline is not None and now < self._settle_deadline,
                "insufficient_direct_counters")
        try:
            result = verify_result(self.c, self.pins, self.results, self.initial, counters)
        except Stop as exc:
            if exc.args != ("insufficient_direct_counters",):
                raise
            return None
        self.stop(completed=True)
        return result

    def _step(self, pair):
        now = self.clock()
        binding, counters = validate(pair, self.c, now)
        if self.last_pair is None:
            self.binding, self.previous, self.last_pair = binding, counters, pair
            for end in ENDS:
                self.issue(end, "open", pair)
            return
        require(now - self.last_pair.oldest < .5, "sample_gap")
        require(binding == self.binding, "path_changed")
        require(all(a >= b for a, b in zip(counters, self.previous)), "counter_reset")
        require(all(a > b for a, b in zip(pair.sequences, self.last_pair.sequences))
                and pair.oldest > self.last_pair.oldest, "sample_replay")
        self.previous, self.last_pair = counters, pair
        if len(self.results) == 2:
            return self._verify_or_settle(counters, now)
        observed = {e: self.read(e) for e in ENDS if e not in self.results}
        if len(self.pins) != 2:
            for end, status in observed.items():
                if status in (None, "pending"):
                    continue
                require(re.fullmatch("pin [0-9a-f]{64}", status) and int(status[4:], 16), "pin")
                require(self.pins.get(end, status[4:]) == status[4:], "pin_changed")
                self.pins[end] = status[4:]
            if len(self.pins) != 2:
                return
            require(self.pins["android"] != self.pins["windows"], "identical_pins")
            self.charge = self.ledger.reserve_file(bytes.fromhex(self.c.session),
                                                  self.sender + "_to_" + self.receiver, self.c.size)
            self.initial = counters
            self.issue(self.receiver, "start", pair)
            self.started.add(self.receiver)
            return
        for end in (self.receiver, self.sender):
            if end in self.results:
                continue
            status = observed[end]
            if end not in self.started:
                require(status in (None, "pin " + self.pins[end]), "pin_changed")
                if observed.get(self.receiver) == "listening":
                    self.issue(end, "start", pair)
                    self.started.add(end)
                continue
            if status is None:
                continue  # no overwrite of a pending command and no stale renewal
            if status.startswith("done "):
                require(len(self.started) == 2, "premature_completion")
                self.results[end] = status
                continue
            require(status in ("starting", "pending", "ok") or (status == "listening" and end == self.receiver) or
                    re.fullmatch(r"progress [0-9]+ " + str(self.c.size), status) or
                    (end == self.receiver and status == offer_status(self.c)), "unexpected_status")
            self.issue(end, "renew", pair)
        if len(self.results) == 2 and self._settle_deadline is None:
            self._settle_deadline = now + SETTLEMENT_WINDOW_S

    def _close_ack(self, seq, reply):
        if reply is None:
            return None
        if not isinstance(reply, dict) or set(reply) != {"session", "seq", "result"}:
            return False
        if reply["session"] != self.c.session:
            return None  # stale response for another session
        received = reply["seq"]
        if type(received) is not int or received <= 0:
            return False
        if received < seq:
            return None  # stale response for an earlier command
        if received != seq:
            return False
        result = reply["result"]
        return type(result) is str and result == "ok"

    def _await_close_acks(self, expected, deadline, wall_deadline):
        pending = dict(expected)
        while pending:
            for end in list(pending):
                if self.clock() >= deadline or time.monotonic() >= wall_deadline:
                    return False
                try:
                    reply = self.channels[end].read()
                except Exception:
                    return False
                # A mailbox read can block past the deadline even on a valid reply.
                if self.clock() >= deadline or time.monotonic() >= wall_deadline:
                    return False
                verdict = self._close_ack(pending[end], reply)
                if verdict is False:
                    return False
                if verdict is True:
                    del pending[end]
            if not pending:
                return True
            now, wall = self.clock(), time.monotonic()
            if now >= deadline or wall >= wall_deadline:
                return False
            try:
                self.sleep(min(.01, deadline - now, wall_deadline - wall))
            except Exception:
                return False
        return True

    def _cancel(self):
        for end in ENDS:
            try:
                if self.seq[end]:
                    self.issue(end, "cancel", self.last_pair)
            except Exception:
                pass

    def stop(self, completed=False):
        if self.closed:
            return
        self.closed = True
        if not completed:
            self._cancel()
            return
        started = self.clock()
        wall_started = time.monotonic()
        expected, failed = {}, False
        for end in ENDS:
            try:
                if not self.seq[end]:
                    failed = True
                    continue
                self.issue(end, "close", self.last_pair)
                expected[end] = self.seq[end]
            except Exception:
                failed = True
        if not failed:
            failed = not self._await_close_acks(
                expected, started + .40, wall_started + .40)
        if failed:
            # Fail closed: release both endpoints even when an ack is bad/missing.
            self._cancel()
            raise Stop("close_failed")