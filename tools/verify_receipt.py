"""Standalone FastShare v1 receipt verification. Requires Python 3.11+ and cryptography."""
import argparse
import hashlib
import re
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def key_for(encoded, expected):
    require(re.fullmatch(r"[a-fA-F0-9]{64}", expected), "expected a 64-digit device pin")
    cert = x509.load_der_x509_certificate(bytes.fromhex(encoded))
    key = cert.public_key()
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1),
            "unsupported device key")
    spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    require(hashlib.sha256(spki).hexdigest() == expected.lower(), "unexpected device identity")
    return key


def verify(path, sender, receiver):
    limit = 24 * 1024 * 1024
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit and b"\r" not in raw and raw.endswith(b"\n"), "invalid framing")
    lines = raw[:-1].decode("ascii").split("\n", 10009)
    require(9 <= len(lines) <= 10008 and lines[0] == "FastShare signed manifest v1",
            "invalid manifest")
    require(re.fullmatch("[0-9a-f]{32}", lines[1]), "invalid transfer ID")
    require(lines[4] in ("X25519MLKEM768", "X25519", "other"), "invalid exchange")
    require(lines[-2] == "FastShare verified completion v1", "invalid completion record")
    for pos, role, pin, certificate in ((-3, "sender", sender, lines[2]), (-1, "receiver", receiver, lines[3])):
        match = re.fullmatch(role + " ([0-9a-f]{16,160})", lines[pos])
        require(match, "malformed signature")
        message = ("\n".join(lines[:pos]) + "\n").encode("ascii")
        key_for(certificate, pin).verify(bytes.fromhex(match[1]), message, ec.ECDSA(hashes.SHA256()))
    files = []
    for line in lines[5:-3]:
        row = re.fullmatch(r"([0-9a-f]{2,2048}) ([0-9]{1,20}) ([0-9a-f]{64})", line)
        require(row and int(row[2]) < 2**64, "malformed file record")
        files.append((bytes.fromhex(row[1]).decode("utf-8"), int(row[2]), row[3]))
    return lines[1], files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--sender", required=True, help="independently trusted sender SPKI SHA-256")
    parser.add_argument("--receiver", required=True, help="independently trusted receiver SPKI SHA-256")
    parser.add_argument("--file", type=Path, help="check this local file against signed size and digest")
    args = parser.parse_args()
    try:
        transfer, files = verify(args.receipt, args.sender, args.receiver)
        if args.file is not None:
            # Never open a path taken from a receipt.
            with args.file.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            matches = [name for name, size, sha in files if sha == digest and args.file.stat().st_size == size]
            require(matches, "local file does not match signed contents")
            print("Local contents match:", ascii(matches))
        print("Verified both signatures:", transfer)
        for name, size, digest in files:
            print(digest, size, ascii(name))
    except (ValueError, InvalidSignature, UnsupportedAlgorithm, OSError) as exc:
        parser.exit(1, "Verification failed: " + (str(exc) or type(exc).__name__) + "\n")


if __name__ == "__main__":
    main()
