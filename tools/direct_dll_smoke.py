"""Non-networking Windows Direct DLL smoke check. No real transfers or approvals."""
import argparse
import ctypes
from pathlib import Path
import re
import secrets


def smoke(path):
    dll = ctypes.CDLL(str(path.resolve(strict=True)))
    command = dll.fastshare_direct_command
    command.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
    command.restype = ctypes.c_size_t

    def send(line):
        data = line.encode("ascii")
        out = ctypes.create_string_buffer(65536)
        n = command(data, len(data), out, len(out))
        if not 0 < n <= len(out):
            raise RuntimeError("invalid native response length")
        return out.raw[:n].decode("ascii")

    pins = set()
    for _ in range(2):
        session = secrets.token_hex(16)
        pin = send("open " + session)
        if not re.fullmatch("pin [0-9a-f]{64}", pin) or not int(pin[4:], 16):
            raise RuntimeError("temporary key generation failed")
        try:
            if not send("invalid " + session).startswith("error "):
                raise RuntimeError("invalid operation accepted")
            if send("timing " + session) != "error state":
                raise RuntimeError("unverified session timing was not rejected")
            pins.add(pin)
        finally:
            if send("close " + session) != "ok":
                raise RuntimeError("close failed")
        if send("timing " + session) != "error session":
            raise RuntimeError("closed session still visible")
    if len(pins) != 2:
        raise RuntimeError("identity reused")
    print("PASS: Windows DLL temporary identities and command validation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    smoke(parser.parse_args().dll)