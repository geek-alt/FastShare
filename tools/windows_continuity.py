#!/usr/bin/env python3
"""Non-mutating Windows 11 wireless/network continuity telemetry sidecar.

The collector emits JSON Lines with a before snapshot, one or more during
snapshots and an after snapshot.  It only reads OS state: it never changes VPN
settings, WLAN profiles, firewall rules, associations, DNS or routes.  Internet
probing is disabled unless an explicit host is supplied, and then uses only the
OS default resolver/routes with hard non-intrusive limits.

Fail-closed rules:
  * unavailable/denied observations are {"status": "unknown", "reason": ...};
  * WLAN identifiers and network addresses are never written to JSONL;
  * SCC/MCC/DBS are only reported when Windows advertises them, or MCC is
    derived from an explicitly advertised concurrent-channel count (>1);
  * latency/loss numbers are end-to-end probe results, not packet-loss claims.

Usage:
  python tools/windows_continuity.py --output run.jsonl --during-seconds 10
  python tools/windows_continuity.py --during-seconds 0 --output -
  python tools/windows_continuity.py --output run.jsonl --during-seconds 30 \\
      --internet-host example.com --internet-port 443 --internet-tls

Only the Python 3 standard library, Windows PowerShell 5.1+, netsh and Windows
system DLLs are used.  No elevation, ADB, adapter binding, route or profile
change is performed.
"""
from __future__ import annotations

import argparse
import base64
import collections
import ctypes
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import math
import os
import platform
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

SCHEMA = "windows-continuity/1"
COLLECTOR_NAME = "windows-continuity"

# Non-intrusive internet probe limits.  Values outside these bounds are clamped
# and the reported limits make the clamping visible.
MIN_INTERNET_INTERVAL_S = 1.0
MAX_INTERNET_INTERVAL_S = 3600.0
DEFAULT_INTERNET_INTERVAL_S = 5.0
MIN_INTERNET_TIMEOUT_S = 0.2
MAX_INTERNET_TIMEOUT_S = 5.0
DEFAULT_INTERNET_TIMEOUT_S = 2.0
MAX_HTTP_HEADER_BYTES = 16384
MAX_REQUEST_PATH_CHARS = 256
MAX_INTERNET_HOST_CHARS = 253
LATENCY_WINDOW = 4096

PS_TIMEOUT_S = 20.0
NETSH_TIMEOUT_S = 8.0
CPU_SAMPLE_SECONDS = 0.15
MIN_LOCAL_INTERVAL_S = 0.1
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

# ---------------------------------------------------------------------------
# Result helpers and redaction
# ---------------------------------------------------------------------------

_MISSING = object()


def result_ok(value: Any = _MISSING, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "ok"}
    if value is not _MISSING:
        out["value"] = value
    out.update(extra)
    return out


def result_unknown(reason: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "unknown", "reason": reason}
    out.update(extra)
    return out


def cap_ok(advertised: bool, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "ok", "advertised": bool(advertised)}
    out.update(extra)
    return out


def cap_unknown(reason: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "unknown", "reason": reason}
    out.update(extra)
    return out


class RefHasher:
    """Irreversible per-run references; the key is never emitted or persisted."""

    def __init__(self, key: bytes | None = None) -> None:
        self._key = key if key is not None else secrets.token_bytes(32)

    def ref(self, kind: str, value: str) -> str:
        digest = hmac.new(
            self._key, (kind + "\x00" + value).encode("utf-8", "replace"), hashlib.sha256
        ).hexdigest()[:12]
        return f"{kind}_{digest}"


def normalize_guid(value: Any) -> str | None:
    text = str(value or "").strip().strip("{}").lower()
    if not text:
        return None
    try:
        return str(uuid.UUID(text)).lower()
    except (ValueError, AttributeError, TypeError):
        return text[:128] if re.fullmatch(r"[0-9a-fA-F-]{1,64}", text) else None


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _finite_float(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _ratio(failures: int, attempts: int) -> float | None:
    return round(failures / attempts, 6) if attempts > 0 else None


# ---------------------------------------------------------------------------
# Native WLAN API (wlanapi.dll)
# ---------------------------------------------------------------------------

WLAN_INTERFACE_STATE_NAMES = {
    0: "not_ready",
    1: "connected",
    2: "ad_hoc_network_formed",
    3: "disconnected",
    4: "disconnecting",
    5: "associating",
    6: "discovering",
    7: "authenticating",
}
DOT11_BSS_TYPE_NAMES = {1: "infrastructure", 2: "independent", 3: "any"}
DOT11_PHY_TYPE_NAMES = {
    0: "unknown",
    1: "fhss",
    2: "dsss",
    3: "irbaseband",
    4: "ofdm",
    5: "hrdsss",
    6: "erp",
    7: "802.11n",
    8: "802.11ac",
    9: "802.11ad",
    10: "802.11ax",
    11: "802.11be",
}
DOT11_AUTH_ALGORITHM_NAMES = {
    1: "open",
    2: "shared_key",
    3: "wpa",
    4: "wpa_psk",
    5: "wpa_none",
    6: "rsna",
    7: "rsna_psk",
    8: "wpa3",
    9: "wpa3_sae",
    10: "owe",
    11: "wpa3_enterprise_192_bits",
}
DOT11_CIPHER_ALGORITHM_NAMES = {
    0x00: "none",
    0x01: "wep40",
    0x02: "tkip",
    0x04: "ccmp",
    0x05: "wep104",
    0x06: "bip",
    0x08: "gcmp",
    0x09: "gcmp_256",
    0x0A: "ccmp_256",
    0x0B: "bip_gmac_128",
    0x0C: "bip_gmac_256",
    0x0D: "bip_cmac_256",
    0x100: "wpa_use_group",
    0x101: "wep",
}
BANDS = ("2.4 GHz", "5 GHz", "6 GHz")


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    def canonical(self) -> str:
        tail = bytes(self.Data4)
        node = int.from_bytes(tail[2:8], "big")
        return str(uuid.UUID(fields=(self.Data1, self.Data2, self.Data3, tail[0], tail[1], node)))


class DOT11_SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", wintypes.ULONG), ("ucSSID", ctypes.c_ubyte * 32)]


class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("dot11BssType", ctypes.c_int),
        ("dot11Bssid", ctypes.c_ubyte * 6),
        ("dot11PhyType", ctypes.c_int),
        ("uDot11PhyIndex", wintypes.ULONG),
        ("wlanSignalQuality", wintypes.ULONG),
        ("ulRxRate", wintypes.ULONG),
        ("ulTxRate", wintypes.ULONG),
    ]


class WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("bSecurityEnabled", wintypes.BOOL),
        ("bOneXEnabled", wintypes.BOOL),
        ("dot11AuthAlgorithm", ctypes.c_int),
        ("dot11CipherAlgorithm", ctypes.c_int),
    ]


class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("isState", ctypes.c_int),
        ("wlanConnectionMode", ctypes.c_int),
        ("strProfileName", ctypes.c_wchar * 256),
        ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
        ("wlanSecurityAttributes", WLAN_SECURITY_ATTRIBUTES),
    ]


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [
        ("InterfaceGuid", GUID),
        ("strInterfaceDescription", ctypes.c_wchar * 256),
        ("isState", ctypes.c_int),
    ]


class WlanBackendError(Exception):
    def __init__(self, stage: str, win32_error: int | None = None) -> None:
        super().__init__(stage)
        self.stage = stage
        self.win32_error = win32_error


def _wlan_reason(rc: int | None) -> str:
    if rc is None:
        return "wlan_backend_unavailable"
    if rc in (5, 1314):
        return "permission_denied"
    if rc in (50, 120):
        return "not_supported"
    if rc in (1062, 1068):
        return "wlansvc_unavailable"
    if rc in (1168, 5023):
        return "not_connected_or_not_found"
    return "wlan_api_error"


def _wlan_error_extra(rc: int | None) -> dict[str, Any]:
    return {"win32_error": int(rc)} if rc is not None else {}


class _NativeWlanBackend:
    """Thin read-only ctypes binding to wlanapi.dll."""

    def __init__(self) -> None:
        self._dll: Any = None
        self._handle: Any = None
        self._ptr_type = ctypes.c_void_p
        try:
            dll = ctypes.WinDLL("wlanapi", use_last_error=True)
            dll.WlanOpenHandle.argtypes = [
                wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.HANDLE)
            ]
            dll.WlanOpenHandle.restype = wintypes.DWORD
            dll.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            dll.WlanCloseHandle.restype = wintypes.DWORD
            dll.WlanFreeMemory.argtypes = [ctypes.c_void_p]
            dll.WlanFreeMemory.restype = None
            dll.WlanEnumInterfaces.argtypes = [
                wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
            ]
            dll.WlanEnumInterfaces.restype = wintypes.DWORD
            dll.WlanQueryInterface.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(GUID),
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_int),
            ]
            dll.WlanQueryInterface.restype = wintypes.DWORD
            self._dll = dll
        except Exception as exc:  # pragma: no cover - non-Windows
            raise WlanBackendError("LoadLibrary(wlanapi)") from exc
        negotiated = wintypes.DWORD(0)
        handle = wintypes.HANDLE()
        rc = dll.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle))
        if rc != 0:
            raise WlanBackendError("WlanOpenHandle", int(rc))
        self._handle = handle

    def interfaces(self) -> list[dict[str, Any]]:
        ptr = ctypes.c_void_p()
        rc = self._dll.WlanEnumInterfaces(self._handle, None, ctypes.byref(ptr))
        if rc != 0:
            raise WlanBackendError("WlanEnumInterfaces", int(rc))
        if not ptr.value:
            raise WlanBackendError("WlanEnumInterfaces(empty)")
        try:
            count = ctypes.c_uint32.from_address(ptr.value).value
            base = ptr.value + 8  # DWORD dwNumberOfItems, DWORD dwIndex
            stride = ctypes.sizeof(WLAN_INTERFACE_INFO)
            items: list[dict[str, Any]] = []
            for index in range(min(int(count), 64)):
                info = WLAN_INTERFACE_INFO.from_address(base + index * stride)
                items.append({"guid": info.InterfaceGuid.canonical(), "state": int(info.isState)})
            return items
        finally:
            self._dll.WlanFreeMemory(ptr)

    def _query(self, guid_hex: str, opcode: int) -> tuple[int, ctypes.c_void_p, wintypes.DWORD]:
        guid = GUID()
        parsed = uuid.UUID(guid_hex)
        guid.Data1, guid.Data2, guid.Data3 = parsed.fields[0], parsed.fields[1], parsed.fields[2]
        for index, byte in enumerate(parsed.bytes[8:]):
            guid.Data4[index] = byte
        size = wintypes.DWORD(0)
        data = ctypes.c_void_p()
        value_type = ctypes.c_int(0)
        rc = self._dll.WlanQueryInterface(
            self._handle, ctypes.byref(guid), opcode, None, ctypes.byref(size), ctypes.byref(data), ctypes.byref(value_type)
        )
        if rc != 0:
            raise WlanBackendError(f"WlanQueryInterface(opcode={opcode})", int(rc))
        if not data.value or size.value == 0:
            if data.value:
                self._dll.WlanFreeMemory(data)
            raise WlanBackendError(f"WlanQueryInterface(opcode={opcode},empty)")
        return opcode, data, size

    def query_connection(self, guid_hex: str) -> WLAN_CONNECTION_ATTRIBUTES:
        opcode, data, size = self._query(guid_hex, 7)  # wlan_intf_opcode_current_connection
        try:
            if size.value < ctypes.sizeof(WLAN_CONNECTION_ATTRIBUTES):
                raise WlanBackendError("WlanQueryInterface(current_connection,short)")
            # Copy out before WlanFreeMemory: from_address() would alias freed memory.
            copied = WLAN_CONNECTION_ATTRIBUTES()
            ctypes.memmove(ctypes.byref(copied), data.value, ctypes.sizeof(WLAN_CONNECTION_ATTRIBUTES))
            return copied
        finally:
            self._dll.WlanFreeMemory(data)

    def query_channel(self, guid_hex: str) -> int:
        opcode, data, size = self._query(guid_hex, 8)  # wlan_intf_opcode_channel_number
        try:
            if size.value < ctypes.sizeof(wintypes.ULONG):
                raise WlanBackendError("WlanQueryInterface(channel_number,short)")
            return int(wintypes.ULONG.from_address(data.value).value)
        finally:
            self._dll.WlanFreeMemory(data)

    def close(self) -> None:
        if self._handle is not None and self._dll is not None:
            try:
                self._dll.WlanCloseHandle(self._handle, None)
            finally:
                self._handle = None


def parse_connection_attributes(
    attrs: WLAN_CONNECTION_ATTRIBUTES, interface_ref: str, hasher: RefHasher
) -> dict[str, Any]:
    """Convert WLAN_CONNECTION_ATTRIBUTES to a redacted association record.

    Raw SSID bytes, BSSID bytes and the profile name are deliberately discarded.
    """
    state = WLAN_INTERFACE_STATE_NAMES.get(int(attrs.isState), f"unknown_{int(attrs.isState)}")
    if int(attrs.isState) not in (1, 2):  # connected / ad_hoc_network_formed
        return result_ok({"interface_ref": interface_ref, "state": state, "connected": False})
    assoc = attrs.wlanAssociationAttributes
    sec = attrs.wlanSecurityAttributes
    ssid_len = int(assoc.dot11Ssid.uSSIDLength)
    ssid_bytes = bytes(assoc.dot11Ssid.ucSSID[: min(max(ssid_len, 0), 32)])
    profile_present = any(ord(ch) != 0 for ch in attrs.strProfileName)
    value = {
        "interface_ref": interface_ref,
        "state": state,
        "connected": True,
        "ssid": {"redacted": True, "present": bool(ssid_len > 0 and any(ssid_bytes))},
        "bssid": {"redacted": True, "present": any(int(b) for b in assoc.dot11Bssid)},
        "profile": {"redacted": True, "present": bool(profile_present)},
        "bss_type": DOT11_BSS_TYPE_NAMES.get(int(assoc.dot11BssType), f"unknown_{int(assoc.dot11BssType)}"),
        "phy_type": DOT11_PHY_TYPE_NAMES.get(int(assoc.dot11PhyType), f"unknown_{int(assoc.dot11PhyType)}"),
        "signal_quality_pct": int(assoc.wlanSignalQuality) if 0 <= int(assoc.wlanSignalQuality) <= 100 else None,
        "rx_rate_kbps": int(assoc.ulRxRate),
        "tx_rate_kbps": int(assoc.ulTxRate),
        "security": {
            "enabled": bool(sec.bSecurityEnabled),
            "one_x": bool(sec.bOneXEnabled),
            "auth": DOT11_AUTH_ALGORITHM_NAMES.get(int(sec.dot11AuthAlgorithm), f"unknown_{int(sec.dot11AuthAlgorithm)}"),
            "cipher": DOT11_CIPHER_ALGORITHM_NAMES.get(int(sec.dot11CipherAlgorithm), f"unknown_{int(sec.dot11CipherAlgorithm)}"),
        },
    }
    return result_ok(value)


def band_from_channel(channel: int) -> tuple[str | None, str]:
    """Return (band, reason).  Only unique regulatory-band mappings are accepted."""
    if not isinstance(channel, int) or isinstance(channel, bool):
        return None, "invalid_channel_number"
    if 1 <= channel <= 14:
        if channel % 4 == 1:  # 1, 5, 9, 13 also exist in 6 GHz
            return None, "channel_number_ambiguous_between_bands"
        return "2.4 GHz", "unambiguous_channel_number"
    if 15 <= channel <= 31:
        if channel % 4 == 1:  # 17, 21, 25, 29 exist only in 6 GHz
            return "6 GHz", "unambiguous_channel_number"
        return None, "invalid_channel_number"
    if 32 <= channel <= 145:
        if channel % 4 == 0:
            return "5 GHz", "unambiguous_channel_number"
        if channel % 4 == 1:
            return "6 GHz", "unambiguous_channel_number"
        return None, "invalid_channel_number"
    if 146 <= channel <= 148:
        return None, "invalid_channel_number"
    if 149 <= channel <= 177:
        if channel % 4 == 1:  # 5 GHz UNII-3 and 6 GHz share these numbers
            return None, "channel_number_ambiguous_between_bands"
        if channel % 4 == 0:
            return "5 GHz", "unambiguous_channel_number"
        return None, "invalid_channel_number"
    if 178 <= channel <= 233:
        return "6 GHz", "unambiguous_channel_number"
    return None, "channel_number_out_of_range"


def parse_netsh_band(text: str, channel: int | None) -> str | None:
    """Pick an English 'Band : X GHz' line from netsh wlan show interfaces.

    Only used as a fallback for ambiguous channel numbers.  Localized output or
    uncertainty yields None (unknown), never a guess.
    """
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            if current:
                blocks.append(current)
                current = {}
            continue
        if ":" in line:
            key, val = line.split(":", 1)
            current[key.strip().lower()] = val.strip()
    if current:
        blocks.append(current)
    candidates: set[str] = set()
    for block in blocks:
        band = block.get("band")
        if band not in BANDS:
            continue
        block_channel: int | None = None
        try:
            block_channel = int(block.get("channel", ""))
        except ValueError:
            block_channel = None
        if channel is not None and block_channel != channel:
            continue  # a band line without the queried channel cannot be attributed
        candidates.add(band)
    return next(iter(candidates)) if len(candidates) == 1 else None


def _netsh_band_lookup(channel: int) -> str | None:  # pragma: no cover - thin OS CLI wrapper
    try:
        cp = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True, timeout=NETSH_TIMEOUT_S, creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        return None
    if cp.returncode != 0:
        return None
    return parse_netsh_band(cp.stdout.decode("utf-8", "replace"), channel)


def collect_wlan(
    hasher: RefHasher,
    *,
    backend_factory: Callable[[], Any] | None = None,
    band_fallback: Callable[[int], str | None] | None = None,
) -> dict[str, Any]:
    """Collect current WLAN association/channel/band without identifiers.

    Per-field failures are independent: a denied association query does not
    erase a separately permitted channel query, and vice versa.
    """
    factory = backend_factory or _NativeWlanBackend
    fallback = band_fallback if band_fallback is not None else _netsh_band_lookup
    try:
        backend = factory()
    except WlanBackendError as exc:
        reason = _wlan_reason(exc.win32_error)
        extra = _wlan_error_extra(exc.win32_error)
        return {
            "interfaces": result_unknown(reason, **extra),
            "association": result_unknown(reason, **extra),
            "channel": result_unknown(reason, **extra),
            "band": result_unknown(reason, **extra),
            "sources": {
                "association": "wlanapi!WlanQueryInterface(current_connection)",
                "channel": "wlanapi!WlanQueryInterface(channel_number)",
                "band": "channel_number_mapping_or_netsh",
            },
        }
    except Exception:
        reason = "wlan_backend_unavailable"
        return {
            "interfaces": result_unknown(reason), "association": result_unknown(reason),
            "channel": result_unknown(reason), "band": result_unknown(reason),
            "sources": {"association": "wlanapi", "channel": "wlanapi", "band": "derived"},
        }

    try:
        try:
            raw_interfaces = backend.interfaces()
        except WlanBackendError as exc:
            reason = _wlan_reason(exc.win32_error)
            extra = _wlan_error_extra(exc.win32_error)
            unk = result_unknown(reason, **extra)
            return {
                "interfaces": unk, "association": result_unknown(reason, **extra),
                "channel": result_unknown(reason, **extra), "band": result_unknown(reason, **extra),
                "sources": {
                    "association": "wlanapi!WlanQueryInterface(current_connection)",
                    "channel": "wlanapi!WlanQueryInterface(channel_number)",
                    "band": "channel_number_mapping_or_netsh",
                },
            }
        except Exception:
            unk = result_unknown("wlan_backend_unavailable")
            return {
                "interfaces": unk, "association": result_unknown("wlan_backend_unavailable"),
                "channel": result_unknown("wlan_backend_unavailable"),
                "band": result_unknown("wlan_backend_unavailable"),
                "sources": {
                    "association": "wlanapi!WlanQueryInterface(current_connection)",
                    "channel": "wlanapi!WlanQueryInterface(channel_number)",
                    "band": "channel_number_mapping_or_netsh",
                },
            }
        if not raw_interfaces:
            no = result_unknown("no_wlan_interface")
            return {
                "interfaces": result_ok([]), "association": no, "channel": no, "band": no,
                "sources": {
                    "association": "wlanapi!WlanQueryInterface(current_connection)",
                    "channel": "wlanapi!WlanQueryInterface(channel_number)",
                    "band": "channel_number_mapping_or_netsh",
                },
            }
        summaries: list[dict[str, Any]] = []
        primary: dict[str, Any] | None = None
        for raw in raw_interfaces:
            guid = normalize_guid(raw.get("guid")) or "unknown"
            state_code = int(raw.get("state", 0))
            summary = {
                "interface_ref": hasher.ref("if", guid),
                "state": WLAN_INTERFACE_STATE_NAMES.get(state_code, f"unknown_{state_code}"),
            }
            summaries.append(summary)
            if primary is None or (state_code in (1, 2) and primary.get("_state") not in (1, 2)):
                primary = {"_state": state_code, "_guid": guid, "summary": summary}
        assert primary is not None
        iface_ref = primary["summary"]["interface_ref"]
        state_code = int(primary["_state"])
        guid = primary["_guid"]

        # Association ------------------------------------------------------
        if state_code not in (1, 2):
            association = result_ok({"interface_ref": iface_ref, "state": primary["summary"]["state"], "connected": False})
        else:
            try:
                attrs = backend.query_connection(guid)
                association = parse_connection_attributes(attrs, iface_ref, hasher)
                association["source"] = "wlanapi!WlanQueryInterface(current_connection)"
            except WlanBackendError as exc:
                association = result_unknown(
                    _wlan_reason(exc.win32_error), **_wlan_error_extra(exc.win32_error)
                )
                association["source"] = "wlanapi!WlanQueryInterface(current_connection)"
            except Exception:
                association = result_unknown("wlan_query_failed")
                association["source"] = "wlanapi!WlanQueryInterface(current_connection)"

        # Channel ----------------------------------------------------------
        channel_value: int | None = None
        if state_code not in (1, 2):
            channel = result_unknown("not_connected")
            band = result_unknown("not_connected")
        else:
            try:
                raw_channel = backend.query_channel(guid)
                if 1 <= int(raw_channel) <= 233:
                    channel_value = int(raw_channel)
                    channel = result_ok(channel_value, source="wlanapi!WlanQueryInterface(channel_number)")
                else:
                    channel = result_unknown("invalid_channel_number",
                                             source="wlanapi!WlanQueryInterface(channel_number)")
            except WlanBackendError as exc:
                channel = result_unknown(_wlan_reason(exc.win32_error), **_wlan_error_extra(exc.win32_error))
                channel["source"] = "wlanapi!WlanQueryInterface(channel_number)"
            except Exception:
                channel = result_unknown("wlan_query_failed")
                channel["source"] = "wlanapi!WlanQueryInterface(channel_number)"

            # Band ---------------------------------------------------------
            if channel_value is None:
                band = result_unknown(
                    channel.get("reason", "channel_unknown"),
                    basis="channel_number_or_netsh_band",
                )
            else:
                band_name, band_reason = band_from_channel(channel_value)
                if band_name is not None:
                    band = result_ok(band_name, channel=channel_value, basis=band_reason,
                                     source="channel_number_mapping")
                else:
                    fallback_band = None
                    if band_reason == "channel_number_ambiguous_between_bands" and fallback is not None:
                        try:
                            candidate = fallback(channel_value)
                            if candidate in BANDS:
                                fallback_band = candidate
                        except Exception:
                            fallback_band = None
                    if fallback_band is not None:
                        band = result_ok(fallback_band, channel=channel_value, basis="netsh_interface_band",
                                         source="netsh wlan show interfaces")
                    else:
                        band = result_unknown(
                            band_reason, channel=channel_value, basis="channel_number_or_netsh_band",
                            source="channel_number_mapping_or_netsh",
                        )
        return {
            "interfaces": result_ok(summaries),
            "association": association,
            "channel": channel,
            "band": band,
            "sources": {
                "association": "wlanapi!WlanQueryInterface(current_connection)",
                "channel": "wlanapi!WlanQueryInterface(channel_number)",
                "band": "channel_number_mapping_or_netsh",
            },
        }
    finally:
        try:
            backend.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# netsh wireless capability advertisements
# ---------------------------------------------------------------------------

class NetshError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _tri_state(value: str | None) -> bool | None:
    if value is None:
        return None
    v = re.sub(r"\s+", " ", value.strip().lower()).strip(" .")
    if not v or v in ("unknown", "value not available", "not available", "n/a"):
        return None
    if v.startswith("not supported") or v in ("no", "unsupported", "false", "disabled"):
        return False
    if v in ("supported", "yes", "true", "enabled") or v.startswith("supported"):
        return True
    return None


def _parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    match = re.search(r"-?\d+", value)
    return int(match.group(0)) if match else None


def parse_wireless_capabilities(text: str) -> dict[str, Any]:
    """Parse English 'netsh wlan show wirelesscapabilities' advertisement fields.

    Only whitelisted capability keys leave this function; identifiers such as
    P2P device addresses are never copied.  Unrecognized/localized output is
    unknown.  SCC/DBS are not inferred from unrelated fields; MCC is derived
    only from an advertised concurrent-channel count greater than one.
    """
    fields: dict[str, str] = {}
    for raw_line in text.splitlines():
        if ":" not in raw_line:
            continue
        key, value = raw_line.split(":", 1)
        norm = re.sub(r"\s+", " ", key.strip().lower())
        if norm:
            fields[norm] = value.strip()

    recognized = False

    def reported_cap(*keys: str) -> dict[str, Any]:
        nonlocal recognized
        for key in keys:
            if key in fields:
                recognized = True
                tri = _tri_state(fields[key])
                if tri is None:
                    return cap_unknown("reported_unknown_or_unavailable")
                return cap_ok(tri)
        return cap_unknown("not_reported_in_windows_output")

    def reported_int(*keys: str) -> dict[str, Any]:
        nonlocal recognized
        for key in keys:
            if key in fields:
                recognized = True
                number = _parse_int(fields[key])
                if number is None:
                    return result_unknown("reported_value_not_integer")
                return result_ok(number)
        return result_unknown("not_reported_in_windows_output")

    sta = reported_cap("station", "sta")
    p2p_roles = {
        "device": reported_cap("wi-fi direct device", "p2p device"),
        "go": reported_cap("wi-fi direct go", "p2p go"),
        "client": reported_cap("wi-fi direct client", "p2p client"),
        "go_5ghz": reported_cap("p2p go on 5 ghz"),
        "go_6ghz": reported_cap("p2p go on 6 ghz"),
    }
    core_roles = [p2p_roles[k] for k in ("device", "go", "client")]
    if any(r["status"] == "ok" and r.get("advertised") for r in core_roles):
        p2p = cap_ok(True, roles=p2p_roles)
    elif all(r["status"] == "ok" and not r.get("advertised") for r in core_roles):
        p2p = cap_ok(False, roles=p2p_roles)
    elif any(r["status"] == "ok" for r in core_roles):
        p2p = cap_unknown("some_core_p2p_roles_unknown", roles=p2p_roles)
    else:
        p2p = cap_unknown("p2p_roles_not_reported", roles=p2p_roles)

    soft_ap = reported_cap("soft ap")
    concurrent = reported_int("number of concurrent channels supported", "max concurrent channels")
    radios = reported_int("number of radios")
    max_clients = reported_int("p2p max mobile ap clients")
    secondary_stas = reported_int("maximum number of secondary stas supported")
    mlo = reported_int("number of mlo connections supported")
    tx_streams = reported_int("number of tx spatial streams")
    rx_streams = reported_int("number of rx spatial streams")

    # Explicit SCC / MCC / DBS advertisement lines, if a Windows release exposes them.
    scc_explicit = None
    mcc_explicit = None
    dbs_explicit = None
    for key, value in fields.items():
        if scc_explicit is None and re.fullmatch(r"scc|single[- ]channel concurrency", key):
            scc_explicit = _tri_state(value)
            recognized = True
        elif mcc_explicit is None and re.fullmatch(r"mcc|multi[- ]channel concurrency", key):
            mcc_explicit = _tri_state(value)
            recognized = True
        elif dbs_explicit is None and re.fullmatch(r"dbs|dual[- ]band simultaneous", key):
            dbs_explicit = _tri_state(value)
            recognized = True
    if not recognized:
        return {
            "status": "unknown", "reason": "unrecognized_or_localized_output",
            "source": "netsh wlan show wirelesscapabilities",
        }

    scc = cap_ok(scc_explicit, basis="explicit_windows_advertisement") if scc_explicit is not None else cap_unknown(
        "not_explicitly_advertised_by_windows", observed_max_concurrent_channels=concurrent
    )
    if mcc_explicit is not None:
        mcc = cap_ok(mcc_explicit, basis="explicit_windows_advertisement")
    elif concurrent["status"] == "ok" and concurrent["value"] >= 1:
        mcc = cap_ok(concurrent["value"] >= 2, basis="advertised_max_concurrent_channels",
                     max_concurrent_channels=concurrent["value"])
    elif concurrent["status"] == "ok":
        mcc = cap_unknown("max_concurrent_channels_reported_zero_may_mean_unavailable",
                          basis="advertised_max_concurrent_channels")
    else:
        mcc = cap_unknown(concurrent.get("reason", "concurrent_channels_not_reported"))
    dbs = cap_ok(dbs_explicit, basis="explicit_windows_advertisement") if dbs_explicit is not None else cap_unknown(
        "not_explicitly_advertised_by_windows"
    )
    interpreted = [sta, p2p, soft_ap, concurrent, radios, max_clients, secondary_stas, mlo,
                   tx_streams, rx_streams]
    if not any(item["status"] == "ok" for item in interpreted):
        return {
            "status": "unknown", "reason": "output_not_interpretable",
            "source": "netsh wlan show wirelesscapabilities",
        }

    return {
        "status": "ok",
        "source": "netsh wlan show wirelesscapabilities",
        "sta": sta,
        "p2p": p2p,
        "scc": scc,
        "mcc": mcc,
        "dbs": dbs,
        "soft_ap": soft_ap,
        "max_concurrent_channels": concurrent,
        "radios": radios,
        "p2p_max_mobile_ap_clients": max_clients,
        "max_secondary_stas": secondary_stas,
        "mlo_connections": mlo,
        "tx_spatial_streams": tx_streams,
        "rx_spatial_streams": rx_streams,
        "interpretation": "advertised_capabilities_not_active_concurrency_or_observed_mode",
    }


def run_netsh_wirelesscapabilities() -> str:  # pragma: no cover - thin OS CLI wrapper
    try:
        cp = subprocess.run(
            ["netsh", "wlan", "show", "wirelesscapabilities"],
            capture_output=True, timeout=NETSH_TIMEOUT_S, creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError as exc:
        raise NetshError("netsh_not_found") from exc
    except subprocess.TimeoutExpired as exc:
        raise NetshError("netsh_timeout") from exc
    except Exception as exc:
        raise NetshError("netsh_failed") from exc
    if cp.returncode != 0:
        raise NetshError("netsh_failed")
    return cp.stdout.decode("utf-8", "replace")


def collect_capabilities(runner: Callable[[], str] | None = None) -> dict[str, Any]:
    run = runner or run_netsh_wirelesscapabilities
    try:
        text = run()
    except NetshError as exc:
        return {
            "status": "unknown", "reason": exc.reason,
            "source": "netsh wlan show wirelesscapabilities",
        }
    except Exception:
        return {
            "status": "unknown", "reason": "netsh_failed",
            "source": "netsh wlan show wirelesscapabilities",
        }
    try:
        return parse_wireless_capabilities(text)
    except Exception:
        return {
            "status": "unknown", "reason": "capability_parse_failed",
            "source": "netsh wlan show wirelesscapabilities",
        }


# ---------------------------------------------------------------------------
# PowerShell read-only inventory: adapters, default routes, DNS counts, thermal
# ---------------------------------------------------------------------------

PS_INVENTORY_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }
function Get-WhyUnknown($err) {
  $e = $err.Exception
  if ($e -is [System.UnauthorizedAccessException] -or $e -is [System.Security.SecurityException] -or $e -is [System.Management.Automation.PSSecurityException]) { return 'permission_denied' }
  if ($e -is [System.TimeoutException]) { return 'timeout' }
  return 'powershell_query_failed'
}
function Read-Section([scriptblock]$block) {
  try {
    $items = @(& $block)
    return @{ status = 'ok'; value = $items }
  } catch {
    return @{ status = 'unknown'; reason = (Get-WhyUnknown $_) }
  }
}
$out = [ordered]@{}
$out.adapters = Read-Section {
  Get-NetAdapter -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
      Name = [string]$_.Name
      InterfaceDescription = [string]$_.InterfaceDescription
      Status = [string]$_.Status
      ifIndex = [int]$_.ifIndex
      InterfaceGuid = [string]$_.InterfaceGuid
      Virtual = [bool]$_.Virtual
      HardwareInterface = [bool]$_.HardwareInterface
      MediaType = [string]$_.MediaType
      PhysicalMediaType = [string]$_.PhysicalMediaType
    }
  }
}
$out.routes4 = Read-Section {
  Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } | ForEach-Object {
    $im = $null
    if ($null -ne $_.InterfaceMetric) { $im = [int]$_.InterfaceMetric }
    [pscustomobject]@{
      InterfaceIndex = [int]$_.ifIndex
      RouteMetric = [int]$_.RouteMetric
      InterfaceMetric = $im
      NextHop = [string]$_.NextHop
      Protocol = [string]$_.Protocol
      State = [string]$_.State
      DestinationPrefix = [string]$_.DestinationPrefix
    }
  }
}
$out.routes6 = Read-Section {
  Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq '::/0' } | ForEach-Object {
    $im = $null
    if ($null -ne $_.InterfaceMetric) { $im = [int]$_.InterfaceMetric }
    [pscustomobject]@{
      InterfaceIndex = [int]$_.ifIndex
      RouteMetric = [int]$_.RouteMetric
      InterfaceMetric = $im
      NextHop = [string]$_.NextHop
      Protocol = [string]$_.Protocol
      State = [string]$_.State
      DestinationPrefix = [string]$_.DestinationPrefix
    }
  }
}
$out.dns = Read-Section {
  Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {
    $servers = @($_.ServerAddresses | Where-Object { $_ })
    [pscustomobject]@{
      InterfaceIndex = [int]$_.InterfaceIndex
      AddressFamily = [int]$_.AddressFamily
      ServerCount = [int]$servers.Count
    }
  }
}
$out.thermal_acpi = Read-Section {
  Get-CimInstance -Namespace 'root/wmi' -ClassName 'MSAcpi_ThermalZoneTemperature' -ErrorAction Stop | ForEach-Object {
    if ($null -ne $_.CurrentTemperature) {
      [pscustomobject]@{ RawTenthsKelvin = [double]$_.CurrentTemperature }
    }
  }
}
$out.thermal_probe = Read-Section {
  Get-CimInstance -Namespace 'root/cimv2' -ClassName 'Win32_TemperatureProbe' -ErrorAction Stop | ForEach-Object {
    if ($null -ne $_.CurrentReading) {
      [pscustomobject]@{ RawCelsius = [double]$_.CurrentReading }
    }
  }
}
$out | ConvertTo-Json -Depth 6 -Compress
"""

VPN_ADAPTER_RE = re.compile(
    r"(?i)(?:\bvpn\b|vpn$|wireguard|wintun|openvpn|tailscale|zerotier|anyconnect|globalprotect|"
    r"pulse[\s_-]*secure|fortinet|fortissl|sangfor|sonicwall|netextender|nordlynx|mullvad|"
    r"cloudflare[\s_-]*warp|tap-windows|tap-[a-z0-9]+vpn|check[\s_-]*point|"
    r"ikev2|l2tp|pptp|sstp|juniper|big-ip)"
)
WIFI_ADAPTER_RE = re.compile(r"(?i)(?:wi-?fi|wireless|wlan|802\.11)")


class PowerShellError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def run_powershell_inventory() -> dict[str, Any]:  # pragma: no cover - OS subprocess wrapper
    exe = "powershell.exe" if os.name == "nt" else "pwsh"
    encoded = base64.b64encode(PS_INVENTORY_SCRIPT.encode("utf-16le")).decode("ascii")
    cmd = [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded]
    try:
        cp = subprocess.run(
            cmd, capture_output=True, timeout=PS_TIMEOUT_S, creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError as exc:
        raise PowerShellError("powershell_not_found") from exc
    except subprocess.TimeoutExpired as exc:
        raise PowerShellError("powershell_timeout") from exc
    except Exception as exc:
        raise PowerShellError("powershell_failed") from exc
    if cp.returncode != 0:
        raise PowerShellError("powershell_failed")
    try:
        data = json.loads(cp.stdout.decode("utf-8-sig", "replace"))
    except Exception as exc:
        raise PowerShellError("powershell_invalid_json") from exc
    if not isinstance(data, dict):
        raise PowerShellError("powershell_invalid_json")
    return data


def _ps_section(raw: dict[str, Any] | None, key: str) -> tuple[str, Any, str | None]:
    if raw is None:
        return "unknown", None, "powershell_inventory_unavailable"
    section = raw.get(key)
    if not isinstance(section, dict):
        return "unknown", None, "section_missing"
    if section.get("status") != "ok":
        return "unknown", None, str(section.get("reason") or "powershell_query_failed")
    value = section.get("value")
    if value is None:
        return "ok", [], None
    if isinstance(value, list):
        return "ok", value, None
    return "ok", [value], None


def _normalize_adapters(raw: dict[str, Any] | None, hasher: RefHasher) -> tuple[dict[str, Any], dict[int, dict[str, Any]]]:
    status, items, reason = _ps_section(raw, "adapters")
    if status != "ok":
        return result_unknown(reason or "powershell_query_failed"), {}
    summaries: list[dict[str, Any]] = []
    by_index: dict[int, dict[str, Any]] = {}
    for item in items or []:
        if not isinstance(item, dict):
            continue
        try:
            if_index = int(item.get("ifIndex"))
        except (TypeError, ValueError):
            continue
        guid = normalize_guid(item.get("InterfaceGuid")) or f"ifindex:{if_index}"
        interface_ref = hasher.ref("if", guid)
        virtual = bool(item.get("Virtual"))
        hardware = bool(item.get("HardwareInterface"))
        media_type = str(item.get("MediaType") or "")
        physical = str(item.get("PhysicalMediaType") or "")
        name_desc = f"{item.get('Name') or ''} {item.get('InterfaceDescription') or ''}"
        vpn_keyword = bool(VPN_ADAPTER_RE.search(name_desc))
        vpn_virtual = bool(virtual and vpn_keyword)
        wifi = bool(media_type.lower() == "native 802.11" or "802.11" in physical.lower()
                    or WIFI_ADAPTER_RE.search(name_desc))
        kind = "vpn_virtual" if vpn_virtual else ("wlan" if wifi else ("other_virtual" if virtual else "other"))
        summary = {
            "interface_ref": interface_ref,
            "if_index": if_index,
            "kind": kind,
            "status": str(item.get("Status") or "unknown"),
            "virtual": virtual,
            "hardware_interface": hardware,
            "vpn_virtual": vpn_virtual,
            "vpn_evidence": (["virtual_adapter"] if virtual else []) + (["vpn_driver_or_name_keyword"] if vpn_keyword else []),
            "wlan": wifi,
            "media_type": media_type,
            "physical_media_type": physical,
        }
        summaries.append(summary)
        by_index[if_index] = summary
    summaries.sort(key=lambda s: (s["if_index"], s["interface_ref"]))
    return result_ok(summaries), by_index


def _route_family(
    raw: dict[str, Any] | None,
    key: str,
    expected_prefix: str,
    family: str,
    adapters_known: bool,
    by_index: dict[int, dict[str, Any]],
    hasher: RefHasher,
) -> dict[str, Any]:
    status, items, reason = _ps_section(raw, key)
    if status != "ok":
        return result_unknown(reason or "powershell_query_failed")
    routes: list[dict[str, Any]] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        destination = str(item.get("DestinationPrefix") or "")
        if destination != expected_prefix:
            continue
        try:
            if_index = int(item.get("InterfaceIndex"))
            route_metric = int(item.get("RouteMetric", 0))
        except (TypeError, ValueError):
            continue
        adapter = by_index.get(if_index)
        if adapter is not None:
            interface_ref = adapter["interface_ref"]
            vpn_attr = result_ok(adapter["vpn_virtual"])
            adapter_seen = True
        else:
            interface_ref = hasher.ref("if-index", str(if_index))
            vpn_attr = result_unknown("adapter_metadata_unavailable" if adapters_known else "adapters_unknown")
            adapter_seen = False
        interface_metric = item.get("InterfaceMetric")
        parsed_interface_metric: int | None = None
        if interface_metric is not None:
            try:
                parsed_interface_metric = int(interface_metric)
            except (TypeError, ValueError):
                parsed_interface_metric = None
        next_hop = str(item.get("NextHop") or "")
        next_hop_kind = "unspecified" if next_hop in ("", "0.0.0.0", "::") else "gateway"
        route: dict[str, Any] = {
            "family": family,
            "destination": destination,
            "interface_ref": interface_ref,
            "if_index": if_index,
            "adapter_metadata_seen": adapter_seen,
            "vpn_virtual": vpn_attr,
            "route_metric": route_metric,
            "interface_metric": parsed_interface_metric,
            "effective_metric_known": parsed_interface_metric is not None,
            "protocol": str(item.get("Protocol") or "unknown"),
            "state": str(item.get("State") or "unknown"),
            "next_hop": {"redacted": True, "kind": next_hop_kind},
        }
        if parsed_interface_metric is not None:
            route["effective_metric"] = parsed_interface_metric + route_metric
        routes.append(route)
    return result_ok(routes)


def _normalize_dns_counts(
    raw: dict[str, Any] | None, hasher: RefHasher, by_index: dict[int, dict[str, Any]] | None = None
) -> dict[str, Any]:
    status, items, reason = _ps_section(raw, "dns")
    if status != "ok":
        return result_unknown(reason or "powershell_query_failed")
    out: list[dict[str, Any]] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        try:
            if_index = int(item.get("InterfaceIndex"))
            server_count = int(item.get("ServerCount", 0))
            family_id = int(item.get("AddressFamily", 0))
        except (TypeError, ValueError):
            continue
        family = "ipv4" if family_id == 2 else ("ipv6" if family_id == 23 else f"family_{family_id}")
        adapter = (by_index or {}).get(if_index)
        interface_ref = adapter["interface_ref"] if adapter is not None else hasher.ref("if-index", str(if_index))
        out.append({
            "interface_ref": interface_ref,
            "if_index": if_index,
            "family": family,
            "server_count": server_count,
            "addresses": "not_collected",
        })
    out.sort(key=lambda d: (d["family"], d["if_index"]))
    return result_ok(out)


def normalize_inventory(
    raw: dict[str, Any] | None, hasher: RefHasher, raw_error: str | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Turn raw PowerShell inventory into redacted network and thermal records."""
    adapters, by_index = _normalize_adapters(raw, hasher)
    adapters_known = adapters["status"] == "ok"
    routes4 = _route_family(raw, "routes4", "0.0.0.0/0", "ipv4", adapters_known, by_index, hasher)
    routes6 = _route_family(raw, "routes6", "::/0", "ipv6", adapters_known, by_index, hasher)
    if adapters_known:
        vpn_virtual = result_ok([
            {
                "interface_ref": a["interface_ref"],
                "if_index": a["if_index"],
                "status": a["status"],
                "kind": a["kind"],
                "virtual": a["virtual"],
                "vpn_evidence": a["vpn_evidence"],
                "media_type": a["media_type"],
            }
            for a in adapters["value"] if a["vpn_virtual"]
        ])
    else:
        vpn_virtual = result_unknown("adapters_unknown")
    dns_counts = _normalize_dns_counts(raw, hasher, by_index)
    network = {
        "adapters": adapters,
        "default_routes": {
            "ipv4": routes4,
            "ipv6": routes6,
            "ranking": "all_active_default_routes_listed_not_ranked",
        },
        "vpn_virtual_adapters": vpn_virtual,
        "dns_server_counts": dns_counts,
        "sources": {
            "adapters": "powershell!Get-NetAdapter",
            "routes": "powershell!Get-NetRoute(ActiveStore)",
            "dns_counts": "powershell!Get-DnsClientServerAddress(count_only)",
        },
    }
    if raw is None and raw_error:
        return {
            "adapters": result_unknown(raw_error),
            "default_routes": {
                "ipv4": result_unknown(raw_error), "ipv6": result_unknown(raw_error),
                "ranking": "all_active_default_routes_listed_not_ranked",
            },
            "vpn_virtual_adapters": result_unknown(raw_error),
            "dns_server_counts": result_unknown(raw_error),
            "sources": network["sources"],
        }, result_unknown(raw_error)
    return network, normalize_thermal(raw)


def normalize_thermal(raw: dict[str, Any] | None) -> dict[str, Any]:
    readings: list[dict[str, Any]] = []
    observations: dict[str, str] = {}
    for key, source, is_acpi in (
        ("thermal_acpi", "acpi_thermal_zone", True),
        ("thermal_probe", "win32_temperature_probe", False),
    ):
        status, items, reason = _ps_section(raw, key)
        if status != "ok":
            observations[source] = reason or "powershell_query_failed"
            continue
        found = 0
        for item in items or []:
            if not isinstance(item, dict):
                continue
            celsius: float | None = None
            if is_acpi:
                raw_tenths = _finite_float(item.get("RawTenthsKelvin"))
                if raw_tenths is not None:
                    celsius = raw_tenths / 10.0 - 273.15
            else:
                celsius = _finite_float(item.get("RawCelsius"))
                if celsius == 0.0:
                    celsius = None  # WMI reports 0 when no numeric sensor reading exists
            if celsius is None or not (-40.0 <= celsius <= 150.0):
                continue
            readings.append({"source": source, "celsius": round(celsius, 2)})
            found += 1
        observations[source] = "ok" if found else "no_valid_numeric_reading"
    if readings:
        return result_ok({
            "readings": readings,
            "max_c": max(r["celsius"] for r in readings),
            "observations": observations,
            "interpretation": "temperature_only_no_throttling_attribution",
        })
    return result_unknown("not_observable", observations=observations)


# ---------------------------------------------------------------------------
# CPU and memory (native Windows, no subprocess)
# ---------------------------------------------------------------------------

class FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def _filetime_ticks(ft: FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def collect_cpu(sample_seconds: float = CPU_SAMPLE_SECONDS) -> dict[str, Any]:
    if os.name != "nt":
        return result_unknown("not_windows")
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetSystemTimes.argtypes = [
            ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME)
        ]
        kernel32.GetSystemTimes.restype = wintypes.BOOL
        idle1, kernel1, user1 = FILETIME(), FILETIME(), FILETIME()
        if not kernel32.GetSystemTimes(ctypes.byref(idle1), ctypes.byref(kernel1), ctypes.byref(user1)):
            return result_unknown("get_system_times_failed")
        window = max(0.01, float(sample_seconds))
        time.sleep(window)
        idle2, kernel2, user2 = FILETIME(), FILETIME(), FILETIME()
        if not kernel32.GetSystemTimes(ctypes.byref(idle2), ctypes.byref(kernel2), ctypes.byref(user2)):
            return result_unknown("get_system_times_failed")
        idle_d = _filetime_ticks(idle2) - _filetime_ticks(idle1)
        kernel_d = _filetime_ticks(kernel2) - _filetime_ticks(kernel1)
        user_d = _filetime_ticks(user2) - _filetime_ticks(user1)
        total = kernel_d + user_d  # kernel time includes idle time
        if total <= 0 or idle_d < 0 or kernel_d < 0 or user_d < 0:
            return result_unknown("insufficient_cpu_time_delta")
        busy = max(0, total - idle_d)
        utilization = min(100.0, max(0.0, 100.0 * busy / total))
        return result_ok({
            "utilization_pct": round(utilization, 3),
            "window_ms": int(round(window * 1000)),
            "scope": "system_all_logical_processors",
        })
    except Exception:
        return result_unknown("cpu_query_failed")


def collect_memory() -> dict[str, Any]:
    if os.name != "nt":
        return result_unknown("not_windows")
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
        kernel32.GlobalMemoryStatusEx.restype = wintypes.BOOL
        status = MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if not kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return result_unknown("global_memory_status_failed")
        total = int(status.ullTotalPhys)
        available = int(status.ullAvailPhys)
        value = {
            "total_physical_bytes": total,
            "available_physical_bytes": available,
            "used_physical_bytes": max(0, total - available),
            "physical_utilization_pct": round(float(status.dwMemoryLoad), 3),
            "commit_total_bytes": int(status.ullTotalPageFile),
            "commit_available_bytes": int(status.ullAvailPageFile),
            "scope": "system_physical_memory",
        }
        # Best-effort current-process working set; absent on failure, never guessed.
        try:
            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
                ]
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD
            ]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
            if psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
                value["collector_process_working_set_bytes"] = int(counters.WorkingSetSize)
        except Exception:
            pass
        return result_ok(value)
    except Exception:
        return result_unknown("memory_query_failed")


def collect_resources(thermal: dict[str, Any], cpu_sample_seconds: float = CPU_SAMPLE_SECONDS) -> dict[str, Any]:
    return {
        "cpu": collect_cpu(cpu_sample_seconds),
        "memory": collect_memory(),
        "thermal": thermal,
    }


# ---------------------------------------------------------------------------
# Explicit opt-in internet control probe
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class InternetConfig:
    host: str
    port: int
    tls: bool
    path: str
    interval_s: float
    timeout_s: float
    interval_clamped: bool
    timeout_clamped: bool
    host_is_literal_ip: bool

    @property
    def host_ref_input(self) -> str:
        return self.host.lower()

    def limits(self) -> dict[str, Any]:
        return {
            "min_interval_s": MIN_INTERNET_INTERVAL_S,
            "max_interval_s": MAX_INTERNET_INTERVAL_S,
            "effective_interval_s": self.interval_s,
            "min_timeout_s": MIN_INTERNET_TIMEOUT_S,
            "max_timeout_s": MAX_INTERNET_TIMEOUT_S,
            "effective_timeout_s": self.timeout_s,
            "interval_clamped": self.interval_clamped,
            "timeout_clamped": self.timeout_clamped,
            "max_in_flight": 1,
            "method": "HEAD",
            "max_header_bytes": MAX_HTTP_HEADER_BYTES,
            "max_connections": 1,
            "explicit_host_opt_in": True,
            "os_default_dns_and_routes_only": True,
            "interface_pinning": False,
        }


def make_internet_config(
    host: str,
    *,
    port: int = 80,
    tls: bool = False,
    path: str = "/",
    interval_s: float = DEFAULT_INTERNET_INTERVAL_S,
    timeout_s: float = DEFAULT_INTERNET_TIMEOUT_S,
) -> InternetConfig:
    if not isinstance(host, str):
        raise ValueError("internet host must be a string")
    host = host.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or len(host) > MAX_INTERNET_HOST_CHARS:
        raise ValueError("internet host must be 1..253 characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host):
        raise ValueError("internet host contains whitespace or control characters")
    if any(ch in host for ch in "/\\@?#") or "://" in host:
        raise ValueError("internet host must be a bare hostname or IP literal, not a URL")
    if not re.fullmatch(r"[A-Za-z0-9._:%\-\[\]]+", host):
        raise ValueError("internet host contains unsupported characters")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("internet port must be an integer in 1..65535")
    if not isinstance(path, str) or not path.startswith("/") or len(path) > MAX_REQUEST_PATH_CHARS:
        raise ValueError("internet path must start with '/' and be at most 256 characters")
    if not path.isascii():
        raise ValueError("internet path must be ASCII")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise ValueError("internet path contains whitespace or control characters")
    try:
        interval = float(interval_s)
        timeout = float(timeout_s)
    except (TypeError, ValueError) as exc:
        raise ValueError("interval and timeout must be numbers") from exc
    if not math.isfinite(interval) or not math.isfinite(timeout):
        raise ValueError("interval and timeout must be finite")
    if interval < 0 or timeout <= 0:
        raise ValueError("interval must be >= 0 and timeout must be > 0")
    effective_interval = min(MAX_INTERNET_INTERVAL_S, max(MIN_INTERNET_INTERVAL_S, interval))
    effective_timeout = min(MAX_INTERNET_TIMEOUT_S, max(MIN_INTERNET_TIMEOUT_S, timeout))
    try:
        literal = bool(ipaddress.ip_address(host))
    except ValueError:
        literal = False
    return InternetConfig(
        host=host, port=port, tls=bool(tls), path=path,
        interval_s=effective_interval, timeout_s=effective_timeout,
        interval_clamped=(interval != effective_interval),
        timeout_clamped=(timeout != effective_timeout),
        host_is_literal_ip=literal,
    )


class ProbeTimeout(Exception):
    pass


class _RequestError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _net_reason(exc: BaseException) -> str:
    if isinstance(exc, _RequestError):
        return exc.reason
    if isinstance(exc, ProbeTimeout):
        return "timeout"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, socket.gaierror):
        return "dns_resolution_failed"
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    if isinstance(exc, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(exc, ConnectionResetError):
        return "connection_reset"
    if isinstance(exc, BrokenPipeError):
        return "connection_closed"
    if isinstance(exc, OSError):
        return "network_error"
    return "probe_error"


def _bounded_getaddrinfo(host: str, port: int, timeout: float) -> list[Any]:
    """OS getaddrinfo bounded by a daemon thread so a hung resolver cannot stall the sidecar."""
    box: dict[str, Any] = {}
    done = threading.Event()

    def worker() -> None:
        try:
            box["value"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except BaseException as exc:  # noqa: BLE001 - only the exception type is reported
            box["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(target=worker, name="windows-continuity-dns", daemon=True)
    thread.start()
    if not done.wait(max(0.05, timeout)):
        raise ProbeTimeout("dns_timeout")
    if "error" in box:
        raise box["error"]
    value = box.get("value")
    if not isinstance(value, list) or not value:
        raise _RequestError("dns_empty_result")
    return value


def _latency_stats(values: Sequence[float]) -> dict[str, Any]:
    if not values:
        return result_unknown("no_successful_samples")
    return {
        "status": "ok",
        "samples": len(values),
        "window": len(values),
        "last_ms": round(values[-1], 3),
        "min_ms": round(min(values), 3),
        "mean_ms": round(sum(values) / len(values), 3),
        "max_ms": round(max(values), 3),
    }


def _loss_stats(attempts: int, failures: int) -> dict[str, Any]:
    if attempts <= 0:
        return {"status": "unknown", "reason": "no_attempts", "attempts": 0, "failures": 0}
    return {
        "status": "ok",
        "attempts": attempts,
        "failures": failures,
        "ratio": _ratio(failures, attempts),
        "interpretation": "probe_failure_ratio_not_packet_loss",
    }


class InternetProbe:
    """Persistent HTTP/1.1 HEAD control connection over the OS default route.

    Each due cycle performs one bounded OS-resolver lookup and one HEAD request
    on a keep-alive TCP socket.  A broken socket is closed and reconnected on
    the next due cycle.  DNS failures never masquerade as TCP failures; when a
    control socket already exists it can still be probed while DNS fails.
    """

    def __init__(self, config: InternetConfig, hasher: RefHasher, clock: Callable[[], float] | None = None) -> None:
        self.config = config
        self._hasher = hasher
        self._clock = clock or time.monotonic
        self._sock: Any | None = None
        self._next_due: float | None = None
        self._closed = False
        self._dns_latencies: collections.deque[float] = collections.deque(maxlen=LATENCY_WINDOW)
        self._tcp_latencies: collections.deque[float] = collections.deque(maxlen=LATENCY_WINDOW)
        self._dns_attempts = 0
        self._dns_failures = 0
        self._dns_last: dict[str, Any] = result_unknown("not_attempted")
        self._tcp_attempts = 0
        self._tcp_failures = 0
        self._tcp_last: dict[str, Any] = result_unknown("not_attempted")
        self._connections_opened = 0
        self._connect_failures = 0
        self._reused_socket_requests = 0
        self._skipped_due_to_dns = 0

    def _close_socket(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    def close(self) -> None:
        self._close_socket()
        self._closed = True

    def _dns_probe(self) -> list[Any] | None:
        if self.config.host_is_literal_ip:
            self._dns_last = result_unknown("literal_ip_no_dns")
            return None
        started = self._clock()
        self._dns_attempts += 1
        try:
            infos = _bounded_getaddrinfo(self.config.host, self.config.port, self.config.timeout_s)
            elapsed_ms = max(0.0, (self._clock() - started) * 1000.0)
            self._dns_latencies.append(elapsed_ms)
            self._dns_last = result_ok({"latency_ms": round(elapsed_ms, 3)})
            return infos
        except Exception as exc:  # classify, never emit raw resolver errors
            self._dns_failures += 1
            self._dns_last = result_unknown(_net_reason(exc))
            return None

    def _connect(self, infos: list[Any]) -> Any | None:
        started = self._clock()
        last_reason = "connection_failed"
        for info in infos:
            try:
                af, socktype, proto = info[0], info[1], info[2]
                sockaddr = info[4]
            except (IndexError, TypeError):
                last_reason = "invalid_resolver_result"
                continue
            sock = None
            try:
                sock = socket.socket(af, socktype, proto)
                remaining = self.config.timeout_s - max(0.0, self._clock() - started)
                if remaining <= 0:
                    raise ProbeTimeout("connect_timeout")
                sock.settimeout(remaining)
                sock.connect(sockaddr)
                if self.config.tls:
                    remaining = self.config.timeout_s - max(0.0, self._clock() - started)
                    if remaining <= 0:
                        raise ProbeTimeout("tls_timeout")
                    context = ssl.create_default_context()
                    sock.settimeout(remaining)
                    sock = context.wrap_socket(sock, server_hostname=self.config.host)
                return sock
            except Exception as exc:
                last_reason = _net_reason(exc)
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass
        raise _RequestError(last_reason)

    def _host_header(self) -> str:
        host = self.config.host
        rendered = f"[{host}]" if ":" in host and not host.startswith("[") else host
        default_port = 443 if self.config.tls else 80
        return rendered if self.config.port == default_port else f"{rendered}:{self.config.port}"

    def _request_bytes(self) -> bytes:
        request = (
            f"HEAD {self.config.path} HTTP/1.1\r\n"
            f"Host: {self._host_header()}\r\n"
            "User-Agent: fastshare-windows-continuity/1\r\n"
            "Accept: */*\r\n"
            "Connection: keep-alive\r\n"
            "\r\n"
        )
        return request.encode("ascii")

    @staticmethod
    def _response_disposition(header_text: str) -> tuple[int, bool]:
        head, _, _ = header_text.partition("\r\n\r\n")
        lines = head.split("\r\n")
        if not lines:
            raise _RequestError("invalid_http_response")
        match = re.match(r"^HTTP/(\d(?:\.\d)?)\s+(\d{3})(?:\s|$)", lines[0])
        if not match:
            raise _RequestError("invalid_http_response")
        version, status = match.group(1), int(match.group(2))
        connection_tokens: set[str] = set()
        for line in lines[1:]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            if key.strip().lower() == "connection":
                connection_tokens.update(v.strip().lower() for v in value.split(",") if v.strip())
        keep_alive = "close" not in connection_tokens and (version != "1.0" or "keep-alive" in connection_tokens)
        if status == 101:
            keep_alive = False
        return status, keep_alive

    def _control_probe(self, infos: list[Any] | None) -> None:
        new_connection = False
        if self._sock is None:
            lookup_infos = infos
            if lookup_infos is None:
                if self.config.host_is_literal_ip:
                    try:
                        lookup_infos = _bounded_getaddrinfo(self.config.host, self.config.port, self.config.timeout_s)
                    except Exception as exc:
                        self._tcp_last = result_unknown(_net_reason(exc), stage="address_setup")
                        return
                else:
                    self._skipped_due_to_dns += 1
                    self._tcp_last = result_unknown("dns_unavailable", stage="not_attempted")
                    return
            try:
                self._sock = self._connect(lookup_infos)
                self._connections_opened += 1
                new_connection = True
            except Exception as exc:
                self._tcp_attempts += 1
                self._tcp_failures += 1
                self._connect_failures += 1
                self._tcp_last = result_unknown(_net_reason(exc), stage="connect")
                return

        # One HEAD probe over the continuing control socket.
        self._tcp_attempts += 1
        if not new_connection:
            self._reused_socket_requests += 1
        started = self._clock()
        try:
            sock = self._sock
            if sock is None:
                raise _RequestError("control_socket_closed")
            sock.settimeout(self.config.timeout_s)
            sock.sendall(self._request_bytes())
            buffer = bytearray()
            deadline = started + self.config.timeout_s
            while b"\r\n\r\n" not in buffer:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise ProbeTimeout("response_timeout")
                try:
                    sock.settimeout(remaining)
                except Exception:
                    pass
                chunk = sock.recv(4096)
                if not chunk:
                    raise _RequestError("connection_closed")
                buffer.extend(chunk)
                if len(buffer) > MAX_HTTP_HEADER_BYTES:
                    raise _RequestError("response_headers_too_large")
            status, keep_alive = self._response_disposition(buffer.decode("iso-8859-1", "replace"))
            elapsed_ms = max(0.0, (self._clock() - started) * 1000.0)
            self._tcp_latencies.append(elapsed_ms)
            self._tcp_last = result_ok({
                "latency_ms": round(elapsed_ms, 3),
                "http_status": status,
                "connection_reused": not new_connection,
                "keep_alive": keep_alive,
            })
            if not keep_alive:
                self._close_socket()
        except Exception as exc:
            self._tcp_failures += 1
            self._tcp_last = result_unknown(_net_reason(exc), stage="request")
            self._close_socket()

    def sample(self) -> dict[str, Any]:
        """Run a due probe cycle and return the report (also used for non-due snapshots)."""
        if self._closed:
            return self.report()
        now = self._clock()
        if self._next_due is None or now >= self._next_due - 1e-9:
            infos = self._dns_probe()
            self._control_probe(infos)
            self._next_due = self._clock() + self.config.interval_s
        return self.report()

    def report(self) -> dict[str, Any]:
        cfg = self.config
        dns_status_ok = cfg.host_is_literal_ip is False and self._dns_attempts > 0
        if cfg.host_is_literal_ip:
            dns_report = {
                "status": "unknown",
                "reason": "literal_ip_no_dns",
                "resolver": "os_default_getaddrinfo",
                "attempts": 0,
                "failures": 0,
                "loss": result_unknown("not_applicable_literal_ip"),
                "latency_ms": result_unknown("not_applicable_literal_ip"),
                "last": self._dns_last,
                "cache_effect_possible": False,
            }
        else:
            dns_report = {
                "status": "ok" if dns_status_ok else "unknown",
                "reason": None if dns_status_ok else (self._dns_last.get("reason") or "not_attempted"),
                "resolver": "os_default_getaddrinfo",
                "attempts": self._dns_attempts,
                "failures": self._dns_failures,
                "loss": _loss_stats(self._dns_attempts, self._dns_failures),
                "latency_ms": _latency_stats(list(self._dns_latencies)),
                "last": self._dns_last,
                "cache_effect_possible": True,
                "interpretation": "os_resolver_end_to_end_includes_cache_not_packet_loss_claim",
            }
            if dns_status_ok:
                dns_report.pop("reason")
        tcp_ok = self._tcp_attempts > 0
        tcp_report = {
            "status": "ok" if tcp_ok else "unknown",
            "reason": None if tcp_ok else (self._tcp_last.get("reason") or "not_attempted"),
            "transport": "tcp",
            "application_probe": "http_head_keepalive",
            "port": cfg.port,
            "tls": cfg.tls,
            "control_socket_open": self._sock is not None and not self._closed,
            "connections_opened": self._connections_opened,
            "connect_failures": self._connect_failures,
            "requests_on_persistent_socket": self._reused_socket_requests,
            "skipped_due_to_dns_failure": self._skipped_due_to_dns,
            "attempts": self._tcp_attempts,
            "failures": self._tcp_failures,
            "loss": _loss_stats(self._tcp_attempts, self._tcp_failures),
            "latency_ms": _latency_stats(list(self._tcp_latencies)),
            "last": self._tcp_last,
            "uses_os_default_routes": True,
            "interface_pinned": False,
            "interpretation": "control_socket_probe_failure_ratio_not_packet_loss_claim",
        }
        if tcp_ok:
            tcp_report.pop("reason")
        if dns_status_ok and tcp_ok:
            overall, overall_reason = "ok", None
        elif cfg.host_is_literal_ip and tcp_ok:
            overall, overall_reason = "ok", None
        elif dns_status_ok or tcp_ok:
            overall, overall_reason = "partial", "one_probe_kind_not_yet_measured"
        else:
            overall, overall_reason = "unknown", (self._tcp_last.get("reason") or "no_probe_completed_yet")
        report: dict[str, Any] = {
            "enabled": True,
            "status": overall,
            "mode": "explicit_opt_in_internet_control",
            "host_ref": self._hasher.ref("host", cfg.host_ref_input),
            "host_is_literal_ip": cfg.host_is_literal_ip,
            "port": cfg.port,
            "tls": cfg.tls,
            "path": cfg.path,
            "uses_os_default_dns_and_routes": True,
            "pins_to_interface": False,
            "dns": dns_report,
            "tcp": tcp_report,
            "limits": cfg.limits(),
        }
        if overall_reason is not None:
            report["reason"] = overall_reason
        return report


def disabled_liveness() -> dict[str, Any]:
    return {
        "enabled": False,
        "status": "unknown",
        "reason": "explicit_internet_host_opt_in_required",
        "requires_explicit_opt_in": True,
        "dns": result_unknown("internet_probe_not_enabled"),
        "tcp": result_unknown("internet_probe_not_enabled"),
        "uses_os_default_dns_and_routes": True,
        "note": "No internet TCP, UDP, ICMP or DNS probe was sent.",
    }


# ---------------------------------------------------------------------------
# Record assembly and run lifecycle
# ---------------------------------------------------------------------------

def _walk_status(node: Any, path: str = "", unknowns: list[str] | None = None, counts: dict[str, int] | None = None) -> None:
    if unknowns is None:
        unknowns = []
    if counts is None:
        counts = {"ok": 0, "unknown": 0}
    if isinstance(node, dict):
        status = node.get("status")
        if status in ("ok", "unknown"):
            counts[status] += 1
            if status == "unknown":
                if path:
                    unknowns.append(path)
                return
        for key, value in node.items():
            if isinstance(value, (dict, list)):
                _walk_status(value, f"{path}.{key}" if path else key, unknowns, counts)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            if isinstance(item, (dict, list)):
                _walk_status(item, f"{path}[{index}]", unknowns, counts)


def summarize_record(snapshot: dict[str, Any]) -> tuple[str, list[str]]:
    unknowns: list[str] = []
    counts = {"ok": 0, "unknown": 0}
    _walk_status(snapshot, "", unknowns, counts)
    if counts["unknown"] == 0:
        status = "ok" if counts["ok"] > 0 else "unknown"
    elif counts["ok"] > 0:
        status = "partial"
    else:
        status = "unknown"
    return status, unknowns


def collect_snapshot(
    *,
    hasher: RefHasher,
    probe: InternetProbe | None = None,
    wlan_backend_factory: Callable[[], Any] | None = None,
    band_fallback: Callable[[int], str | None] | None = None,
    capabilities_runner: Callable[[], str] | None = None,
    inventory_runner: Callable[[], dict[str, Any]] | None = None,
    cpu_sample_seconds: float = CPU_SAMPLE_SECONDS,
) -> dict[str, Any]:
    started = time.monotonic()
    try:
        wlan = collect_wlan(hasher, backend_factory=wlan_backend_factory, band_fallback=band_fallback)
    except Exception:
        reason = "wlan_collector_internal_error"
        wlan = {
            "interfaces": result_unknown(reason), "association": result_unknown(reason),
            "channel": result_unknown(reason), "band": result_unknown(reason),
        }
    try:
        wlan["capabilities"] = collect_capabilities(capabilities_runner)
    except Exception:
        wlan["capabilities"] = {
            "status": "unknown", "reason": "capability_collector_internal_error",
            "source": "netsh wlan show wirelesscapabilities",
        }

    inventory_error: str | None = None
    raw_inventory: dict[str, Any] | None = None
    try:
        raw_inventory = (inventory_runner or run_powershell_inventory)()
    except PowerShellError as exc:
        inventory_error = exc.reason
    except Exception:
        inventory_error = "powershell_failed"
    try:
        network, thermal = normalize_inventory(raw_inventory, hasher, raw_error=inventory_error)
    except Exception:
        reason = "inventory_normalization_failed"
        network = {
            "adapters": result_unknown(reason),
            "default_routes": {"ipv4": result_unknown(reason), "ipv6": result_unknown(reason),
                               "ranking": "all_active_default_routes_listed_not_ranked"},
            "vpn_virtual_adapters": result_unknown(reason),
            "dns_server_counts": result_unknown(reason),
        }
        thermal = result_unknown(reason)
    try:
        resources = collect_resources(thermal, cpu_sample_seconds=cpu_sample_seconds)
    except Exception:
        resources = {"cpu": result_unknown("resource_collector_internal_error"),
                     "memory": result_unknown("resource_collector_internal_error"),
                     "thermal": thermal}
    try:
        liveness = probe.sample() if probe is not None else disabled_liveness()
    except Exception:
        liveness = {"enabled": probe is not None, "status": "unknown",
                    "reason": "internet_probe_internal_error"}
    snapshot = {
        "collection_ms": int(round((time.monotonic() - started) * 1000.0)),
        "wlan": wlan,
        "network": network,
        "resources": resources,
        "liveness": liveness,
    }
    status, unknowns = summarize_record(snapshot)
    return {"status": status, "unknowns": unknowns, **snapshot}


def environment_info() -> dict[str, Any]:
    system = platform.system()
    version = platform.version()
    build = version.split(".")[2] if len(version.split(".")) >= 3 else ""
    if system == "Windows":
        try:
            is_win11 = int(re.sub(r"\D", "", build) or "0") >= 22000
        except ValueError:
            is_win11 = False
        os_name = "Windows 11" if is_win11 else "Windows"
    else:
        os_name = system or "unknown"
    return {
        "os": os_name,
        "version": version,
        "build": build,
        "architecture": platform.machine() or "unknown",
        "python": platform.python_version(),
        "collector": f"{COLLECTOR_NAME}/1",
        "privilege": "not_elevated_by_collector",
    }


def redaction_policy() -> dict[str, Any]:
    return {
        "policy": "identifiers_and_network_addresses_never_emitted",
        "refs": "per-run keyed HMAC references; key is process-memory only and never written",
        "redacted_fields": [
            "ssid", "bssid", "profile_name", "interface_guid", "interface_alias",
            "adapter_description", "ip_address", "dns_server_address", "next_hop_address",
            "internet_host_literal", "p2p_device_address",
        ],
        "capability_fields": "whitelist_only",
    }


def run_record_stream(
    stream: Any,
    *,
    during_seconds: float,
    interval: float,
    probe: InternetProbe | None = None,
    hasher: RefHasher | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    **collect_kwargs: Any,
) -> dict[str, Any]:
    """Write before/during/after JSONL records to an open text stream.

    Returns a small summary (run_id, records, interrupted).  This function is
    separable from the CLI so tests can supply injected telemetry runners.
    """
    hasher = hasher or RefHasher()
    run_id = "wc-" + secrets.token_hex(8)
    seq = 0
    interrupted = False

    def emit(phase: str, extra: dict[str, Any] | None = None) -> None:
        nonlocal seq
        snapshot = collect_snapshot(hasher=hasher, probe=probe, **collect_kwargs)
        record: dict[str, Any] = {
            "schema": SCHEMA,
            "run_id": run_id,
            "seq": seq,
            "phase": phase,
            "captured_at_utc": utc_now(),
        }
        if seq == 0:
            record["environment"] = environment_info()
            record["run"] = {
                "during_seconds_requested": during_seconds,
                "local_interval_s": interval,
                "internet_control_requested": probe is not None,
            }
            record["redaction"] = redaction_policy()
        if extra:
            record.update(extra)
        record.update(snapshot)
        stream.write(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n")
        stream.flush()
        seq += 1

    try:
        emit("before")
        start = clock()
        offset = 0.0  # always emit at least one during sample
        while True:
            delay = start + offset - clock()
            if delay > 0:
                sleep(delay)
            emit("during")
            # Skip grid slots missed while a snapshot was being collected; never
            # catch up with a burst of back-to-back snapshots.
            elapsed = max(0.0, clock() - start)
            offset = (math.floor(elapsed / interval + 1e-9) + 1) * interval
            if offset > during_seconds + 1e-9:
                break
    except KeyboardInterrupt:
        interrupted = True
    finally:
        if probe is not None:
            probe.close()
        emit("after", {"interrupted": interrupted})
    return {"run_id": run_id, "records": seq, "interrupted": interrupted}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _nonnegative_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError("must be a finite number >= 0")
    return value


def _positive_float(text: str) -> float:
    value = _nonnegative_float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return value


def _port_number(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError("must be in 1..65535")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="windows_continuity.py",
        description=(
            "Non-mutating Windows 11 wireless/network continuity telemetry sidecar. "
            "Writes before/during/after JSONL. Internet probing is off unless --internet-host is given."
        ),
    )
    parser.add_argument("--output", "-o", default="-", help="JSONL file to create (default: stdout '-')")
    parser.add_argument("--append", action="store_true", help="append to an existing output file instead of failing")
    parser.add_argument(
        "--during-seconds", "--duration", dest="during_seconds", type=_nonnegative_float, default=10.0,
        metavar="SECONDS", help="duration of the during phase (default 10; 0 still emits one during sample)",
    )
    parser.add_argument(
        "--interval", type=_positive_float, default=1.0, metavar="SECONDS",
        help="local snapshot spacing (default 1.0, minimum 0.1)",
    )
    net = parser.add_argument_group("explicit opt-in internet control probe")
    net.add_argument("--internet-host", metavar="HOST", help="explicit internet hostname or IP; enables probing")
    net.add_argument("--internet-port", type=_port_number, default=None, help="TCP port (default 80, or 443 with --internet-tls)")
    net.add_argument("--internet-tls", action="store_true", help="wrap the control connection in TLS")
    net.add_argument("--internet-path", default="/", metavar="PATH", help="HTTP HEAD path (default /)")
    net.add_argument(
        "--internet-interval", type=_nonnegative_float, default=DEFAULT_INTERNET_INTERVAL_S, metavar="SECONDS",
        help="seconds between due probe cycles; clamped to >= 1.0 (default 5.0)",
    )
    net.add_argument(
        "--internet-timeout", type=_nonnegative_float, default=DEFAULT_INTERNET_TIMEOUT_S, metavar="SECONDS",
        help="per-probe timeout; clamped to 0.2..5.0 (default 2.0)",
    )
    return parser


def _internet_config_from_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> InternetConfig | None:
    if args.internet_host is None:
        if args.internet_port is not None or args.internet_tls or args.internet_path != "/":
            parser.error("internet probe options require --internet-host (explicit opt-in)")
        return None
    port = args.internet_port if args.internet_port is not None else (443 if args.internet_tls else 80)
    try:
        return make_internet_config(
            args.internet_host, port=port, tls=args.internet_tls, path=args.internet_path,
            interval_s=args.internet_interval, timeout_s=args.internet_timeout,
        )
    except ValueError as exc:
        parser.error(str(exc))
        raise  # unreachable, keeps type checkers happy


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.interval < MIN_LOCAL_INTERVAL_S:
        parser.error(f"--interval must be >= {MIN_LOCAL_INTERVAL_S}")
    if args.output != "-":
        path = Path(args.output)
        if path.exists() and not args.append:
            parser.error(f"output file already exists (use --append or a new path): {path}")
        if not path.parent.exists():
            parser.error(f"output directory does not exist: {path.parent}")
    config = _internet_config_from_args(parser, args)
    hasher = RefHasher()
    probe = InternetProbe(config, hasher) if config is not None else None

    stream = None
    close_stream = False
    try:
        if args.output == "-":
            stream = sys.stdout
        else:
            mode = "a" if args.append else "x"
            stream = open(args.output, mode, encoding="utf-8", newline="\n")
            close_stream = True
        summary = run_record_stream(
            stream, during_seconds=args.during_seconds, interval=args.interval,
            probe=probe, hasher=hasher,
        )
        return 130 if summary.get("interrupted") else 0
    except BrokenPipeError:
        return 1
    except OSError as exc:
        sys.stderr.write(f"windows_continuity: output error: {type(exc).__name__}\n")
        return 1
    finally:
        if probe is not None:
            probe.close()
        if close_stream and stream is not None:
            stream.close()


if __name__ == "__main__":
    raise SystemExit(main())
