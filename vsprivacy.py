#!/usr/bin/env python3
"""
verysync privacy patcher and panic-log sanitizer.

This tool is intentionally tied to the Go symbol/pattern layout of the
verysync binary.  It refuses to patch if the expected functions or byte
patterns are not present, so a new release cannot be silently mispatched.

Commands:
  patch-binary     Patch INPUT and write a new patched binary to OUTPUT.
  patch            Patch a verysync binary in place and prepare per-folder decoys.
  restore          Restore the original binary and config decoys.
  status           Show the current state and verification summary.
  verify           Read-only verification of the installed patches.
  run              Sanitize pending panics, then exec the patched binary.
  sanitize-panic   Sanitize pending panic-*.log files before startup.
  redact-panic     Produce a redacted copy of one panic log.
  list-panics      List pending and archived panic logs.
  usage-proxy      Receive the usage report and forward a randomized report.

Binary-only short form: vsprivacy.py INPUT OUTPUT [options].
"""

from __future__ import annotations

import argparse
import base64
import bisect
import datetime as dt
import getpass
import gzip
import hashlib
import http.server
import io
import json
import os
import pwd
import random
import re
import secrets
import shutil
import socket
import ssl
import string
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

try:
    import msgpack
except Exception:  # pragma: no cover
    msgpack = None

try:
    from elftools.elf.elffile import ELFFile
except Exception:  # pragma: no cover
    ELFFile = None


DEVICE_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
DEVICE_ID_RE = re.compile(r"\b[A-Z2-7]{7}(?:-[A-Z2-7]{7}){7}\b")
DEFAULT_USAGE_URL = "https://data.verysync.cn/newdata"
USAGE_OLD_URL = DEFAULT_USAGE_URL.encode("ascii")
USAGE_PROXY_URL = "http://127.0.0.1:1808/newdata?x="

# Unused-on-Linux Windows error strings.  They provide stable, file-backed
# writable-looking slots in .rodata for decoy values.  We only overwrite a
# prefix of each string; the Linux code paths never read them.
SLOT_CANDIDATES = [
    (b"The specified account already exists.", 32),
    (b"The specified session cannot be found.", 32),
    (b"The requested operation is not supported.", 32),
    (b"The specified account does not exist.", 32),
    (b"The specified session name is already in use.", 32),
    (b"The specified service does not exist as an installed service.", 32),
    (b"The specified printer driver is already installed.", 32),
    # Cross-version fallbacks.  These are platform-specific message/format
    # strings that are compiled into the Linux binary but not used on Linux.
    # Order matters: hostname/OS consume shorter slots first so a slot long
    # enough for the 32-byte machine ID remains.
    (b"PS1=\\h:\\W \\u\\$", 32),
    (b"MacOS /Volumes/extdisks/sd%c", 32),
    (b"The system does not support service control", 32),
    (b"User services are not supported on SystemV.", 32),
    (b"User services are not supported on Upstart.", 32),
    (b"User services are not supported on systemd.", 32),
]


def eprint(*args: Any) -> None:
    print(*args, file=sys.stderr)


def fail(msg: str, code: int = 1) -> None:
    eprint("error:", msg)
    raise SystemExit(code)


def need_deps() -> None:
    if msgpack is None:
        fail("python package 'msgpack' is required (pip install msgpack)")
    if ELFFile is None:
        fail("python package 'pyelftools' is required (pip install pyelftools)")


def read_bytes(path: Path) -> bytes:
    return path.read_bytes()


def write_atomic(path: Path, data: bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def device_id_string(raw: bytes) -> str:
    if len(raw) != 32:
        raise ValueError("device ID must be 32 bytes")
    b32 = base64.b32encode(raw).decode().rstrip("=")
    groups = [b32[i : i + 13] for i in range(0, 52, 13)]
    checks = []
    for g in groups:
        factor = 1
        total = 0
        for ch in reversed(g):
            add = DEVICE_ALPHABET.index(ch) * factor
            total += add // 32 + add % 32
            factor = 2 if factor == 1 else 1
        checks.append(DEVICE_ALPHABET[(32 - (total % 32)) % 32])
    s = "".join(g + c for g, c in zip(groups, checks))
    return "-".join(s[i : i + 7] for i in range(0, 56, 7))


def load_config(path: Path) -> dict:
    need_deps()
    if not path.is_file():
        fail(f"config not found: {path}")
    try:
        return msgpack.unpackb(path.read_bytes(), raw=False, strict_map_key=False)
    except Exception as e:
        fail(f"could not decode config {path}: {e}")


def save_config(path: Path, cfg: dict) -> None:
    need_deps()
    data = msgpack.packb(cfg, use_bin_type=True)
    write_atomic(path, data, 0o600)


def cert_device_id(home: Path) -> bytes | None:
    cert = home / "cert.pem"
    if not cert.is_file():
        return None
    try:
        pem = cert.read_text()
        der = ssl.PEM_cert_to_DER_cert(pem)
        return hashlib.sha256(der).digest()
    except Exception:
        return None


def local_device_id(cfg: dict, home: Path) -> bytes | None:
    from_cert = cert_device_id(home)
    if from_cert is not None:
        return from_cert
    for dev in cfg.get("3", []) or []:
        val = dev.get("1")
        if isinstance(val, (bytes, bytearray)) and len(val) == 32:
            return bytes(val)
    return None


def config_folder_key(folder: dict) -> str:
    return str(folder.get("1", ""))


def folder_has_key(folder: dict) -> bool:
    # GetKey reads the SecretKey field (msgpack 43), not the read-only /
    # read-write display strings (25/26).  The control server includes a folder
    # only when this key parses successfully.
    return bool(folder.get("43"))


def folder_label(folder: dict) -> str:
    return str(folder.get("2", "") or "")


def folder_encrypt_field(folder: dict) -> str:
    return str(folder.get("44", "") or "")


def set_folder_label(folder: dict, value: str) -> None:
    folder["2"] = value


def set_folder_encrypt_field(folder: dict, value: str) -> None:
    folder["44"] = value


def random_device_id_bytes() -> bytes:
    return secrets.token_bytes(32)


def random_folder_id() -> str:
    while True:
        n = secrets.randbelow(9 * 10**18) + 10**18
        s = str(n)
        if len(s) == 19:
            return s


def fake_hostname() -> str:
    return "desktop-" + secrets.token_hex(2)


# ---------------------------------------------------------------------------
# ELF helpers


def va_to_off(elf: ELFFile, va: int) -> int:
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            start = int(seg["p_vaddr"])
            end = start + int(seg["p_filesz"])
            if start <= va < end:
                return int(seg["p_offset"]) + (va - start)
    raise ValueError(f"address not in a file-backed load segment: {va:#x}")


def read_va(elf: ELFFile, data: bytes, va: int, n: int) -> bytes:
    off = va_to_off(elf, va)
    return data[off : off + n]


def find_symbol(elf: ELFFile, name: str) -> tuple[int, int]:
    symtab = elf.get_section_by_name(".symtab")
    if symtab is None:
        fail("ELF has no .symtab; the binary is stripped or not supported")
    for sym in symtab.iter_symbols():
        if sym.name == name and int(sym["st_size"]) > 0:
            return int(sym["st_value"]), int(sym["st_size"])
    fail(f"symbol not found: {name}")


def find_symbol_optional(elf: ELFFile, name: str) -> tuple[int, int] | None:
    symtab = elf.get_section_by_name(".symtab")
    if symtab is None:
        return None
    for sym in symtab.iter_symbols():
        if sym.name == name and int(sym["st_size"]) > 0:
            return int(sym["st_value"]), int(sym["st_size"])
    return None


# Automatic updates are disabled by default when patching a binary.  The
# functions below were verified to gate both the initial and periodic upgrade
# path on v2.21.x through v2.33.2.  Patching the gate methods is not enough on
# releases where they are inlined, so autoUpgradePossible and the worker are
# patched as well when present.
AUTO_UPGRADE_GATE_SYMBOLS = [
    "main.(*serveCmd).autoUpgradePossible",
    "verysync.com/verysync/verysync/lib/config.(*OptionsConfiguration).AutoUpgradeEnabled",
    "verysync.com/verysync/verysync/lib/config.OptionsConfiguration.AutoUpgradeEnabled",
]
AUTO_UPGRADE_WORKER_SYMBOL = "main.autoUpgrade"
AUTO_UPGRADE_DEFAULT_TAG = (
    b'json:"autoUpgradeIntervalH" xml:"autoUpgradeIntervalH" '
    b'default:"4" msgpack:"24"'
)


def auto_upgrade_guard_symbols(elf: ELFFile) -> list[str]:
    names = []
    for name in AUTO_UPGRADE_GATE_SYMBOLS + [AUTO_UPGRADE_WORKER_SYMBOL]:
        if find_symbol_optional(elf, name):
            names.append(name)
    try:
        names.extend(find_callers(elf, "main.initialAutoUpgradeCheck"))
    except Exception:
        pass
    return names


def find_callers(elf: ELFFile, target_name: str) -> list[str]:
    """Return function names that directly call target_name (Go direct CALL)."""
    found = find_symbol_optional(elf, target_name)
    if not found:
        return []
    target = found[0]
    symtab = elf.get_section_by_name(".symtab")
    if symtab is None:
        return []
    funcs = []
    for sym in symtab.iter_symbols():
        if sym["st_info"]["type"] == "STT_FUNC" and int(sym["st_size"]) > 0:
            funcs.append((int(sym["st_value"]), int(sym["st_size"]), sym.name))
    funcs.sort()
    addrs = [a for a, _s, _n in funcs]
    text = elf.get_section_by_name(".text")
    if text is None:
        return []
    data = text.data()
    base = int(text["sh_addr"])
    names = set()
    for i in range(len(data) - 5):
        if data[i] != 0xE8:
            continue
        rel = int.from_bytes(data[i + 1 : i + 5], "little", signed=True)
        if base + i + 5 + rel != target:
            continue
        addr = base + i
        idx = bisect.bisect_right(addrs, addr) - 1
        if idx >= 0 and funcs[idx][0] <= addr < funcs[idx][0] + funcs[idx][1]:
            names.add(funcs[idx][2])
    return sorted(names)


def initial_auto_upgrade_caller(elf: ELFFile) -> str | None:
    callers = find_callers(elf, "main.initialAutoUpgradeCheck")
    if len(callers) != 1:
        return None
    return callers[0]


def patch_auto_upgrade_guard(out: bytearray, elf: ELFFile) -> list[str]:
    patched = []
    for name in AUTO_UPGRADE_GATE_SYMBOLS + [AUTO_UPGRADE_WORKER_SYMBOL]:
        found = find_symbol_optional(elf, name)
        if not found:
            continue
        va, _size = found
        off = va_to_off(elf, va)
        # bool gates: xor eax,eax / ret (false); void worker: same bytes are
        # harmless and also return zero if a release gives it a result.
        out[off : off + 3] = b"\x31\xc0\xc3"
        patched.append(name)
    if AUTO_UPGRADE_WORKER_SYMBOL not in patched:
        fail("auto-upgrade guard: main.autoUpgrade not found")
    if not any(name in patched for name in AUTO_UPGRADE_GATE_SYMBOLS):
        fail("auto-upgrade guard: no known gate function found")

    # The initial upgrade check runs in a generated goroutine closure.  The
    # gate functions above are enough on 2.31+, but on 2.21.x the decision is
    # inlined and the closure still runs.  Patch that closure to return.
    caller = initial_auto_upgrade_caller(elf)
    if not caller or ".func" not in caller:
        fail(
            "auto-upgrade guard: initial upgrade worker is not a generated "
            "closure or was not found; refusing to guess"
        )
    found = find_symbol_optional(elf, caller)
    if not found:
        fail(f"auto-upgrade guard: helper symbol not found: {caller}")
    va, _size = found
    off = va_to_off(elf, va)
    out[off : off + 3] = b"\x31\xc0\xc3"
    patched.append(caller)
    return patched


def patch_auto_upgrade_default(data: bytes, out: bytearray) -> bool:
    """Change the generated-config default interval from 4 hours to 0."""
    hits = find_patterns(data, AUTO_UPGRADE_DEFAULT_TAG, 0, len(data))
    if len(hits) != 1:
        return False
    tag_off = hits[0]
    default_off = AUTO_UPGRADE_DEFAULT_TAG.find(b'default:"4"')
    if default_off < 0:
        return False
    # default:"4" -> default:"0" (same length)
    out[tag_off + default_off + len(b'default:"')] = ord("0")
    return True


def auto_upgrade_guard_present(elf: ELFFile, data: bytes) -> bool:
    checked_gate = False
    worker_ok = False
    for name in AUTO_UPGRADE_GATE_SYMBOLS + [AUTO_UPGRADE_WORKER_SYMBOL]:
        found = find_symbol_optional(elf, name)
        if not found:
            continue
        va, _size = found
        off = va_to_off(elf, va)
        if data[off : off + 3] != b"\x31\xc0\xc3":
            return False
        if name == AUTO_UPGRADE_WORKER_SYMBOL:
            worker_ok = True
        else:
            checked_gate = True
    caller = initial_auto_upgrade_caller(elf)
    if not caller:
        return False
    found = find_symbol_optional(elf, caller)
    if not found:
        return False
    va, _size = found
    off = va_to_off(elf, va)
    if data[off : off + 3] != b"\x31\xc0\xc3":
        return False
    return worker_ok and checked_gate


def build_version(elf: ELFFile, data: bytes) -> str:
    try:
        va, _ = find_symbol(elf, "verysync.com/verysync/verysync/lib/build.Version")
        raw = read_va(elf, data, va, 16)
        import struct

        ptr, ln = struct.unpack("<QQ", raw)
        return read_va(elf, data, ptr, ln).decode("utf-8", "replace")
    except Exception:
        return "unknown"


def find_patterns(data: bytes, pattern: bytes, start: int, end: int) -> list[int]:
    out = []
    pos = data.find(pattern, start, end)
    while pos != -1:
        out.append(pos)
        pos = data.find(pattern, pos + 1, end)
    return out


def patch_at(data: bytearray, elf: ELFFile, va: int, old: bytes, new: bytes) -> None:
    off = va_to_off(elf, va)
    cur = bytes(data[off : off + len(old)])
    if cur != old:
        fail(
            f"patch verification failed at {va:#x}: expected {old.hex()} got {cur.hex()}"
        )
    if len(new) != len(old):
        fail("internal error: patch length changed")
    data[off : off + len(old)] = new


# ---------------------------------------------------------------------------
# Decoy slots and binary patch


def allocate_slot(
    data: bytes, elf: ELFFile, min_len: int, used: set[int]
) -> tuple[int, str]:
    for text, _ in SLOT_CANDIDATES:
        if len(text) < min_len:
            continue
        positions = []
        pos = data.find(text)
        while pos != -1:
            positions.append(pos)
            pos = data.find(text, pos + 1)
        if len(positions) != 1:
            continue
        off = positions[0]
        # ensure it is file-backed and readable
        va = None
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and int(seg["p_offset"]) <= off < int(
                seg["p_offset"]
            ) + int(seg["p_filesz"]):
                va = int(seg["p_vaddr"]) + (off - int(seg["p_offset"]))
                break
        if va is None or va in used:
            continue
        # Ensure this is not in the executable text section.
        try:
            text_sec = elf.get_section_by_name(".text")
            if text_sec is not None:
                tstart = int(text_sec["sh_offset"])
                tend = tstart + int(text_sec["sh_size"])
                if tstart <= off < tend:
                    continue
        except Exception:
            pass
        used.add(va)
        return va, text.decode("ascii", "replace")
    fail(f"no suitable unused data slot of at least {min_len} bytes found")


def patch_binary(
    data: bytes,
    elf: ELFFile,
    fake_machine_id: bytes,
    fake_host: str,
    fake_os: str,
    crash_stack_mode: str,
    usage_proxy_url: str,
    disable_auto_upgrade: bool = True,
) -> tuple[bytes, dict]:
    if len(fake_machine_id) != 32:
        fail("fake machine ID must be 32 bytes")
    out = bytearray(data)
    used: set[int] = set()

    host_slot, host_desc = allocate_slot(data, elf, len(fake_host), used)
    os_slot, os_desc = allocate_slot(data, elf, len(fake_os), used)
    id_slot, id_desc = allocate_slot(data, elf, 32, used)

    # Write decoy data into the .rodata slots.
    for va, blob in [
        (id_slot, fake_machine_id),
        (host_slot, fake_host.encode()),
        (os_slot, fake_os.encode()),
    ]:
        off = va_to_off(elf, va)
        out[off : off + len(blob)] = blob

    # --- convertToClientFolder: use Label as path, EncryptPasswod as folder ID,
    # and never report the full folder secret.
    fn, size = find_symbol(
        elf,
        "verysync.com/verysync/verysync/lib/tracker.(*service).convertToClientFolder",
    )
    start = va_to_off(elf, fn)
    end = start + size

    def one(old: bytes, new: bytes, label: str, which: str = "one") -> None:
        found = find_patterns(data, old, start, end)
        if which == "one":
            if len(found) != 1:
                fail(f"{label}: expected exactly one pattern, found {len(found)}")
            off = found[0]
        elif which == "last":
            if not found:
                fail(f"{label}: pattern not found")
            off = found[-1]
        else:
            fail(f"{label}: internal bad selector")
        out[off : off + len(old)] = new

    # The client-folder construction is stable, but stack offsets/registers
    # changed in the 2.33 line.  Select a profile by the complete set of byte
    # patterns, never by version text alone, and fail closed if none fits.
    profile = None
    profiles = [
        {
            "name": "legacy-stack",
            "path": [
                ("488b9424f8000000", "488b9424d8000000", "folder path length -> label length", "one"),
                ("488bb424f0000000", "488bb424d0000000", "folder path -> label", "one"),
            ],
            "id": [
                ("488b8c24c8000000", "488b8c24d8020000", "folder id -> encryptPasswod", "last"),
                ("488b9424c0000000", "488b9424d0020000", "folder id pointer -> encryptPasswod pointer", "one"),
            ],
            "secret_prefix": "0fb69424f102000084d2",
            "path_stack": (0xf8, 0xf0),
            "label_stack": (0xd8, 0xd0),
            "id_stack": (0xc8, 0xc0),
            "fake_id_stack": (0x2d8, 0x2d0),
            "secret_stack": 0x1f1,
        },
        {
            "name": "v233-stack",
            "path": [
                ("488b8c2410010000", "488b8c24f0000000", "folder path -> label", "one"),
                ("488b9c2418010000", "488b9c24f8000000", "folder path length -> label length", "one"),
            ],
            "id": [
                ("488b8c24e8000000", "488b8c24f8020000", "folder id -> encryptPasswod", "last"),
                ("488b9424e0000000", "488b9424f0020000", "folder id pointer -> encryptPasswod pointer", "one"),
            ],
            "secret_prefix": "0fb694241103000084d2",
            "path_stack": (0x110, 0x118),
            "label_stack": (0xf0, 0xf8),
            "id_stack": (0xe0, 0xe8),
            "fake_id_stack": (0x2f0, 0x2f8),
            "secret_stack": 0x311,
        },
    ]
    for candidate in profiles:
        ok = True
        for old_hex, _new_hex, _label, which in candidate["path"]:
            hits = find_patterns(data, bytes.fromhex(old_hex), start, end)
            if (which == "one" and len(hits) != 1) or (which == "last" and not hits):
                ok = False
                break
        if ok:
            id_len_old = candidate["id"][0][0]
            hits = find_patterns(data, bytes.fromhex(id_len_old), start, end)
            if len(hits) != 2:
                ok = False
        if ok:
            for old_hex, _new_hex, _label, _which in candidate["id"][1:]:
                if len(find_patterns(data, bytes.fromhex(old_hex), start, end)) != 1:
                    ok = False
                    break
        if ok and len(find_patterns(data, bytes.fromhex(candidate["secret_prefix"]), start, end)) != 1:
            ok = False
        if ok:
            profile = candidate
            break
    if profile is None:
        fail(
            "convertToClientFolder: no known stack profile matched; "
            "this release needs fresh disassembly before patching"
        )

    for old_hex, new_hex, label, which in profile["path"] + profile["id"]:
        one(bytes.fromhex(old_hex), bytes.fromhex(new_hex), label, which=which)

    # `test %dl,%dl; je skip-secret` -> unconditional jump
    secret_prefix = bytes.fromhex(profile["secret_prefix"])
    secret_hits = find_patterns(data, secret_prefix, start, end)
    if len(secret_hits) != 1:
        fail(f"secret guard: expected one pattern, found {len(secret_hits)}")
    jump_off = secret_hits[0] + len(secret_prefix)
    if out[jump_off] != 0x74:
        fail("secret guard: expected 'je' opcode")
    out[jump_off] = 0xEB

    # --- NewService: replace Hostinfo.MachineID (32-byte DeviceID) with the
    # decoy slot.  The two movups loads are followed by stores to offset
    # 0x50 and 0x60 in the Hostinfo.
    fn, size = find_symbol(
        elf, "verysync.com/verysync/verysync/lib/tracker.NewService"
    )
    start = va_to_off(elf, fn)
    end = start + size
    seq_re = re.compile(
        rb"\x0f\x10\x84\x24....\x0f\x11\x41\x50"
        rb"\x0f\x10\x84\x24....\x0f\x11\x41\x60",
        re.S,
    )
    seq_hits = list(seq_re.finditer(data, start, end))
    if len(seq_hits) != 1:
        fail(f"MachineID sequence: expected one pattern, found {len(seq_hits)}")
    seq_off = seq_hits[0].start()
    seq_va = fn + (seq_off - start)
    for idx_off, target in [(0, id_slot), (12, id_slot + 16)]:
        load_va = seq_va + idx_off
        disp = (target - (load_va + 7)) & 0xFFFFFFFF
        new = b"\x0f\x10\x05" + disp.to_bytes(4, "little") + b"\x90"
        out[seq_off + idx_off : seq_off + idx_off + 8] = new

    # --- hostinfo.New: fake hostname and os_version; the length/pointer loads
    # are replaced with immediates pointing at the decoy slots.
    fn, size = find_symbol(
        elf, "verysync.com/verysync/verysync/lib/tracker/hostinfo.New"
    )
    start = va_to_off(elf, fn)
    end = start + size
    for old, new, label, count in [
        (
            bytes.fromhex("488b4c2448"),
            b"\xb9" + host_slot.to_bytes(4, "little"),
            "hostname pointer",
            2,
        ),
        (
            bytes.fromhex("488b542418"),
            b"\xba" + len(fake_host).to_bytes(4, "little"),
            "hostname length",
            1,
        ),
        (
            bytes.fromhex("488b4c2428"),
            b"\xb9" + len(fake_os).to_bytes(4, "little"),
            "os_version length",
            1,
        ),
        (
            bytes.fromhex("488b4c2458"),
            b"\xb9" + os_slot.to_bytes(4, "little"),
            "os_version pointer",
            2,
        ),
    ]:
        hits = find_patterns(data, old, start, end)
        if len(hits) != count:
            fail(f"{label}: expected {count} patterns, found {len(hits)}")
        for hit in hits:
            if len(old) != len(new):
                fail(f"{label}: unexpected patch length")
            out[hit : hit + len(old)] = new

    # --- updateHostinfoLocked: blank Username, LocalApiKey, CloudAppKey.
    fn, size = find_symbol(
        elf,
        "verysync.com/verysync/verysync/lib/tracker.(*service).updateHostinfoLocked",
    )
    start = va_to_off(elf, fn)
    end = start + size
    zero_patches = [
        ("488b9c2438010000", "31db909090909090", "username length"),
        ("488bb42430010000", "31f6909090909090", "username pointer"),
        ("488b9c2448010000", "31db909090909090", "cloud app key length"),
        ("488bb42440010000", "31f6909090909090", "cloud app key pointer"),
        ("488b942488020000", "31d2909090909090", "local api key pointer"),
        ("488b9c2480020000", "31db909090909090", "local api key length"),
    ]
    for old_hex, new_hex, label in zero_patches:
        old = bytes.fromhex(old_hex)
        new = bytes.fromhex(new_hex)
        hits = find_patterns(data, old, start, end)
        if len(hits) != 1:
            fail(f"{label}: expected one pattern, found {len(hits)}")
        if len(old) != len(new):
            fail(f"{label}: unexpected patch length")
        out[hits[0] : hits[0] + len(old)] = new

    # The built-in filter uploads only the first panic line for many logs.
    # In "sanitized" mode the pre-start sanitizer has already produced a safe
    # file, so make filterLogLines a pass-through; the returned slice is the
    # input slice (same ABI registers for the one-slice argument/result).
    if crash_stack_mode == "sanitized":
        fn, _size = find_symbol(elf, "main.filterLogLines")
        off = va_to_off(elf, fn)
        if out[off] != 0xC3:
            out[off] = 0xC3

    # Redirect the usage report to the local privacy proxy.  The byte length
    # is fixed by the original string; the caller must provide a same-length
    # URL so no code or data layout changes.
    try:
        new_url = usage_proxy_url.encode("ascii")
    except Exception:
        fail("usage proxy URL must be ASCII")
    if len(new_url) != len(USAGE_OLD_URL):
        fail(
            f"usage proxy URL must be exactly {len(USAGE_OLD_URL)} bytes, "
            f"got {len(new_url)}: {usage_proxy_url!r}"
        )
    url_hits = []
    pos = data.find(USAGE_OLD_URL)
    while pos != -1:
        url_hits.append(pos)
        pos = data.find(USAGE_OLD_URL, pos + 1)
    if not url_hits:
        fail("usage report URL not found in binary")
    for pos in url_hits:
        out[pos : pos + len(USAGE_OLD_URL)] = new_url

    guard_symbols: list[str] = []
    default_tag_patched = False
    if disable_auto_upgrade:
        guard_symbols = patch_auto_upgrade_guard(out, elf)
        default_tag_patched = patch_auto_upgrade_default(data, out)

    return bytes(out), {
        "slots": {
            "machine_id": {"va": id_slot, "description": id_desc},
            "hostname": {"va": host_slot, "description": host_desc},
            "os_version": {"va": os_slot, "description": os_desc},
        },
        "fake": {
            "machine_id_hex": fake_machine_id.hex(),
            "machine_id_string": device_id_string(fake_machine_id),
            "hostname": fake_host,
            "os_version": fake_os,
        },
        "crash_stack_mode": crash_stack_mode,
        "usage_proxy_url": usage_proxy_url,
        "patch_profile": profile["name"],
        "auto_upgrade": {
            "disabled": disable_auto_upgrade,
            "guard_symbols": guard_symbols,
            "default_tag_patched": default_tag_patched,
        },
    }


# ---------------------------------------------------------------------------
# Config decoys / state


def default_privacy_dir(home: Path) -> Path:
    return home / ".privacy"


def default_archive_dir(data_dir: Path) -> Path:
    return data_dir / "privacy-originals"


def load_state(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def save_state(path: Path, state: dict) -> None:
    write_atomic(path, json.dumps(state, indent=2, ensure_ascii=False).encode(), 0o600)


def check_running(force: bool) -> None:
    hits = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            raw = Path(f"/proc/{pid}/cmdline").read_bytes()
            cmd = raw.replace(b"\x00", b" ").decode("utf-8", "replace")
        except Exception:
            continue
        base = os.path.basename(cmd.split(" ")[0]) if cmd else ""
        if base == "verysync" or "verysync serve" in cmd:
            hits.append((pid, cmd[:160]))
    if hits and not force:
        for pid, cmd in hits[:5]:
            eprint(f"running verysync pid={pid}: {cmd}")
        fail("stop verysync first (or pass --force)")


def prepare_config_decoys(
    cfg: dict,
    home: Path,
    state: dict,
    rotate: bool,
    fake_path_prefix: str,
    fake_device_name: str | None,
) -> tuple[dict, dict]:
    local_id = local_device_id(cfg, home)
    local_id_hex = local_id.hex() if local_id else None

    # local device name decoy
    dev_entries = cfg.get("3", []) or []
    local_dev = None
    if local_id_hex:
        for dev in dev_entries:
            if isinstance(dev.get("1"), (bytes, bytearray)) and bytes(dev["1"]).hex() == local_id_hex:
                local_dev = dev
                break
    if local_dev is None and dev_entries:
        local_dev = dev_entries[0]
    old_device = state.get("device", {})
    if local_dev is not None:
        cur = str(local_dev.get("2", "") or "")
        fake_name = old_device.get("fake_name") if old_device.get("fake_name") and not rotate else None
        if not fake_name:
            fake_name = fake_device_name or "workstation"
        if not old_device:
            old_device = {"original_name": cur, "fake_name": fake_name}
        elif rotate:
            old_device["original_name"] = cur
            old_device["fake_name"] = fake_name
        else:
            # Reuse the mapping.  If the user renamed the decoy while patched,
            # treat that as a new real name and keep it for rollback.
            if cur not in (fake_name, old_device.get("original_name")):
                old_device["original_name"] = cur
            else:
                old_device.setdefault("original_name", cur)
        local_dev["2"] = fake_name

    folder_state = state.get("folders", {}) or {}
    new_folder_state = {}
    names = ["Documents", "Photos", "Work", "Backup", "Archive", "Media", "Projects", "Files"]
    for idx, folder in enumerate(cfg.get("2", []) or []):
        fid = config_folder_key(folder)
        if not fid:
            continue
        if not folder_has_key(folder):
            # A folder without a sync key is not part of the tracker's
            # Folders list in this build; no decoy is required.
            continue
        existing = folder_state.get(fid, {})
        current_label = folder_label(folder)
        current_enc = folder_encrypt_field(folder)

        fake_path = existing.get("fake_path") if not rotate else None
        fake_id = existing.get("fake_folder_id") if not rotate else None
        if not fake_path:
            name = names[idx % len(names)]
            if idx >= len(names):
                name = f"{name}{idx + 1}"
            fake_path = f"{fake_path_prefix.rstrip('/')}/{name}"
        if not fake_id:
            fake_id = random_folder_id()
            while fake_id == fid:
                fake_id = random_folder_id()

        if existing:
            if not rotate:
                # If the user moved away from our decoy values, do not
                # silently overwrite a value we do not understand.
                if current_label not in (existing.get("fake_path"), existing.get("original_label")):
                    fail(
                        f"folder {fid}: label was changed to {current_label!r}; "
                        "refusing to overwrite (restore or use a fresh state)"
                    )
                if current_enc not in (
                    existing.get("fake_folder_id"),
                    existing.get("original_encrypt"),
                ):
                    fail(
                        f"folder {fid}: encryptPasswod was changed; refusing to overwrite"
                    )
            origin_label = existing.get("original_label", current_label)
            origin_enc = existing.get("original_encrypt", current_enc)
        else:
            # EncryptPasswod is our folder-ID carrier.  If it is already in
            # use, do not destroy it.
            if current_enc:
                fail(
                    f"folder {fid}: encryptPasswod is non-empty; this folder may use "
                    "encryption. Use a fresh home or a different carrier."
                )
            origin_label = current_label
            origin_enc = current_enc

        set_folder_label(folder, fake_path)
        set_folder_encrypt_field(folder, fake_id)
        new_folder_state[fid] = {
            "original_label": origin_label,
            "original_encrypt": origin_enc,
            "fake_path": fake_path,
            "fake_folder_id": fake_id,
        }

    # preserve entries for folders not present now?  They are not in the
    # config; keep them in state for reference, but only active ones are used.
    return cfg, {"device": old_device, "folders": new_folder_state}


# ---------------------------------------------------------------------------
# Commands


def cmd_patch(args: argparse.Namespace) -> int:
    need_deps()
    home = Path(args.home).expanduser()
    binary = Path(args.binary).expanduser()
    config = Path(args.config).expanduser() if args.config else home / "setting.dat"
    privacy_dir = Path(args.privacy_dir).expanduser() if args.privacy_dir else default_privacy_dir(home)
    state_path = privacy_dir / "state.json"
    backup_dir = privacy_dir / "backup"
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)
    if privacy_dir.exists():
        os.chmod(privacy_dir, 0o700)

    if not binary.is_file():
        fail(f"binary not found: {binary}")
    check_running(args.force)

    state = load_state(state_path)
    original_data = binary.read_bytes()
    current_hash = sha256(original_data)
    already_patched = state.get("patched_sha256") == current_hash
    if already_patched:
        print("binary is already patched (matching state); rechecking config only")
    elif state.get("original_sha256") == current_hash:
        pass
    elif state:
        print("binary changed since last patch; treating it as a new release")

    state_usage = state.get("usage", {}) or {}
    state_fake = state.get("fake", {}) or {}
    crash_mode = (
        args.crash_stack_mode
        if args.crash_stack_mode is not None
        else (state.get("crash_stack_mode") or "sanitized")
    )
    usage_url = (
        args.usage_proxy_url
        if args.usage_proxy_url is not None
        else (state_usage.get("proxy_url") or USAGE_PROXY_URL)
    )

    # Patching an already patched binary would fail the embedded pattern
    # checks.  A re-run may repair config decoys for newly added folders, but
    # options baked into the binary require restore + patch.
    if already_patched:
        conflicts = []
        if args.rotate:
            conflicts.append("--rotate")
        if args.fake_hostname and args.fake_hostname != state_fake.get("hostname"):
            conflicts.append("--fake-hostname")
        if args.fake_os_version and args.fake_os_version != state_fake.get("os_version"):
            conflicts.append("--fake-os-version")
        if args.fake_device_name and args.fake_device_name != state_fake.get("device_name"):
            conflicts.append("--fake-device-name")
        if args.crash_stack_mode is not None and args.crash_stack_mode != state.get("crash_stack_mode"):
            conflicts.append("--crash-stack-mode")
        if args.usage_proxy_url is not None and args.usage_proxy_url != state_usage.get("proxy_url"):
            conflicts.append("--usage-proxy-url")
        if conflicts:
            fail(
                "binary is already patched; to change "
                + ", ".join(conflicts)
                + " run 'restore', then 'patch' again"
            )

    # Back up the original binary and config.
    if already_patched:
        bin_backup = (
            Path(state["binary_backup"])
            if state.get("binary_backup")
            else backup_dir / f"verysync-{current_hash[:16]}.patched"
        )
    else:
        bin_backup = backup_dir / f"verysync-{current_hash[:16]}.orig"
        if not bin_backup.exists():
            shutil.copy2(binary, bin_backup)
            os.chmod(bin_backup, 0o700)

    cfg = load_config(config)
    cfg, device_state = prepare_config_decoys(
        cfg,
        home,
        state,
        args.rotate,
        args.fake_path_prefix,
        args.fake_device_name,
    )
    # Redirect the anonymous usage report to the local privacy proxy.  The
    # app forces urURL from its compiled default; the binary patch changes
    # that default.  Setting the config fields as well makes the intent
    # visible and also covers versions that honor the config.
    usage_orig_url = None
    usage_orig_insecure = None
    usage_orig_url_present = False
    usage_orig_insecure_present = False
    opts = cfg.setdefault("5", {})
    if "original_ur_url_present" in state_usage:
        usage_orig_url = state_usage.get("original_ur_url")
        usage_orig_url_present = bool(state_usage.get("original_ur_url_present"))
    elif "original_ur_url" in state_usage:
        usage_orig_url = state_usage.get("original_ur_url")
        usage_orig_url_present = usage_orig_url is not None
    elif opts.get("20") == usage_url:
        # The config already points at our proxy.  Without prior state we
        # cannot know the old custom value; use the compiled default.
        usage_orig_url = DEFAULT_USAGE_URL
        usage_orig_url_present = True
        eprint("warning: urURL already pointed at the proxy; using the default URL on rollback")
    else:
        usage_orig_url = opts.get("20")
        usage_orig_url_present = "20" in opts

    if "original_ur_post_insecurely_present" in state_usage:
        usage_orig_insecure = state_usage.get("original_ur_post_insecurely")
        usage_orig_insecure_present = bool(
            state_usage.get("original_ur_post_insecurely_present")
        )
    elif "original_ur_post_insecurely" in state_usage:
        usage_orig_insecure = state_usage.get("original_ur_post_insecurely")
        usage_orig_insecure_present = usage_orig_insecure is not None
    else:
        usage_orig_insecure = opts.get("21")
        usage_orig_insecure_present = "21" in opts

    opts["20"] = usage_url
    opts["21"] = True

    # Optionally disable the built-in auto-updater, which could replace the
    # patched binary with an unpatched release.
    auto_state = state.get("auto_upgrade", {}) or {}
    auto_prev_disabled = bool(auto_state.get("disabled"))
    if args.disable_auto_upgrade:
        auto_disabled = True
    elif args.enable_auto_upgrade:
        auto_disabled = False
    elif "auto_upgrade" in state:
        auto_disabled = auto_prev_disabled
    else:
        # Default for a fresh patch: the vendor updater must not overwrite
        # the patched binary.  Opt out explicitly with --enable-auto-upgrade.
        auto_disabled = True
    if args.enable_auto_upgrade and auto_prev_disabled:
        if auto_state.get("original_present", auto_state.get("original_hours") is not None):
            opts["24"] = auto_state.get("original_hours")
        else:
            opts.pop("24", None)
    if auto_disabled:
        if not auto_prev_disabled or not auto_state:
            auto_orig = opts.get("24")
            auto_orig_present = "24" in opts
        else:
            auto_orig = auto_state.get("original_hours")
            auto_orig_present = auto_state.get("original_present", auto_orig is not None)
        opts["24"] = 0
    else:
        auto_orig = auto_state.get("original_hours")
        auto_orig_present = auto_state.get("original_present", auto_orig is not None)

    # Decide fake values: reuse unless rotating.
    old_fake = state_fake
    if already_patched or (old_fake and not args.rotate):
        fake_mid = bytes.fromhex(old_fake.get("machine_id_hex", "")) if old_fake.get("machine_id_hex") else random_device_id_bytes()
        fake_host = args.fake_hostname or old_fake.get("hostname") or fake_hostname()
        fake_os = args.fake_os_version or old_fake.get("os_version") or "6.8.0-45-generic"
        fake_dev_name = args.fake_device_name or device_state["device"].get("fake_name") or "workstation"
    else:
        fake_mid = random_device_id_bytes()
        fake_host = args.fake_hostname or fake_hostname()
        fake_os = args.fake_os_version or "6.8.0-45-generic"
        fake_dev_name = args.fake_device_name or "workstation"
        if device_state.get("device"):
            device_state["device"]["fake_name"] = fake_dev_name

    # Load ELF and patch a temporary copy.
    import io

    elf = ELFFile(io.BytesIO(original_data))
    version = build_version(elf, original_data)
    guard_present = None
    if already_patched:
        guard_present = auto_upgrade_guard_present(elf, original_data)
        if auto_disabled and not guard_present:
            fail(
                "binary is already patched but lacks the auto-upgrade guard; "
                "run 'restore', then 'patch' again to rebuild it with auto upgrades disabled"
            )
        if not auto_disabled and guard_present:
            fail(
                "binary is already patched with the auto-upgrade guard; "
                "run 'restore', then 'patch --enable-auto-upgrade' to rebuild it"
            )
    print(f"binary: {binary}")
    print(f"version: {version}")
    if already_patched:
        patched = original_data
        patch_info = {
            "slots": state.get("slots", {}),
            "fake": {"hostname": fake_host, "os_version": fake_os},
            "patch_profile": state.get("patch_profile", "unknown"),
            "auto_upgrade": {
                "disabled": bool(guard_present),
                "guard_symbols": auto_upgrade_guard_symbols(elf) if guard_present else [],
                "default_tag_patched": (
                    b'default:"4" msgpack:"24"' not in original_data
                    and b'default:"0" msgpack:"24"' in original_data
                ),
            },
        }
        print("patched bytes: 0 (binary already patched)")
    else:
        patched, patch_info = patch_binary(
            original_data,
            elf,
            fake_mid,
            fake_host,
            fake_os,
            crash_mode,
            usage_url,
            disable_auto_upgrade=auto_disabled,
        )
        # Verify the patched image has the expected number of changed bytes.
        changed = sum(1 for a, b in zip(original_data, patched) if a != b)
        print(f"patched bytes: {changed}")

    if args.dry_run:
        print("dry-run: no files were changed")
        return 0

    # Write config decoys and binary, then state.  The app must be stopped.
    # Keep replacement files on the same filesystem as their destinations so
    # os.replace() cannot fail with EXDEV.
    cfg_tmp = config.parent / ("." + config.name + ".privacy-new")
    tmp_bin = binary.parent / ("." + binary.name + ".privacy-new")
    cfg_bytes = msgpack.packb(cfg, use_bin_type=True)
    config_before = config.read_bytes() if config.is_file() else b""
    config_changed = cfg_bytes != config_before
    if already_patched and state.get("config_backup"):
        cfg_backup = Path(state["config_backup"])
    else:
        cfg_backup = backup_dir / f"setting.dat.{time.strftime('%Y%m%d-%H%M%S')}.bak"
        if config.is_file() and (config_changed or not already_patched):
            if not cfg_backup.exists():
                shutil.copy2(config, cfg_backup)
                os.chmod(cfg_backup, 0o600)
    if config_changed:
        write_atomic(cfg_tmp, cfg_bytes, 0o600)
    if not already_patched:
        write_atomic(tmp_bin, patched, binary.stat().st_mode & 0o7777)
    # Replace binary, then config.  If replacing the config fails, restore
    # the binary backup.
    try:
        if not already_patched:
            os.replace(tmp_bin, binary)
        if config_changed:
            os.replace(cfg_tmp, config)
    except Exception as e:
        # best effort rollback
        if not already_patched:
            try:
                shutil.copy2(bin_backup, binary)
            except Exception:
                pass
        fail(f"could not install patched files: {e}")

    state_out = {
        "version": version,
        "binary": str(binary),
        "config": str(config),
        "home": str(home),
        "original_sha256": state.get("original_sha256", current_hash) if already_patched else current_hash,
        "patched_sha256": current_hash if already_patched else sha256(patched),
        "binary_backup": str(bin_backup),
        "config_backup": str(cfg_backup),
        "fake": {
            "machine_id_hex": fake_mid.hex(),
            "machine_id_string": device_id_string(fake_mid),
            "hostname": patch_info["fake"]["hostname"],
            "os_version": patch_info["fake"]["os_version"],
            "device_name": fake_dev_name,
        },
        "slots": patch_info["slots"],
        "device": device_state.get("device", {}),
        "folders": device_state.get("folders", {}),
        "crash_stack_mode": crash_mode,
        "patch_profile": patch_info.get("patch_profile"),
        "usage": {
            "proxy_url": usage_url,
            "original_ur_url": usage_orig_url,
            "original_ur_url_present": usage_orig_url_present,
            "original_ur_post_insecurely": usage_orig_insecure,
            "original_ur_post_insecurely_present": usage_orig_insecure_present,
        },
        "auto_upgrade": {
            "disabled": auto_disabled,
            "binary_disabled": bool(guard_present) if already_patched else bool(auto_disabled),
            "guard_symbols": patch_info.get("auto_upgrade", {}).get("guard_symbols", []),
            "default_tag_patched": bool(
                patch_info.get("auto_upgrade", {}).get("default_tag_patched")
            ),
            "original_hours": auto_orig,
            "original_present": auto_orig_present,
        },
    }
    save_state(state_path, state_out)

    print("installed." if not already_patched else "config rechecked and updated if needed.")
    print("fake machine_id:", state_out["fake"]["machine_id_string"])
    print("fake hostname:", state_out["fake"]["hostname"])
    print("fake os_version:", state_out["fake"]["os_version"])
    print("fake device name:", state_out["fake"]["device_name"])
    print(
        "auto-upgrade guard:",
        "disabled" if state_out["auto_upgrade"]["binary_disabled"] else "enabled",
    )
    for fid, info in state_out["folders"].items():
        print(f"folder {fid}: path -> {info['fake_path']!r}, folder_id -> {info['fake_folder_id']}")
    print("binary backup:", bin_backup)
    print("config backup:", cfg_backup)
    print("state:", state_path)
    if crash_mode == "sanitized":
        print("WARNING: crash-log stack pass-through is enabled.")
        print("You MUST run the panic sanitizer before every verysync start:")
        print("  vsprivacy.py sanitize-panic --home", home)
        print("Install it as systemd ExecStartPre or use the provided wrapper.")
        print("Otherwise raw panic logs could be uploaded.")
    else:
        print("crash stack mode: panic-only (the built-in filter now strips stack lines).")
    print("usage report URL is now:", usage_url)
    print(
        "start the proxy: vsprivacy.py usage-proxy --listen 127.0.0.1:1808"
        " (or the matching port in the URL)"
    )
    print("The proxy replaces the report with a randomized, non-identifying one before forwarding.")
    print("restart verysync and confirm the control MapRequest contains only the decoys.")
    return 0


def cmd_patch_binary(args: argparse.Namespace) -> int:
    """Patch an input binary and write the result to a separate output file."""
    need_deps()
    src = Path(args.input).expanduser()
    dst = Path(args.output).expanduser()
    if not src.is_file():
        fail(f"input binary not found: {src}")
    if dst.exists() and src.resolve() == dst.resolve():
        fail("input and output must be different files")
    data = src.read_bytes()
    try:
        elf = ELFFile(io.BytesIO(data))
    except Exception as e:
        fail(f"input is not a supported ELF binary: {e}")

    if args.fake_machine_id:
        try:
            fake_mid = bytes.fromhex(args.fake_machine_id)
        except ValueError:
            fail("--fake-machine-id must be a 64-character hex string")
        if len(fake_mid) != 32:
            fail("--fake-machine-id must decode to exactly 32 bytes")
    else:
        fake_mid = random_device_id_bytes()
    fake_host = args.fake_hostname or fake_hostname()
    fake_os = args.fake_os_version or "6.8.0-45-generic"
    disable_auto = not args.enable_auto_upgrade

    version = build_version(elf, data)
    patched, info = patch_binary(
        data,
        elf,
        fake_mid,
        fake_host,
        fake_os,
        args.crash_stack_mode,
        args.usage_proxy_url,
        disable_auto_upgrade=disable_auto,
    )
    changed = sum(1 for a, b in zip(data, patched) if a != b)
    write_atomic(dst, patched, src.stat().st_mode & 0o7777)

    print(f"input: {src}")
    print(f"output: {dst}")
    print(f"version: {version}")
    print(f"patch profile: {info.get('patch_profile')}")
    print(f"patched bytes: {changed}")
    print("fake machine_id:", info["fake"]["machine_id_string"])
    print("fake hostname:", info["fake"]["hostname"])
    print("fake os_version:", info["fake"]["os_version"])
    print(
        "auto-upgrade guard:",
        "disabled" if info.get("auto_upgrade", {}).get("disabled") else "enabled",
    )
    print("crash stack mode:", args.crash_stack_mode)
    print("usage report URL:", args.usage_proxy_url)
    if args.state_out:
        manifest = {
            "version": version,
            "input": str(src),
            "output": str(dst),
            "input_sha256": sha256(data),
            "output_sha256": sha256(patched),
            "patch_profile": info.get("patch_profile"),
            "fake": info["fake"],
            "slots": info["slots"],
            "crash_stack_mode": args.crash_stack_mode,
            "usage_proxy_url": args.usage_proxy_url,
            "auto_upgrade": info.get("auto_upgrade", {}),
            "folder_config_decoys_required": True,
        }
        manifest_path = Path(args.state_out).expanduser()
        write_atomic(
            manifest_path,
            json.dumps(manifest, indent=2, ensure_ascii=False).encode(),
            0o600,
        )
        print("manifest:", manifest_path)
    print(
        "NOTE: folder_id/path decoys are applied through runtime config carriers; "
        "the binary alone cannot create per-folder decoys."
    )
    if args.crash_stack_mode == "sanitized":
        print(
            "NOTE: sanitized crash-stack mode requires the pre-start panic sanitizer "
            "to run before every start."
        )
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    need_deps()
    home = Path(args.home).expanduser()
    binary = Path(args.binary).expanduser()
    config = Path(args.config).expanduser() if args.config else home / "setting.dat"
    privacy_dir = Path(args.privacy_dir).expanduser() if args.privacy_dir else default_privacy_dir(home)
    state_path = privacy_dir / "state.json"
    state = load_state(state_path)
    if not state:
        fail(f"no state file at {state_path}")
    check_running(args.force)

    current_hash = sha256(binary.read_bytes()) if binary.is_file() else ""
    if state.get("patched_sha256") == current_hash:
        backup = Path(state.get("binary_backup", ""))
        if backup.is_file():
            tmp = privacy_dir / "verysync.restore"
            shutil.copy2(backup, tmp)
            os.replace(tmp, binary)
            print("restored binary from", backup)
        else:
            eprint("warning: binary backup missing; binary not restored")
    elif state.get("original_sha256") == current_hash:
        print("binary is already the original")
    else:
        eprint("warning: binary changed since patching; not overwriting it")

    cfg = load_config(config)
    restored = 0
    for dev in cfg.get("3", []) or []:
        # local device is identified by the cert; if unknown, match by name
        pass
    # restore device name if current matches fake
    dev_state = state.get("device", {}) or {}
    if dev_state:
        for dev in cfg.get("3", []) or []:
            if str(dev.get("2", "") or "") == dev_state.get("fake_name"):
                dev["2"] = dev_state.get("original_name", "")
                restored += 1
                break
    # restore folder labels / encrypt fields if current matches fake
    for folder in cfg.get("2", []) or []:
        fid = config_folder_key(folder)
        info = (state.get("folders", {}) or {}).get(fid)
        if not info:
            continue
        if folder_label(folder) == info.get("fake_path"):
            set_folder_label(folder, info.get("original_label", ""))
            restored += 1
        if folder_encrypt_field(folder) == info.get("fake_folder_id"):
            set_folder_encrypt_field(folder, info.get("original_encrypt", ""))
            restored += 1
    usage = state.get("usage", {}) or {}
    if usage:
        opts = cfg.setdefault("5", {})
        url_present = (
            bool(usage.get("original_ur_url_present"))
            if "original_ur_url_present" in usage
            else usage.get("original_ur_url") is not None
        )
        if opts.get("20") == usage.get("proxy_url"):
            if url_present:
                opts["20"] = usage.get("original_ur_url")
            else:
                opts.pop("20", None)
            restored += 1
        insecure_present = (
            bool(usage.get("original_ur_post_insecurely_present"))
            if "original_ur_post_insecurely_present" in usage
            else usage.get("original_ur_post_insecurely") is not None
        )
        if opts.get("21") is True:
            if insecure_present:
                opts["21"] = usage.get("original_ur_post_insecurely")
            else:
                opts.pop("21", None)
            restored += 1
    auto = state.get("auto_upgrade", {}) or {}
    if auto.get("disabled"):
        opts = cfg.setdefault("5", {})
        if opts.get("24") == 0:
            if auto.get("original_present", auto.get("original_hours") is not None):
                opts["24"] = auto.get("original_hours")
            else:
                opts.pop("24", None)
            restored += 1
    save_config(config, cfg)
    print("restored config fields:", restored)
    print("state left at", state_path, "(re-run patch to reapply)")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    need_deps()
    home = Path(args.home).expanduser()
    binary = Path(args.binary).expanduser()
    privacy_dir = Path(args.privacy_dir).expanduser() if args.privacy_dir else default_privacy_dir(home)
    state = load_state(privacy_dir / "state.json")
    if not state:
        print("no privacy state found at", privacy_dir / "state.json")
        return 0
    cur = sha256(binary.read_bytes()) if binary.is_file() else ""
    print(json.dumps({**state, "current_binary_sha256": cur}, indent=2, ensure_ascii=False))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Read-only verification of the installed patches."""
    need_deps()
    home = Path(args.home).expanduser()
    binary = Path(args.binary).expanduser()
    config = Path(args.config).expanduser() if args.config else home / "setting.dat"
    privacy_dir = Path(args.privacy_dir).expanduser() if args.privacy_dir else default_privacy_dir(home)
    state = load_state(privacy_dir / "state.json")
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    if not state:
        check("state", False, f"no state at {privacy_dir / 'state.json'}")
        for name, ok, detail in checks:
            print(("PASS" if ok else "FAIL"), name, detail)
        return 1

    data = binary.read_bytes() if binary.is_file() else b""
    check("binary exists", bool(data), str(binary))
    check(
        "binary matches patched state",
        bool(data) and sha256(data) == state.get("patched_sha256"),
        "sha256=" + (sha256(data)[:16] if data else "missing"),
    )
    check(
        "usage URL removed from binary",
        data.count(USAGE_OLD_URL) == 0,
        f"remaining={data.count(USAGE_OLD_URL)}",
    )
    proxy_url = (state.get("usage", {}) or {}).get("proxy_url", "")
    check(
        "usage proxy URL present twice in binary",
        data.count(proxy_url.encode()) == 2 if proxy_url else False,
        f"count={data.count(proxy_url.encode()) if proxy_url else 0}",
    )

    fake = state.get("fake", {}) or {}
    slots = state.get("slots", {}) or {}
    try:
        elf = ELFFile(io.BytesIO(data))
        mid_va = slots["machine_id"]["va"]
        check(
            "fake machine_id slot",
            read_va(elf, data, mid_va, 32).hex() == fake.get("machine_id_hex"),
            f"va={mid_va:#x}",
        )
        for key, state_key in (("hostname", "hostname"), ("os_version", "os_version")):
            va = slots[key]["va"]
            want = (fake.get(state_key) or "").encode()
            check(
                f"fake {key} slot",
                bool(want) and read_va(elf, data, va, len(want)) == want,
                f"va={va:#x}",
            )
        crash_mode = state.get("crash_stack_mode", "sanitized")
        fn, _size = find_symbol(elf, "main.filterLogLines")
        first = data[va_to_off(elf, fn)]
        check(
            f"crash filter mode {crash_mode}",
            first == 0xC3 if crash_mode == "sanitized" else first != 0xC3,
            f"first byte={first:#x}",
        )
        auto_meta = state.get("auto_upgrade", {}) or {}
        if auto_meta.get("binary_disabled"):
            check(
                "binary auto-upgrade guard",
                auto_upgrade_guard_present(elf, data),
                "autoUpgradePossible/AutoUpgradeEnabled/autoUpgrade/initial worker",
            )
    except Exception as e:
        check("binary patch landmarks", False, str(e))
        elf = None

    cfg = load_config(config)
    for fid, info in (state.get("folders", {}) or {}).items():
        folder = next(
            (f for f in cfg.get("2", []) or [] if config_folder_key(f) == fid), None
        )
        if folder is None:
            check(f"folder {fid} present", False, "missing from config")
            continue
        check(
            f"folder {fid} decoy path",
            folder_label(folder) == info.get("fake_path"),
            repr(folder_label(folder)),
        )
        check(
            f"folder {fid} decoy folder_id",
            folder_encrypt_field(folder) == info.get("fake_folder_id"),
            folder_encrypt_field(folder),
        )

    dev_state = state.get("device", {}) or {}
    if dev_state:
        local_id = local_device_id(cfg, home)
        local_dev = None
        if local_id:
            for dev in cfg.get("3", []) or []:
                raw = dev.get("1")
                if isinstance(raw, (bytes, bytearray)) and bytes(raw) == local_id:
                    local_dev = dev
                    break
        check(
            "device name decoy",
            local_dev is not None and str(local_dev.get("2", "")) == dev_state.get("fake_name"),
            str(local_dev.get("2")) if local_dev is not None else "local device not found",
        )

    opts = cfg.get("5", {}) or {}
    check("config urURL points to proxy", opts.get("20") == proxy_url, str(opts.get("20")))
    check("config urPostInsecurely true", opts.get("21") is True, str(opts.get("21")))
    auto = state.get("auto_upgrade", {}) or {}
    if auto.get("disabled"):
        check("auto-upgrade disabled (interval 0)", opts.get("24") == 0, str(opts.get("24")))

    # Sanitizer self-test against the real identifiers currently configured.
    try:
        repl, _meta, path_roots = collect_sensitive(cfg, home, binary)
        real_id = local_device_id(cfg, home)
        samples = []
        if real_id:
            samples.append(device_id_string(real_id))
        for folder in cfg.get("2", []) or []:
            fid = config_folder_key(folder)
            if fid:
                samples.append(fid)
            for key in ("4", "25", "26"):
                val = folder.get(key)
                if isinstance(val, str) and len(val) >= 6:
                    samples.append(val)
        samples.append(str(home))
        sample = (
            "panic: verify\n"
            "goroutine 1 [running]:\n"
            "main.fake()\n"
            "    " + str(home) + "/secret/file.go:12 +0x1\n"
            + "\n".join("sample=" + s for s in samples if s and len(s) >= 6)
        )
        sanitized = sanitize_text(sample, repl, path_roots)
        leaked = [
            s for s in samples if s and len(s) >= 6 and s in sanitized
        ]
        check(
            "panic sanitizer removes known identifiers",
            not leaked,
            f"leaked={leaked[:2]}" if leaked else "ok",
        )
    except Exception as e:
        check("panic sanitizer self-test", False, str(e))

    failed = [c for c in checks if not c[1]]
    if args.json:
        print(
            json.dumps(
                [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks],
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        for name, ok, detail in checks:
            print(("PASS" if ok else "FAIL"), "-", name, (": " + detail if detail else ""))
    print(f"{len(checks) - len(failed)}/{len(checks)} checks passed")
    return 0 if not failed else 1


# ---------------------------------------------------------------------------
# Panic-log sanitization


def collect_sensitive(
    cfg: dict, home: Path, binary: Path | None
) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Return (exact_replacements, metadata_for_report, path_roots)."""
    repl: dict[str, str] = {}
    meta: dict[str, str] = {}
    path_roots: list[str] = []

    local_id = local_device_id(cfg, home)
    if local_id:
        try:
            s = device_id_string(local_id)
            repl[s] = "<device-id>"
            repl[s.split("-")[0]] = "<device-id>"
            meta["device_id"] = s
        except Exception:
            pass

    # all configured device IDs and names
    for dev in cfg.get("3", []) or []:
        raw = dev.get("1")
        if isinstance(raw, (bytes, bytearray)) and len(raw) == 32:
            try:
                s = device_id_string(bytes(raw))
                repl[s] = "<device-id>"
                repl[s.split("-")[0]] = "<device-id>"
            except Exception:
                pass
        name = str(dev.get("2", "") or "")
        if len(name) >= 4:
            repl[name] = "<device-name>"

    for folder in cfg.get("2", []) or []:
        fid = str(folder.get("1", "") or "")
        if fid:
            repl[fid] = "<folder-id>"
        for key, marker in [
            ("4", "<sync-folder>"),
            ("2", "<folder-label>"),
        ]:
            val = str(folder.get(key, "") or "")
            if len(val) >= 4:
                repl[val] = marker
        real_path = str(folder.get("4", "") or "")
        if len(real_path) >= 4:
            path_roots.append(real_path)
        # A patched label is itself a decoy path; redact any continuation of
        # it too so a subpath cannot survive after the label replacement.
        label = str(folder.get("2", "") or "")
        if "/" in label or "\\" in label:
            path_roots.append(label)
        for key in ("25", "26", "43", "44"):
            val = str(folder.get(key, "") or "")
            if len(val) >= 8:
                repl[val] = "<secret>"
        tags = folder.get("41") or []
        if isinstance(tags, list):
            for t in tags:
                s = str(t or "")
                if len(s) >= 4:
                    repl[s] = "<tag>"

    gui = cfg.get("4", {}) or {}
    for key, marker in [("4", "<password>"), ("6", "<api-key>")]:
        val = str(gui.get(key, "") or "")
        if len(val) >= 8:
            repl[val] = marker
    ldap = cfg.get("11", {}) or {}
    for k, v in ldap.items():
        if isinstance(v, str) and len(v) >= 8 and "pass" in str(k).lower():
            repl[v] = "<password>"

    hostname = socket.gethostname()
    if len(hostname) >= 4:
        repl[hostname] = "<hostname>"
        meta["hostname"] = hostname
    try:
        user = pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        user = getpass.getuser()
    if user and user not in ("root",) and len(user) >= 3:
        repl[user] = "<user>"
        meta["username"] = user

    # The app home often appears in paths; add it as an exact value too.
    for p in {str(home), str(Path.home())}:
        if len(p) >= 4:
            repl[p] = "<home>"
            path_roots.append(p)

    return repl, meta, path_roots


def protect_urls(text: str) -> tuple[str, dict[str, str]]:
    urls: dict[str, str] = {}
    def repl(m: re.Match) -> str:
        key = f"\ue000URL{len(urls)}\ue001"
        urls[key] = m.group(0)
        return key
    text = re.sub(r"https?://[^\s<>\"']+", repl, text)
    return text, urls


def restore_urls(text: str, urls: dict[str, str]) -> str:
    for k, v in urls.items():
        text = text.replace(k, v)
    return text


def sanitize_text(text: str, replacements: dict[str, str], path_roots: list[str]) -> str:
    text, urls = protect_urls(text)

    # Consume known sync folders/home directories together with their
    # sub-paths, so file names below them do not survive.
    for root in sorted({p for p in path_roots if p}, key=len, reverse=True):
        text = re.sub(
            re.escape(root) + r"(?:[/\\][^\s:\"'<>]*)?",
            "<redacted-path>",
            text,
        )

    # Replace exact known values, longest first so a path is not partially
    # replaced by a shorter label.
    for old in sorted(replacements, key=len, reverse=True):
        if old:
            text = text.replace(old, replacements[old])

    # Source-file stack frames: keep the vendor .go basename and line number,
    # drop the directory (which may contain a developer/user path).
    text = re.sub(
        r"(?m)^(\s*)(?:[A-Za-z]:\\|/)?[^\s:]*[/\\]([A-Za-z0-9_.+-]+\.go):(\d+)(.*)$",
        r"\1.../\2:\3\4",
        text,
    )

    # Any remaining device IDs.
    text = DEVICE_ID_RE.sub("<device-id>", text)

    # Long numeric identifiers (folder IDs, timestamps, etc.).
    text = re.sub(r"(?<![\w.])\d{16,20}(?![\w.])", "<id>", text)

    # Folder-key-like base32 strings.
    text = re.sub(r"(?<![A-Za-z0-9])[AB]4[A-Z2-7]{35,}(?![A-Za-z0-9])", "<secret>", text)

    # Absolute paths that still look like local filesystem paths.  We do
    # this after the stack-frame rule so vendor .go basenames survive.
    text = re.sub(
        r"(?<![\w:/])(?:[A-Za-z]:\\|/)(?:home|Users|root|var|tmp|mnt|media|opt|srv|data|storage|Volumes|usr|etc|bin|lib)[^\s\"'<>]*",
        "<redacted-path>",
        text,
    )

    # Common user=... forms.
    text = re.sub(r"(?i)\b(user|username|uid)=([^\s,;]+)", r"\1=<user>", text)
    text = restore_urls(text, urls)
    return text


def sanitize_file_text(
    path: Path, replacements: dict[str, str], path_roots: list[str]
) -> str:
    raw = path.read_bytes()
    if b"\x00" in raw:
        raise ValueError("file looks binary")
    return sanitize_text(raw.decode("utf-8", "replace"), replacements, path_roots)


def safe_placeholder() -> str:
    return (
        "Panic log was withheld by the local verysync privacy tool.\n"
        "The original log is stored locally under privacy-originals/.\n"
        "No stack trace or filesystem path was uploaded.\n"
    )


def redact_panic_message(text: str) -> str:
    """Keep the panic stack but replace the panic message block.

    The uploaded log then contains only the panic marker, the goroutine header,
    stack frames, and redacted paths.  The original file is retained locally.
    """
    lines = text.splitlines(keepends=True)
    header_idx = None
    label = None
    for i, line in enumerate(lines):
        for candidate in ("panic:", "fatal error:", "runtime error:"):
            if line.startswith(candidate):
                header_idx = i
                label = candidate.rstrip(":")
                break
        if header_idx is not None:
            break
    if header_idx is None:
        return text
    new_header = f"{label}: <redacted-panic-message>\n"
    j = header_idx + 1
    while j < len(lines) and not lines[j].startswith("goroutine "):
        j += 1
    if j < len(lines):
        return new_header + "\n" + "".join(lines[j:])
    return new_header


def cmd_sanitize_panic(args: argparse.Namespace) -> int:
    need_deps()
    home = Path(args.home).expanduser()
    data_dir = Path(args.data_dir).expanduser() if args.data_dir else home
    config = Path(args.config).expanduser() if args.config else home / "setting.dat"
    archive_dir = Path(args.archive_dir).expanduser() if args.archive_dir else default_archive_dir(data_dir)
    binary = Path(args.binary).expanduser() if args.binary else None
    cfg = load_config(config)
    replacements, _meta, path_roots = collect_sensitive(cfg, home, binary)

    files = sorted(
        p for p in data_dir.glob("panic-*.log") if not p.name.endswith(".reported.log")
    )
    if not files:
        if not args.quiet:
            print("no pending panic logs")
        return 0
    archive_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(archive_dir, 0o700)
    for p in files:
        raw = p.read_bytes()
        try:
            text = raw.decode("utf-8", "replace")
            sanitized = sanitize_text(text, replacements, path_roots)
            if getattr(args, "panic_message", "redact") == "redact":
                sanitized = redact_panic_message(sanitized)
            if sanitized == text:
                print(f"{p.name}: already sanitized; skipped")
                continue
            mode = "sanitized"
        except Exception as e:
            sanitized = safe_placeholder()
            mode = f"placeholder ({e})"

        # Keep the original locally, outside the panic-*.log glob.
        arc = archive_dir / (p.name + ".orig")
        if arc.exists():
            arc = archive_dir / (p.name + f".orig.{int(time.time())}")
        if not args.dry_run:
            shutil.copy2(p, arc)
            os.chmod(arc, 0o600)
            write_atomic(p, sanitized.encode("utf-8"), 0o600)
        print(f"{p.name}: {mode}; original -> {arc}")
    return 0


def cmd_redact_panic(args: argparse.Namespace) -> int:
    need_deps()
    src = Path(args.file).expanduser()
    home = Path(args.home).expanduser()
    config = Path(args.config).expanduser() if args.config else home / "setting.dat"
    cfg = load_config(config)
    replacements, _meta, path_roots = collect_sensitive(cfg, home, None)
    text = sanitize_file_text(src, replacements, path_roots)
    if getattr(args, "panic_message", "redact") == "redact":
        text = redact_panic_message(text)
    if args.output:
        out = Path(args.output).expanduser()
        write_atomic(out, text.encode("utf-8"), 0o600)
        print("wrote", out)
    elif args.stdout:
        print(text)
    else:
        print(text)
    return 0


def cmd_list_panics(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser()
    data_dir = Path(args.data_dir).expanduser() if args.data_dir else home
    archive_dir = Path(args.archive_dir).expanduser() if args.archive_dir else default_archive_dir(data_dir)
    for p in sorted(data_dir.glob("panic-*.log")):
        print(("reported " if p.name.endswith(".reported.log") else "pending  "), p)
    if archive_dir.is_dir():
        for p in sorted(archive_dir.glob("panic-*.orig*")):
            print("original ", p)
    return 0


# ---------------------------------------------------------------------------
# Usage-report proxy


def random_usage_id() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(8))


def build_fake_usage_report(real: dict) -> dict:
    """Return a plausible report that carries no real device/environment data.

    The version/build/OS fields are retained because the HTTP User-Agent
    already exposes the app/OS/architecture and because the vendor's server
    uses them to interpret the report.  Everything that identifies a
    particular install (uniqueID, hardware, performance, feature/setup
    counts, NAT type, timestamps, uptime) is replaced.
    """
    cpu = secrets.choice([2, 4, 6, 8, 12, 16])
    mem_mb = 4096 + secrets.randbelow(61441)
    perf = round(70 + secrets.randbelow(181) + secrets.randbelow(100) / 100.0, 2)
    memory_usage = 8 + secrets.randbelow(240)
    process_rss = 30 + secrets.randbelow(171)
    uptime = 60 + secrets.randbelow(604741)
    nat = secrets.choice(["unknown", "fullcone", "restricted", "symmetric"])
    num_folders = secrets.choice([0, 1, 1, 1, 2, 3])
    num_devices = num_folders + 1
    tot_files = secrets.randbelow(6001) if num_folders else 0

    return {
        "uniqueID": random_usage_id(),
        "version": real.get("version", ""),
        "longVersion": real.get("longVersion", ""),
        "platform": real.get("platform", "linux-amd64"),
        "urVersion": real.get("urVersion", 3),
        "received": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "numCPU": cpu,
        "memorySize": mem_mb,
        "memoryUsageMiB": memory_usage,
        "processRSSMiB": process_rss,
        "sha256Perf": perf,
        "hashPerf": perf,
        "natType": nat,
        "uptime": uptime,
        "numFolders": num_folders,
        "numDevices": num_devices,
        "totFiles": tot_files,
        "folderMaxFiles": tot_files,
        "folderUses": (
            {"sendreceive": num_folders, "autoNormalize": num_folders}
            if num_folders
            else {}
        ),
        "folderUsesV3": {
            "scanProgressDisabled": num_folders,
            "conflictsOther": num_folders,
            "fsWatcherEnabled": num_folders,
            "pullOrder": {"random": num_folders} if num_folders else {},
            "filesystemType": {"basic": num_folders} if num_folders else {},
            "fsWatcherDelays": [10] if num_folders else [],
            "modTimeWindowS": [0] if num_folders else [],
            "maxConcurrentWrites": [16] if num_folders else [],
            "blockPullOrder": {"standard": num_folders} if num_folders else {},
            "copyRangeMethod": {"standard": num_folders} if num_folders else {},
            "noBlockIndexing": num_folders,
        },
        "deviceUses": {"compressMetadata": 1, "dynamicAddr": 1},
        "deviceUsesV3": {},
        "rescanIntvs": [secrets.choice([3600, 7200, 14400, 86400])],
        "ignoreStats": {
            "lines": 73,
            "inverts": 4,
            "folded": 4,
            "deletable": 65,
            "rooted": 5,
            "stars": 27,
        },
        "blockStats": {},
        "database": {},
        "guiStats": {
            "enabled": 1,
            "insecureSkipHostCheck": 1,
            "listenLocal": 1,
            "theme": {"default": 1},
        },
        "announce": {
            "globalEnabled": True,
            "localEnabled": True,
            "defaultServersDNS": 1,
        },
        "relays": {"enabled": True, "defaultServers": 1},
        "upgradeAllowedManual": secrets.choice([True, True, False]),
        "upgradeAllowedAuto": secrets.choice([True, True, False]),
        "overwriteRemoteDeviceNames": True,
        "progressEmitterEnabled": True,
        "customDefaultFolderPath": True,
        "customTempIndexMinBlocks": True,
    }


class UsageProxyServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, *, forward_url: str, dry_run: bool, verbose: bool, once: bool, timeout: int):
        super().__init__(addr, handler)
        self.forward_url = forward_url
        self.dry_run = dry_run
        self.verbose = verbose
        self.once = once
        self.timeout = timeout

    def maybe_stop(self) -> None:
        if self.once:
            threading.Thread(target=self.shutdown, daemon=True).start()


class UsageProxyHandler(http.server.BaseHTTPRequestHandler):
    server_version = "VerysyncPrivacyProxy/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        if getattr(self.server, "verbose", False):
            super().log_message(fmt, *args)

    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def do_GET(self) -> None:
        self._send(200, b'{"ok":true}')

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        raw = self.rfile.read(length)
        if "gzip" in (self.headers.get("Content-Encoding", "") or "").lower():
            try:
                raw = gzip.decompress(raw)
            except Exception:
                self._send(400, b'{"error":"bad gzip"}')
                return
        try:
            real = json.loads(raw.decode("utf-8", "replace"))
            if not isinstance(real, dict):
                raise ValueError("report is not a JSON object")
        except Exception:
            self._send(400, b'{"error":"bad report"}')
            return

        fake = build_fake_usage_report(real)
        body = json.dumps(fake, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if self.server.dry_run:
            print("FAKE_USAGE_REPORT " + body.decode("utf-8"), flush=True)
            self._send(200, b'{"ok":true}')
            self.server.maybe_stop()
            return

        headers = {
            "Content-Type": "application/json",
            "User-Agent": self.headers.get("User-Agent", "Verysync"),
        }
        req = urllib.request.Request(
            self.server.forward_url, data=body, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=self.server.timeout) as resp:
                resp_body = resp.read()
                if "gzip" in (resp.headers.get("Content-Encoding", "") or "").lower():
                    try:
                        resp_body = gzip.decompress(resp_body)
                    except Exception:
                        pass
                ctype = resp.headers.get("Content-Type", "application/json")
                self._send(resp.status, resp_body, ctype)
        except urllib.error.HTTPError as e:
            try:
                err_body = e.read()
            except Exception:
                err_body = b""
            self._send(e.code, err_body, "text/plain")
        except Exception as e:
            self._send(502, json.dumps({"error": str(e)}).encode())
        finally:
            self.server.maybe_stop()


def cmd_usage_proxy(args: argparse.Namespace) -> int:
    if ":" in args.listen:
        host, port_s = args.listen.rsplit(":", 1)
    else:
        host, port_s = "127.0.0.1", args.listen
    host = host or "127.0.0.1"
    try:
        port = int(port_s)
    except ValueError:
        fail(f"invalid listen address: {args.listen}")
    server = UsageProxyServer(
        (host, port),
        UsageProxyHandler,
        forward_url=args.forward_url,
        dry_run=args.dry_run,
        verbose=args.verbose,
        once=args.once,
        timeout=args.timeout,
    )
    print(f"usage proxy listening on http://{host}:{port}/ (forward={args.forward_url})")
    if args.dry_run:
        print("dry-run: fake reports are printed, nothing is forwarded")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    """Sanitize pending panics, then exec verysync.

    This is the fail-closed wrapper for the pass-through crash mode.  It
    refuses to start when the binary is not the one recorded as patched, or
    when sanitization fails.
    """
    need_deps()
    binary = Path(args.binary).expanduser()
    home = Path(args.home).expanduser()
    privacy_dir = Path(args.privacy_dir).expanduser() if args.privacy_dir else default_privacy_dir(home)
    state = load_state(privacy_dir / "state.json")
    if not state:
        fail(f"no privacy state at {privacy_dir / 'state.json'}; run 'patch' first")
    if not binary.is_file():
        fail(f"binary not found: {binary}")
    current = sha256(binary.read_bytes())
    if state.get("patched_sha256") != current:
        fail(
            "binary does not match the patched state (new release or modified binary); "
            "run 'status', then 'patch' or 'restore' before starting"
        )

    rest = list(args.rest)
    if rest and rest[0] == "--":
        rest = rest[1:]
    if not rest:
        rest = ["serve"]
    auto = state.get("auto_upgrade", {}) or {}
    if auto.get("disabled") and rest and rest[0] == "serve" and "--no-upgrade" not in rest:
        # Belt and braces: the config option can be changed or reset; the
        # command-line flag ensures this process cannot auto-upgrade.
        rest = ["serve", "--no-upgrade"] + rest[1:]
    sanitize_cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "sanitize-panic",
        "--home",
        str(home),
    ]
    if args.data_dir:
        sanitize_cmd.extend(["--data-dir", str(Path(args.data_dir).expanduser())])
    if args.config:
        sanitize_cmd.extend(["--config", str(Path(args.config).expanduser())])
    sanitize_cmd.extend(["--panic-message", args.panic_message])
    rc = subprocess.run(sanitize_cmd).returncode
    if rc != 0:
        fail(f"panic sanitizer failed (exit {rc}); refusing to start verysync")
    os.execv(str(binary), [str(binary)] + rest)
    return 0  # pragma: no cover


# ---------------------------------------------------------------------------
# CLI


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="verysync privacy patcher and panic-log sanitizer",
        epilog=(
            "Binary-only short form: vsprivacy.py INPUT OUTPUT [options] "
            "(alias for patch-binary)."
        ),
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("patch", help="patch a verysync binary and config decoys")
    p.add_argument("--binary", required=True)
    p.add_argument("--home", default=str(Path("~/.local/state/verysync").expanduser()))
    p.add_argument("--config", default=None)
    p.add_argument("--privacy-dir", default=None)
    p.add_argument("--fake-path-prefix", default="/home/alice/Sync")
    p.add_argument("--fake-device-name", default=None)
    p.add_argument("--fake-hostname", default=None)
    p.add_argument("--fake-os-version", default=None)
    p.add_argument("--rotate", action="store_true", help="generate new decoy identities")
    p.add_argument(
        "--crash-stack-mode",
        choices=["sanitized", "panic-only"],
        default=None,
        help=(
            "sanitized: make the built-in panic filter pass through, so the "
            "pre-start sanitizer's output is uploaded; panic-only: leave the "
            "built-in filter in place (only the panic message is uploaded). "
            "Default: the mode in state, else sanitized"
        ),
    )
    p.add_argument(
        "--usage-proxy-url",
        default=None,
        help=(
            "local URL that must be exactly 32 bytes and replace the compiled "
            "usage-report URL; default: the URL in state, else "
            + USAGE_PROXY_URL
        ),
    )
    p.add_argument("--force", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    auto_group = p.add_mutually_exclusive_group()
    auto_group.add_argument(
        "--disable-auto-upgrade",
        action="store_true",
        help=(
            "explicitly disable vendor auto-updates (this is already the default "
            "for a fresh patch; sticky until restore or --enable-auto-upgrade)"
        ),
    )
    auto_group.add_argument(
        "--enable-auto-upgrade",
        action="store_true",
        help="re-enable automatic upgrades and restore the recorded interval",
    )
    p.set_defaults(func=cmd_patch)

    p = sub.add_parser("restore", help="restore the saved binary/config decoys")
    p.add_argument("--binary", required=True)
    p.add_argument("--home", default=str(Path("~/.local/state/verysync").expanduser()))
    p.add_argument("--config", default=None)
    p.add_argument("--privacy-dir", default=None)
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("status", help="show privacy patch state")
    p.add_argument("--binary", required=True)
    p.add_argument("--home", default=str(Path("~/.local/state/verysync").expanduser()))
    p.add_argument("--privacy-dir", default=None)
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("sanitize-panic", help="sanitize pending panic logs")
    p.add_argument("--home", default=str(Path("~/.local/state/verysync").expanduser()))
    p.add_argument("--data-dir", default=None)
    p.add_argument("--config", default=None)
    p.add_argument("--archive-dir", default=None)
    p.add_argument("--binary", default=None)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument(
        "--panic-message",
        choices=["redact", "sanitized"],
        default="redact",
        help=(
            "redact: replace the panic message text with a placeholder but keep "
            "the sanitized stack (default); sanitized: keep the message after "
            "the configured-identifier sanitizer"
        ),
    )
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_sanitize_panic)

    p = sub.add_parser("redact-panic", help="redact one panic log to a copy")
    p.add_argument("--file", required=True)
    p.add_argument("--home", default=str(Path("~/.local/state/verysync").expanduser()))
    p.add_argument("--config", default=None)
    p.add_argument("--output", default=None)
    p.add_argument("--stdout", action="store_true")
    p.add_argument(
        "--panic-message",
        choices=["redact", "sanitized"],
        default="redact",
    )
    p.set_defaults(func=cmd_redact_panic)

    p = sub.add_parser("list-panics", help="list pending and archived panic logs")
    p.add_argument("--home", default=str(Path("~/.local/state/verysync").expanduser()))
    p.add_argument("--data-dir", default=None)
    p.add_argument("--archive-dir", default=None)
    p.set_defaults(func=cmd_list_panics)

    p = sub.add_parser("verify", help="read-only verification of installed patches")
    p.add_argument("--binary", required=True)
    p.add_argument("--home", default=str(Path("~/.local/state/verysync").expanduser()))
    p.add_argument("--config", default=None)
    p.add_argument("--privacy-dir", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser(
        "patch-binary",
        help="patch INPUT and write a new binary to OUTPUT (does not touch config)",
    )
    p.add_argument("input", help="input verysync binary")
    p.add_argument("output", help="output path for the patched binary")
    p.add_argument("--fake-machine-id", default=None, help="64 hex characters; default random")
    p.add_argument("--fake-hostname", default=None)
    p.add_argument("--fake-os-version", default=None)
    p.add_argument(
        "--crash-stack-mode",
        choices=["sanitized", "panic-only"],
        default="sanitized",
        help="sanitized (requires a pre-start sanitizer) or panic-only (built-in filter)",
    )
    p.add_argument("--usage-proxy-url", default=USAGE_PROXY_URL)
    p.add_argument("--state-out", default=None, help="optional JSON manifest path")
    p.add_argument(
        "--enable-auto-upgrade",
        action="store_true",
        help="leave automatic upgrades enabled (default: disable them in the binary)",
    )
    p.set_defaults(func=cmd_patch_binary)

    p = sub.add_parser(
        "run",
        help="sanitize pending panic logs, then exec the patched verysync",
    )
    p.add_argument("--binary", required=True)
    p.add_argument("--home", default=str(Path("~/.local/state/verysync").expanduser()))
    p.add_argument("--config", default=None)
    p.add_argument("--data-dir", default=None)
    p.add_argument("--privacy-dir", default=None)
    p.add_argument(
        "--panic-message",
        choices=["redact", "sanitized"],
        default="redact",
        help="passed to sanitize-panic (default: redact)",
    )
    p.add_argument(
        "rest",
        nargs=argparse.REMAINDER,
        help="arguments passed to verysync, e.g. -- serve -H /path/to/home",
    )
    p.set_defaults(func=cmd_run)

    p = sub.add_parser(
        "usage-proxy",
        help="receive the usage report locally, replace it with a fake report, and forward it",
    )
    p.add_argument("--listen", default="127.0.0.1:1808")
    p.add_argument("--forward-url", default="https://data.verysync.cn/newdata")
    p.add_argument("--dry-run", action="store_true", help="do not forward; print the fake report")
    p.add_argument("--once", action="store_true", help="serve one request, then exit")
    p.add_argument("--timeout", type=int, default=30)
    p.add_argument("--verbose", action="store_true")
    p.set_defaults(func=cmd_usage_proxy)

    return ap


KNOWN_COMMANDS = {
    "patch",
    "patch-binary",
    "restore",
    "status",
    "verify",
    "run",
    "sanitize-panic",
    "redact-panic",
    "list-panics",
    "usage-proxy",
}


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    # Conventional two-argument form: vsprivacy.py INPUT OUTPUT.
    if argv and not argv[0].startswith("-") and argv[0] not in KNOWN_COMMANDS:
        argv = ["patch-binary", *argv]
    ap = build_parser()
    args = ap.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
