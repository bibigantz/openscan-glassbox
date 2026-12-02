from __future__ import annotations

import marshal
import os
import re
import struct
import time
import types
from typing import Any, Dict, List, Set

from .models import EngineResult, Evidence, Finding, hex_dump_context

PYC_SUSPICIOUS_NAMES = {
    "system", "popen", "exec", "eval", "compile", "__import__", "subprocess", "Popen",
    "check_output", "ctypes", "WinDLL", "CDLL", "socket", "connect", "urllib", "requests",
    "b64decode", "marshal", "pickle", "loads", "rmtree", "remove", "chmod",
}

CHM_EXEC_RE = re.compile(rb"(?i)(?:ShortCut|Item1|cmd\.exe|powershell(?:\.exe)?|mshta(?:\.exe)?|wscript|cscript|hh\.exe|javascript:|<object[^>]+clsid:)")
ISO_EXEC_RE = re.compile(rb"(?i)[A-Z0-9_\-]{1,40}\.(?:EXE|DLL|LNK|BAT|CMD|VBS|JS|HTA|PS1|MSI|SCR)\b|AUTORUN\.INF")
ELF_SUSP_STRINGS = [
    b"/bin/sh", b"/bin/bash", b"ptrace", b"LD_PRELOAD", b"mprotect", b"dlopen",
    b"UPX!", b"/dev/tcp/", b"socket", b"connect", b"execve",
]


def _extract_code_symbols(code_obj: Any, names: Set[str], consts: List[str], depth: int = 0) -> None:
    if depth > 6 or not isinstance(code_obj, types.CodeType):
        return
    for n in code_obj.co_names:
        names.add(str(n))
    for c in code_obj.co_consts:
        if isinstance(c, types.CodeType):
            _extract_code_symbols(c, names, consts, depth + 1)
        elif isinstance(c, str) and len(c) >= 4 and len(consts) < 40:
            consts.append(c)


def _scan_pyc(data: bytes) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    magic_ver = int.from_bytes(data[0:2], "little") if len(data) >= 2 else 0
    names: Set[str] = set()
    consts: List[str] = []
    parsed_via = "marshal"

    # Python 3.7+ .pyc header is 16 bytes; try 16, then 12, then fallback to ASCII regex
    code_obj = None
    for hdr_len in (16, 12, 8):
        try:
            obj = marshal.loads(data[hdr_len:])
            if isinstance(obj, types.CodeType):
                code_obj = obj
                break
        except Exception:
            pass

    if code_obj is not None:
        _extract_code_symbols(code_obj, names, consts)
    else:
        parsed_via = "raw_strings_fallback"
        for m in re.finditer(rb"[A-Za-z_][A-Za-z0-9_]{2,40}", data[8:]):
            names.add(m.group(0).decode("ascii", errors="ignore"))

    matched_susp = sorted(names.intersection(PYC_SUSPICIOUS_NAMES))
    if matched_susp:
        sev = "HIGH" if any(k in matched_susp for k in ("exec", "eval", "system", "subprocess", "Popen", "ctypes")) else "MEDIUM"
        findings.append(Finding(
            check_id="PYC-001",
            engine="Binary & Package Inspector",
            title=f"Python Bytecode (.pyc) Calls Sensitive APIs ({len(matched_susp)})",
            severity=sev,
            category="Compiled Bytecode",
            description="Static inspection of the .pyc code object (without executing it) found references to OS execution, dynamic evaluation, or network/memory APIs.",
            evidence=[
                Evidence(label="Matched Symbols", value=", ".join(matched_susp)),
                Evidence(label="Bytecode Magic / Parser", value=f"magic={magic_ver} ({parsed_via})"),
            ],
            recommendation="Decompile or inspect the original .py source before importing this .pyc module.",
        ))

    if not findings:
        findings.append(Finding(
            check_id="PYC-PASS",
            engine="Binary & Package Inspector",
            title=f"Python Bytecode Inspected Cleanly (magic={magic_ver})",
            severity="PASS",
            category="Compiled Bytecode",
            description=f"Parsed {len(names)} symbol(s) via {parsed_via}; no dangerous execution/eval/network symbols detected.",
        ))

    return EngineResult(
        engine="Binary & Package Inspector",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"PYC (magic={magic_ver}) | {len(names)} symbols | {len(matched_susp)} suspicious",
        findings=findings,
        metadata={"format": "pyc", "magic": magic_ver, "symbol_count": len(names)},
    )


def _scan_chm(data: bytes) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    hits = []
    seen = set()
    for m in CHM_EXEC_RE.finditer(data):
        tok = m.group(0).decode("latin-1", errors="replace")
        key = tok.lower()
        if key not in seen:
            seen.add(key)
            hits.append((tok, m.start()))
            if len(hits) >= 10:
                break

    if hits:
        findings.append(Finding(
            check_id="CHM-001",
            engine="Binary & Package Inspector",
            title=f"CHM Help File Contains Command Execution / ActiveX Indicators ({len(hits)})",
            severity="CRITICAL",
            category="CHM Exploit / Execution",
            description="Compiled HTML Help (.chm) files can execute arbitrary OS commands via HHCTRL ActiveX ShortCut objects when opened.",
            evidence=[
                Evidence(label=f"Indicator: {tok}", value=tok, offset=off, hex_context=hex_dump_context(data, off))
                for tok, off in hits[:6]
            ],
            recommendation="Do not open untrusted .chm files.",
        ))
    else:
        findings.append(Finding(
            check_id="CHM-INFO",
            engine="Binary & Package Inspector",
            title="Compiled HTML Help (CHM) Container — No Explicit Command Triggers Found",
            severity="INFO",
            category="CHM Inspection",
            description="Valid ITSF CHM header detected. No obvious ShortCut/cmd/PowerShell strings were found in uncompressed sections.",
        ))

    return EngineResult(
        engine="Binary & Package Inspector",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"CHM (ITSF) | {len(hits)} execution indicator(s)",
        findings=findings,
    )


def _scan_iso(data: bytes) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    # ISO-9660 volume identifier sits at 0x8028 (32 bytes)
    vol_id = ""
    if len(data) > 0x8048 and data[0x8001:0x8006] == b"CD001":
        vol_id = data[0x8028:0x8048].decode("ascii", errors="ignore").strip()

    # Scan for embedded executable/shortcut/autorun filenames in ISO directory records
    found_files = []
    seen = set()
    for m in ISO_EXEC_RE.finditer(data[:min(len(data), 10 * 1024 * 1024)]):
        name = m.group(0).decode("ascii", errors="ignore")
        if name.upper() not in seen:
            seen.add(name.upper())
            found_files.append((name, m.start()))
            if len(found_files) >= 15:
                break

    if found_files:
        findings.append(Finding(
            check_id="ISO-001",
            engine="Binary & Package Inspector",
            title=f"ISO Image Contains Executable / Shortcut / Autorun References ({len(found_files)})",
            severity="HIGH",
            category="ISO MotW-Bypass Container",
            description=(
                "ISO disc images are frequently used by malware to bypass Windows Mark-of-the-Web (MotW) protections "
                "and deliver hidden .lnk, .exe, .dll, or script payloads."
            ),
            evidence=[
                Evidence(label=f"File Reference #{i+1}", value=fn, offset=off)
                for i, (fn, off) in enumerate(found_files[:10])
            ],
            recommendation="Mount only in an isolated sandbox and inspect all inner files (including hidden files).",
        ))
    else:
        findings.append(Finding(
            check_id="ISO-INFO",
            engine="Binary & Package Inspector",
            title=f"ISO-9660 Disc Image (Volume: '{vol_id or 'unnamed'}')",
            severity="INFO",
            category="ISO Inspection",
            description="Valid ISO-9660 header detected with no obvious executable/LNK filenames in scanned directory regions.",
        ))

    return EngineResult(
        engine="Binary & Package Inspector",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"ISO-9660 | Volume: {vol_id or 'N/A'} | {len(found_files)} exec ref(s)",
        findings=findings,
    )


def _scan_deb(data: bytes) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    members = []
    pos = 8  # Skip "!<arch>\n"
    n = len(data)
    while pos + 60 <= n and len(members) < 50:
        hdr = data[pos:pos + 60]
        if hdr[58:60] != b"`\n":
            break
        name = hdr[0:16].decode("ascii", errors="ignore").strip().rstrip("/")
        size_str = hdr[48:58].decode("ascii", errors="ignore").strip()
        try:
            sz = int(size_str)
        except ValueError:
            break
        members.append({"name": name, "size": sz})
        pos += 60 + sz + (sz % 2)

    if not members:
        findings.append(Finding(
            check_id="DEB-ERR",
            engine="Binary & Package Inspector",
            title="Malformed Debian / AR Archive",
            severity="MEDIUM",
            category="Package Structure",
            description="Starts with '!<arch>\\n' but contains no valid AR member headers.",
        ))
    else:
        findings.append(Finding(
            check_id="DEB-INFO",
            engine="Binary & Package Inspector",
            title=f"Debian / AR Package Inspected ({len(members)} members)",
            severity="PASS",
            category="Package Inspection",
            description="Valid Unix AR / Debian package structure.",
            evidence=[Evidence(label="Members", value=", ".join(f"{m['name']} ({m['size']:,} B)" for m in members[:10]))],
        ))

    return EngineResult(
        engine="Binary & Package Inspector",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"DEB/AR | {len(members)} member(s)",
        findings=findings,
        metadata={"format": "deb", "members": members},
    )


def _scan_rpm(data: bytes) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    pkg_name = data[10:76].split(b"\x00", 1)[0].decode("ascii", errors="replace") if len(data) >= 76 else "unknown"
    findings.append(Finding(
        check_id="RPM-INFO",
        engine="Binary & Package Inspector",
        title=f"RedHat RPM Package Header Valid ({pkg_name})",
        severity="PASS",
        category="Package Inspection",
        description="Valid RPM lead signature (0xEDABEEDB) detected.",
        evidence=[Evidence(label="Package Name (Lead)", value=pkg_name)],
    ))
    return EngineResult(
        engine="Binary & Package Inspector",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"RPM | Package: {pkg_name}",
        findings=findings,
    )


def _scan_cpio_swu(data: bytes) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    members = []
    pos = 0
    n = len(data)
    while pos + 110 <= n and len(members) < 100:
        magic = data[pos:pos + 6]
        if magic not in (b"070701", b"070702"):
            break
        try:
            filesize = int(data[pos + 54:pos + 62], 16)
            namesize = int(data[pos + 94:pos + 102], 16)
        except ValueError:
            break
        name_start = pos + 110
        name = data[name_start:name_start + max(0, namesize - 1)].decode("utf-8", errors="replace")
        if name == "TRAILER!!!":
            break
        members.append((name, filesize))
        # Pad header+name to 4-byte boundary, then skip filesize padded to 4-byte boundary
        data_start = (name_start + namesize + 3) & ~3
        pos = (data_start + filesize + 3) & ~3

    susp_scripts = [nm for nm, _ in members if nm.lower().endswith((".sh", ".lua", ".py")) or ".." in nm]
    if any(".." in nm or nm.startswith("/") for nm, _ in members):
        findings.append(Finding(
            check_id="SWU-001",
            engine="Binary & Package Inspector",
            title="Path Traversal Entry in CPIO / SWU Firmware Archive",
            severity="CRITICAL",
            category="Firmware / Archive Exploit",
            description="CPIO/SWU archive contains relative '../' or absolute path entries.",
            evidence=[Evidence(label="Suspicious Entries", value=", ".join(nm for nm, _ in members if ".." in nm or nm.startswith("/")))],
        ))
    elif susp_scripts:
        findings.append(Finding(
            check_id="SWU-002",
            engine="Binary & Package Inspector",
            title=f"Firmware / SWU Archive Contains Executable Scripts ({len(susp_scripts)})",
            severity="LOW",
            category="Firmware Inspection",
            description="SWUpdate / CPIO package includes shell or Lua update scripts that run during firmware upgrade.",
            evidence=[Evidence(label="Scripts", value=", ".join(susp_scripts[:10]))],
        ))
    else:
        findings.append(Finding(
            check_id="SWU-PASS",
            engine="Binary & Package Inspector",
            title=f"CPIO / SWUpdate Archive Inspected ({len(members)} entries)",
            severity="PASS",
            category="Firmware Inspection",
            description="Parsed CPIO archive members cleanly with no path traversal.",
            evidence=[Evidence(label="Entries", value=", ".join(f"{nm} ({sz:,} B)" for nm, sz in members[:10]))],
        ))

    return EngineResult(
        engine="Binary & Package Inspector",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"CPIO/SWU | {len(members)} member(s)",
        findings=findings,
    )


def _scan_esd(data: bytes) -> EngineResult:
    t0 = time.perf_counter()
    is_enc = data.startswith(b"WLPWM\x00\x00\x00")
    findings = [Finding(
        check_id="ESD-INFO",
        engine="Binary & Package Inspector",
        title="Windows Encrypted ESD Image (WLPWM)" if is_enc else "Windows Imaging Format (WIM/ESD)",
        severity="INFO",
        category="Windows Image Container",
        description=(
            "Encrypted Windows Electronic Software Delivery (.esd) container — contents are encrypted and cannot be statically inspected without decryption keys."
            if is_enc else "Standard Microsoft WIM/ESD container header detected."
        ),
        evidence=[Evidence(label="Magic", value="WLPWM (Encrypted ESD)" if is_enc else "MSWIM (Standard WIM/ESD)", offset=0)],
    )]
    return EngineResult(
        engine="Binary & Package Inspector",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary="Encrypted ESD" if is_enc else "Standard WIM/ESD",
        findings=findings,
    )


def _scan_elf(data: bytes) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    bits = "64-bit" if len(data) > 4 and data[4] == 2 else "32-bit"
    endian = "Little-Endian" if len(data) > 5 and data[5] == 1 else "Big-Endian"
    hits = []
    for tok in ELF_SUSP_STRINGS:
        pos = data.find(tok)
        if pos != -1:
            hits.append((tok.decode("ascii"), pos))

    if any(t in ("UPX!", "LD_PRELOAD", "/dev/tcp/") for t, _ in hits):
        findings.append(Finding(
            check_id="ELF-001",
            engine="Binary & Package Inspector",
            title="Suspicious ELF Binary Indicators (Packer / Hijack / Reverse Shell)",
            severity="HIGH",
            category="ELF Binary Analysis",
            description="ELF executable contains strings associated with UPX packing, LD_PRELOAD hijacking, or reverse shells.",
            evidence=[Evidence(label=t, value=f"Found '{t}'", offset=off) for t, off in hits[:8]],
        ))
    elif hits:
        findings.append(Finding(
            check_id="ELF-INFO",
            engine="Binary & Package Inspector",
            title=f"ELF {bits} ({endian}) Binary — System/Network Symbols Referenced",
            severity="INFO",
            category="ELF Binary Analysis",
            description="Standard Linux/Unix ELF binary containing system/shell/network references.",
            evidence=[Evidence(label="Symbols", value=", ".join(t for t, _ in hits[:10]))],
        ))
    else:
        findings.append(Finding(
            check_id="ELF-PASS",
            engine="Binary & Package Inspector",
            title=f"Clean ELF {bits} ({endian}) Binary Header",
            severity="PASS",
            category="ELF Binary Analysis",
            description="No suspicious packing, LD_PRELOAD, or reverse-shell markers found.",
        ))

    return EngineResult(
        engine="Binary & Package Inspector",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"ELF {bits} {endian} | {len(hits)} symbol hit(s)",
        findings=findings,
    )


def scan_binary_packages(data: bytes, filename: str, true_type: str) -> EngineResult:
    if true_type == "pyc":
        return _scan_pyc(data)
    if true_type == "chm":
        return _scan_chm(data)
    if true_type == "iso":
        return _scan_iso(data)
    if true_type == "deb":
        return _scan_deb(data)
    if true_type == "rpm":
        return _scan_rpm(data)
    if true_type == "cpio":
        return _scan_cpio_swu(data)
    if true_type == "esd":
        return _scan_esd(data)
    if true_type == "elf":
        return _scan_elf(data)
    return EngineResult(
        engine="Binary & Package Inspector",
        status="skipped",
        duration_ms=0.0,
        summary="Not a PYC, CHM, ISO, DEB, RPM, SWU/CPIO, ESD, or ELF file.",
    )
