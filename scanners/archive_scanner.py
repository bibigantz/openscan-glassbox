from __future__ import annotations

import io
import os
import subprocess
import tarfile
import tempfile
import time
import zipfile
from typing import Any, Dict, List

from .models import EngineResult, Evidence, Finding

DANGEROUS_INNER_EXTS = {
    ".exe", ".dll", ".scr", ".pif", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".hta", ".msi", ".lnk", ".iso", ".img", ".chm", ".jar", ".docm", ".xlsm", ".jsp",
}
NESTED_ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab", ".iso"}
OOXML_EXTENSIONS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".dotx"}
ODF_EXTENSIONS = {".odg", ".odt", ".ods", ".odp"}
PACKAGE_ZIP_EXTENSIONS = {".apk", ".aar", ".jar", ".war", ".whl", ".nupkg"}


def _list_via_bsdtar(data: bytes, ext: str) -> List[str]:
    """Use Windows built-in bsdtar (tar -tf) safely to list 7z/rar entries without extracting."""
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix="openscan_arc_", suffix=ext or ".bin")
        os.close(fd)
        with open(tmp, "wb") as f:
            f.write(data)
        proc = subprocess.run(["tar", "-tf", tmp], capture_output=True, text=True, timeout=10)
        if proc.returncode == 0 and proc.stdout.strip():
            return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    except Exception:
        pass
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return []


def scan_archive(data: bytes, filename: str, true_type: str) -> EngineResult:
    t0 = time.perf_counter()
    _, ext = os.path.splitext(filename.lower())

    # Skip OOXML files here (handled by office_scanner)
    if true_type == "zip" and (ext in OOXML_EXTENSIONS or b"[Content_Types].xml" in data[:4096]):
        return EngineResult(
            engine="Archive Deep Inspection",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="OOXML Office file (analyzed by Office engine).",
        )

    if true_type not in ("zip", "tar", "gzip", "bzip2", "xz", "7z", "rar"):
        return EngineResult(
            engine="Archive Deep Inspection",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="Not a supported archive format.",
        )

    findings: List[Finding] = []
    entries_meta: List[Dict[str, Any]] = []
    traversal_entries: List[str] = []
    encrypted_entries: List[str] = []
    dangerous_entries = []
    nested_archives: List[str] = []
    total_uncompressed = 0
    total_compressed = max(1, len(data))

    try:
        if true_type == "zip":
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                names = zf.namelist()
                for info in zf.infolist():
                    name = info.filename
                    is_enc = bool(info.flag_bits & 0x1)
                    total_uncompressed += info.file_size
                    ratio = round(info.file_size / max(1, info.compress_size), 1)
                    entries_meta.append({
                        "name": name,
                        "compressed_size": info.compress_size,
                        "uncompressed_size": info.file_size,
                        "ratio": ratio,
                        "encrypted": is_enc,
                    })

                    norm = name.replace("\\", "/")
                    if norm.startswith("/") or ".." in norm.split("/") or (len(norm) >= 2 and norm[1] == ":"):
                        traversal_entries.append(name)

                    if is_enc:
                        encrypted_entries.append(name)

                    _, iext = os.path.splitext(name.lower())
                    # For NuGet (.nupkg) / Wheel (.whl) / APK / JAR, don't false-flag normal .dll/.jar inside standard libs unless scripts
                    if ext in PACKAGE_ZIP_EXTENSIONS:
                        if iext in (".ps1", ".bat", ".cmd", ".vbs", ".hta", ".exe", ".sh"):
                            dangerous_entries.append((name, iext, info.file_size))
                    else:
                        if iext in DANGEROUS_INNER_EXTS:
                            dangerous_entries.append((name, iext, info.file_size))
                    if iext in NESTED_ARCHIVE_EXTS:
                        nested_archives.append(name)

                # Package-specific checks (APK, ODG/ODF, NUPKG, WHL, JAR/AAR)
                if ext in ODF_EXTENSIONS or "mimetype" in names:
                    odf_macros = [n for n in names if n.lower().startswith("basic/") or "scripts/" in n.lower()]
                    if odf_macros:
                        findings.append(Finding(
                            check_id="ARC-ODF-001",
                            engine="Archive Deep Inspection",
                            title=f"OpenDocument ({ext}) Contains Embedded Macros/Scripts ({len(odf_macros)})",
                            severity="HIGH",
                            category="OpenDocument Macros",
                            description="OpenDocument file (ODG/ODT/ODS/ODP) contains StarBasic or embedded script entries.",
                            evidence=[Evidence(label="Macro Entries", value=", ".join(odf_macros[:10]))],
                        ))

                if ext == ".apk" or "AndroidManifest.xml" in names:
                    dex_files = [n for n in names if n.lower().endswith(".dex")]
                    native_libs = [n for n in names if n.lower().endswith(".so")]
                    findings.append(Finding(
                        check_id="ARC-APK-INFO",
                        engine="Archive Deep Inspection",
                        title=f"Android APK Structure ({len(dex_files)} DEX, {len(native_libs)} Native .so libs)",
                        severity="INFO",
                        category="Android Package",
                        description="Inspected Android APK package layout.",
                        evidence=[
                            Evidence(label="DEX Bytecode", value=", ".join(dex_files[:8]) or "None"),
                            Evidence(label="Native Libraries", value=", ".join(native_libs[:8]) or "None"),
                        ],
                    ))

                if ext == ".nupkg":
                    ps_scripts = [n for n in names if n.lower().endswith(".ps1")]
                    if ps_scripts:
                        findings.append(Finding(
                            check_id="ARC-NUGET-001",
                            engine="Archive Deep Inspection",
                            title=f"NuGet Package Contains PowerShell Install Script(s) ({len(ps_scripts)})",
                            severity="HIGH",
                            category="Supply Chain / Package Script",
                            description="NuGet packages with tools/install.ps1 or init.ps1 execute PowerShell automatically in Visual Studio.",
                            evidence=[Evidence(label="PowerShell Scripts", value=", ".join(ps_scripts[:8]))],
                        ))

                if ext == ".whl":
                    native_ext = [n for n in names if n.lower().endswith((".pyd", ".so", ".dll"))]
                    if native_ext:
                        findings.append(Finding(
                            check_id="ARC-WHL-INFO",
                            engine="Archive Deep Inspection",
                            title=f"Python Wheel Contains Compiled Native Extensions ({len(native_ext)})",
                            severity="INFO",
                            category="Python Package",
                            description="This .whl package includes compiled binary extensions (.pyd/.so/.dll).",
                            evidence=[Evidence(label="Native Extensions", value=", ".join(native_ext[:8]))],
                        ))

        elif true_type in ("7z", "rar"):
            listed = _list_via_bsdtar(data, ext or f".{true_type}")
            if listed:
                for name in listed[:100]:
                    entries_meta.append({
                        "name": name,
                        "compressed_size": 0,
                        "uncompressed_size": 0,
                        "ratio": 0,
                        "encrypted": False,
                    })
                    norm = name.replace("\\", "/")
                    if norm.startswith("/") or ".." in norm.split("/") or (len(norm) >= 2 and norm[1] == ":"):
                        traversal_entries.append(name)
                    _, iext = os.path.splitext(name.lower())
                    if iext in DANGEROUS_INNER_EXTS:
                        dangerous_entries.append((name, iext, 0))
                    if iext in NESTED_ARCHIVE_EXTS:
                        nested_archives.append(name)
            else:
                findings.append(Finding(
                    check_id="ARC-7ZRAR-INFO",
                    engine="Archive Deep Inspection",
                    title=f"{true_type.upper()} Archive Header Valid (Encrypted or Unsupported Listing)",
                    severity="INFO",
                    category="Archive Structure",
                    description=(
                        f"Valid {true_type.upper()} magic bytes detected. Inner file listing was not available "
                        "(the archive may have encrypted headers or require 7-Zip/UnRAR)."
                    ),
                ))

        elif true_type in ("tar", "gzip", "bzip2", "xz"):
            try:
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                    for member in tf.getmembers():
                        name = member.name
                        total_uncompressed += member.size
                        entries_meta.append({
                            "name": name,
                            "compressed_size": 0,
                            "uncompressed_size": member.size,
                            "ratio": 0,
                            "encrypted": False,
                        })
                        norm = name.replace("\\", "/")
                        if norm.startswith("/") or ".." in norm.split("/") or (len(norm) >= 2 and norm[1] == ":"):
                            traversal_entries.append(name)
                        _, iext = os.path.splitext(name.lower())
                        if iext in DANGEROUS_INNER_EXTS:
                            dangerous_entries.append((name, iext, member.size))
                        if iext in NESTED_ARCHIVE_EXTS:
                            nested_archives.append(name)
            except tarfile.ReadError:
                return EngineResult(
                    engine="Archive Deep Inspection",
                    status="completed",
                    duration_ms=(time.perf_counter() - t0) * 1000,
                    summary=f"Compressed single stream ({true_type}), not a TAR archive.",
                    findings=[Finding(
                        check_id="ARC-INFO",
                        engine="Archive Deep Inspection",
                        title=f"Single-Stream Compressed File ({true_type.upper()})",
                        severity="INFO",
                        category="Archive Structure",
                        description="This is a single-stream compressed file rather than a multi-file archive.",
                    )],
                )

    except Exception as exc:
        return EngineResult(
            engine="Archive Deep Inspection",
            status="completed",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary=f"Archive parsing error: {exc}",
            findings=[Finding(
                check_id="ARC-ERR",
                engine="Archive Deep Inspection",
                title="Malformed / Corrupted Archive",
                severity="MEDIUM",
                category="Archive Structure",
                description=f"Could not cleanly read archive directory: {exc}",
                evidence=[Evidence(label="Error", value=str(exc))],
            )],
        )

    # 1. Zip Slip / Path Traversal
    if traversal_entries:
        findings.append(Finding(
            check_id="ARC-001",
            engine="Archive Deep Inspection",
            title=f"Path Traversal / Zip Slip Attack Detected ({len(traversal_entries)} entries)",
            severity="CRITICAL",
            category="Archive Exploit",
            description="Archive contains entries with '../' or absolute paths that can overwrite arbitrary files on disk when extracted.",
            evidence=[Evidence(label=f"Entry #{i+1}", value=e) for i, e in enumerate(traversal_entries[:10])],
            recommendation="Do NOT extract this archive. Block immediately.",
        ))

    # 2. Zip Bomb check
    overall_ratio = total_uncompressed / total_compressed if total_uncompressed else 0.0
    if overall_ratio > 100 or total_uncompressed > 500 * 1024 * 1024:
        findings.append(Finding(
            check_id="ARC-002",
            engine="Archive Deep Inspection",
            title=f"Potential Zip Bomb / Extreme Compression Ratio ({overall_ratio:.1f}x)",
            severity="CRITICAL",
            category="Archive DoS / Zip Bomb",
            description=(
                f"Archive expands from {total_compressed:,} bytes to {total_uncompressed:,} bytes "
                f"(compression ratio {overall_ratio:.1f}x), which may exhaust disk space or memory upon extraction."
            ),
            evidence=[
                Evidence(label="Compressed Size", value=f"{total_compressed:,} bytes"),
                Evidence(label="Uncompressed Size", value=f"{total_uncompressed:,} bytes"),
                Evidence(label="Expansion Ratio", value=f"{overall_ratio:.1f}x"),
            ],
        ))

    # 3. Encrypted entries
    if encrypted_entries:
        findings.append(Finding(
            check_id="ARC-003",
            engine="Archive Deep Inspection",
            title=f"Password-Protected / Encrypted Archive Entries ({len(encrypted_entries)})",
            severity="MEDIUM",
            category="Archive Evasion",
            description="Encrypted entries cannot be inspected statically. Attackers commonly send password-protected archives to bypass perimeter scanners.",
            evidence=[Evidence(label=f"Encrypted Entry #{i+1}", value=e) for i, e in enumerate(encrypted_entries[:10])],
        ))

    # 4. Dangerous files inside archive
    if dangerous_entries:
        findings.append(Finding(
            check_id="ARC-004",
            engine="Archive Deep Inspection",
            title=f"Executable / Script Files Inside Archive ({len(dangerous_entries)})",
            severity="HIGH",
            category="Archive Payload",
            description="Archive contains executable or script files that can run code if extracted and opened.",
            evidence=[
                Evidence(label=name, value=f"Extension: {iext} | Size: {sz:,} bytes")
                for name, iext, sz in dangerous_entries[:12]
            ],
            recommendation="Extract in an isolated sandbox and scan each inner executable individually.",
        ))

    # 5. Nested archives
    if nested_archives:
        findings.append(Finding(
            check_id="ARC-005",
            engine="Archive Deep Inspection",
            title=f"Nested Archive(s) Detected ({len(nested_archives)})",
            severity="LOW",
            category="Archive Evasion",
            description="Archive contains another archive inside it. Deep nesting is sometimes used to evade shallow scanners.",
            evidence=[Evidence(label=f"Nested #{i+1}", value=n) for i, n in enumerate(nested_archives[:8])],
        ))

    if not findings:
        findings.append(Finding(
            check_id="ARC-PASS",
            engine="Archive Deep Inspection",
            title=f"Clean Archive ({len(entries_meta)} entries inspected)",
            severity="PASS",
            category="Archive Inspection",
            description="No path traversal, zip bombs, encrypted entries, or executable payloads were found inside the archive.",
        ))

    duration_ms = (time.perf_counter() - t0) * 1000
    return EngineResult(
        engine="Archive Deep Inspection",
        status="completed",
        duration_ms=duration_ms,
        summary=f"{len(entries_meta)} entries | Uncompressed: {total_uncompressed:,} B | Ratio: {overall_ratio:.1f}x",
        findings=findings,
        metadata={
            "entry_count": len(entries_meta),
            "total_uncompressed": total_uncompressed,
            "expansion_ratio": round(overall_ratio, 2),
            "entries": entries_meta[:50],
        },
    )
