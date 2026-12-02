from __future__ import annotations

import hashlib
import os
import re
import time
from typing import Dict, List, Optional, Tuple

from .models import EngineResult, Evidence, Finding, hex_dump_context

# (magic_bytes, offset, type_id, description, expected_extensions)
MAGIC_SIGNATURES: List[Tuple[bytes, int, str, str, List[str]]] = [
    (b"MZ", 0, "pe", "Windows PE Executable (EXE/DLL/SYS)", [
        ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".efi", ".drv", ".mui", ".bin", ".dat", ".out", ".sample", ".bundle",
    ]),
    (b"\x7fELF", 0, "elf", "Linux/Unix ELF Binary", [
        "", ".elf", ".so", ".bin", ".o", ".out", ".sample", ".bundle", ".upgrade",
    ]),
    (b"\xfe\xed\xfa\xce", 0, "macho", "macOS Mach-O 32-bit Binary", ["", ".dylib", ".bundle", ".out", ".bin"]),
    (b"\xfe\xed\xfa\xcf", 0, "macho", "macOS Mach-O 64-bit Binary", ["", ".dylib", ".bundle", ".out", ".bin"]),
    (b"\xcf\xfa\xed\xfe", 0, "macho", "macOS Mach-O 64-bit Binary (LE)", ["", ".dylib", ".bundle", ".out", ".bin"]),
    (b"\xca\xfe\xba\xbe", 0, "java_or_macho", "Java Class / Universal Mach-O", [".class", "", ".bundle"]),
    (b"%PDF-", 0, "pdf", "PDF Document", [".pdf"]),
    (b"PK\x03\x04", 0, "zip", "ZIP Archive / Package (ZIP/OOXML/ODF/JAR/APK/WHL/NUPKG/AAR)", [
        ".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".dotx",
        ".odt", ".ods", ".odp", ".odg", ".jar", ".war", ".ear", ".apk", ".aar", ".ipa",
        ".xpi", ".epub", ".vsix", ".nupkg", ".whl", ".bundle", ".upgrade", ".swu", ".sample",
    ]),
    (b"PK\x05\x06", 0, "zip", "Empty ZIP Archive", [".zip", ".jar", ".whl", ".nupkg", ".apk", ".aar"]),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "ole2", "Microsoft OLE2 Compound File (DOC/XLS/PPT/MSI/MSG)", [
        ".doc", ".xls", ".ppt", ".msi", ".msp", ".mst", ".msg", ".pub", ".vsd", ".dot", ".xlt",
    ]),
    (b"Rar!\x1a\x07\x01\x00", 0, "rar", "RAR5 Archive", [".rar"]),
    (b"Rar!\x1a\x07\x00", 0, "rar", "RAR Archive", [".rar"]),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z", "7-Zip Archive", [".7z", ".upgrade", ".bundle"]),
    (b"\x1f\x8b", 0, "gzip", "GZIP Compressed Archive", [".gz", ".tgz", ".gzip", ".upgrade", ".swu", ".bundle"]),
    (b"BZh", 0, "bzip2", "BZIP2 Compressed Archive", [".bz2", ".tbz2", ".upgrade"]),
    (b"\xfd7zXZ\x00", 0, "xz", "XZ Compressed Archive", [".xz", ".txz", ".upgrade", ".swu"]),
    (b"ustar", 257, "tar", "POSIX TAR Archive", [".tar", ".upgrade", ".bundle", ".swu"]),
    (b"\xed\xab\xee\xdb", 0, "rpm", "RedHat RPM Package", [".rpm"]),
    (b"!<arch>\n", 0, "deb", "Debian Package / Unix AR Archive", [".deb", ".debb", ".a", ".ar", ".lib"]),
    (b"070701", 0, "cpio", "CPIO Archive (SWUpdate / Initramfs)", [".swu", ".cpio", ".upgrade", ".img"]),
    (b"070702", 0, "cpio", "CPIO CRC Archive (SWUpdate)", [".swu", ".cpio", ".upgrade"]),
    (b"CD001", 0x8001, "iso", "ISO-9660 Optical Disc Image", [".iso", ".img", ".bin", ".upgrade"]),
    (b"CD001", 0x8801, "iso", "ISO-9660 Optical Disc Image", [".iso", ".img", ".bin"]),
    (b"CD001", 0x9001, "iso", "ISO-9660 Optical Disc Image", [".iso", ".img", ".bin"]),
    (b"MSWIM\x00\x00\x00", 0, "esd", "Windows Imaging Format (WIM/ESD)", [".esd", ".wim", ".swm"]),
    (b"WLPWM\x00\x00\x00", 0, "esd", "Windows Encrypted ESD Image", [".esd", ".wim"]),
    (b"\xd4\xc3\xb2\xa1", 0, "pcap", "PCAP Network Capture (LE)", [".pcap", ".cap", ".dmp"]),
    (b"\xa1\xb2\xc3\xd4", 0, "pcap", "PCAP Network Capture (BE)", [".pcap", ".cap", ".dmp"]),
    (b"\x4d\x3c\xb2\xa1", 0, "pcap", "PCAP Nanosecond Capture (LE)", [".pcap", ".cap"]),
    (b"\x0a\x0d\x0d\x0a", 0, "pcapng", "PCAPNG Network Capture", [".pcapng", ".pcap", ".cap"]),
    (b"ITSF", 0, "chm", "Compiled HTML Help (CHM)", [".chm"]),
    (b"MSCF", 0, "cab", "Microsoft Cabinet Archive (CAB)", [".cab", ".msu", ".upgrade"]),
    (b"{\\rtf", 0, "rtf", "Rich Text Format (RTF) Document", [".rtf", ".doc"]),
    (b"\x89PNG\r\n\x1a\n", 0, "png", "PNG Image", [".png"]),
    (b"\xff\xd8\xff", 0, "jpeg", "JPEG Image", [".jpg", ".jpeg", ".jfif"]),
    (b"GIF87a", 0, "gif", "GIF87a Image", [".gif"]),
    (b"GIF89a", 0, "gif", "GIF89a Image", [".gif"]),
    (b"BM", 0, "bmp", "BMP Image", [".bmp"]),
    (b"RIFF", 0, "riff", "RIFF Container (WEBP/WAV/AVI)", [".webp", ".wav", ".avi"]),
    (b"SQLite format 3\x00", 0, "sqlite", "SQLite 3 Database", [".db", ".sqlite", ".sqlite3", ".dat"]),
    (b"L\x00\x00\x00\x01\x14\x02\x00", 0, "lnk", "Windows Shortcut (LNK)", [".lnk"]),
    (b"dex\n", 0, "dex", "Android Dalvik Executable (DEX)", [".dex"]),
]

DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".pif", ".com", ".bat", ".cmd", ".ps1", ".psm1", ".psd1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".msp", ".cpl",
    ".lnk", ".inf", ".reg", ".chm", ".iso", ".img", ".vhd", ".vhdx", ".jar", ".apk",
    ".docm", ".xlsm", ".pptm", ".jsp", ".pyc",
}

DECOY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".mp4", ".mp3", ".odg",
}

TEXT_FRIENDLY_EXTENSIONS = [
    ".txt", ".log", ".csv", ".json", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".md", ".markdown",
    ".py", ".js", ".ts", ".mjs", ".cjs", ".ps1", ".bat", ".cmd", ".vbs", ".sh", ".bash", ".zsh",
    ".c", ".cpp", ".h", ".hpp", ".java", ".jsp", ".cs", ".go", ".rs", ".php", ".rb", ".pl", ".sql",
    ".css", ".scss", ".less", ".html", ".htm", ".hta", ".xml", ".pom", ".svg", ".xaml", ".csproj",
    ".yar", ".yara", ".pem", ".crt", ".cer", ".key", ".pub", ".ppk", ".sample", ".out", ".dat",
    ".bundle", ".upgrade", ".env", ".properties", ".toml", ".gradle", ".dockerfile",
]

GENERIC_BINARY_EXTENSIONS = {".bin", ".dat", ".sample", ".out", ".bundle", ".upgrade", ".key", ".crt", ".cer", ".der", ".esd"}

BIDI_SPOOF_CHARS = {
    "\u202e": "RIGHT-TO-LEFT OVERRIDE (RLO)",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE (LRO)",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING (RLE)",
    "\u202a": "LEFT-TO-RIGHT EMBEDDING (LRE)",
    "\u2066": "LEFT-TO-RIGHT ISOLATE",
    "\u2067": "RIGHT-TO-LEFT ISOLATE",
    "\u200f": "RIGHT-TO-LEFT MARK",
    "\u200e": "LEFT-TO-RIGHT MARK",
}


def detect_magic(data: bytes, filename: str = "") -> Tuple[str, str, List[str]]:
    """Detect true file type from magic bytes and structural heuristics."""
    # 1. Exact magic signatures
    for sig, offset, type_id, desc, exts in MAGIC_SIGNATURES:
        if len(data) >= offset + len(sig) and data[offset:offset + len(sig)] == sig:
            if type_id == "pe" and len(data) >= 64:
                pe_off = int.from_bytes(data[60:64], "little")
                if not (0 < pe_off < len(data) - 4 and data[pe_off:pe_off + 4] == b"PE\x00\x00"):
                    return ("dos_mz", "DOS MZ Executable (no valid PE header)", [".exe", ".com", ".dos", ".bin"])
            return (type_id, desc, exts)

    # 2. Python Compiled Bytecode (.pyc): bytes 2..4 == b"\r\n" and magic version in valid range
    if len(data) >= 16 and data[2:4] == b"\r\n":
        ver = int.from_bytes(data[0:2], "little")
        if 3000 <= ver <= 4000:
            return ("pyc", f"Python Compiled Bytecode (.pyc, magic={ver})", [".pyc", ".pyo"])

    # 3. DER-encoded X.509 Certificate or Key (ASN.1 SEQUENCE 0x30 0x82)
    _, ext = os.path.splitext(filename.lower())
    if len(data) >= 32 and data[0:2] == b"\x30\x82" and ext in (".crt", ".cer", ".der", ".key", ".p12", ".pfx"):
        return ("der_crypto", "ASN.1 DER Certificate / Key", [".crt", ".cer", ".der", ".key", ".p12", ".pfx"])

    # 4. Text-based formats (PEM certs/keys, SVG, XML/POM, HTML, JSP, JSON, YAML, Scripts, etc.)
    sample = data[:4096]
    if sample:
        stripped = sample.lstrip()
        if b"-----BEGIN " in sample and b"PRIVATE KEY-----" in sample:
            return ("pem_key", "PEM Private Key", [".key", ".pem", ".txt", ".crt"])
        if b"-----BEGIN CERTIFICATE-----" in sample or b"-----BEGIN X509 CERTIFICATE-----" in sample:
            return ("pem_cert", "PEM X.509 Certificate", [".crt", ".cer", ".pem", ".txt"])
        if stripped.lower().startswith(b"<svg") or (stripped.startswith(b"<?xml") and b"<svg" in sample.lower()):
            return ("svg", "SVG Vector Image (XML)", [".svg", ".xml"])
        if stripped.startswith(b"<?xml") or stripped.startswith(b"<xml") or stripped.startswith(b"<project"):
            return ("xml", "XML / Maven POM Document", [".xml", ".pom", ".svg", ".xaml", ".config", ".csproj", ".rels", ".plist", ".html", ".xhtml"])
        if stripped.lower().startswith((b"<!doctype html", b"<html", b"<script", b"<hta:")):
            return ("html", "HTML / HTA Document", [".html", ".htm", ".hta", ".xhtml", ".jsp"])
        if b"<%@" in sample or b"<jsp:" in sample:
            return ("jsp", "JavaServer Pages (JSP)", [".jsp", ".jspx", ".html"])
        if stripped.startswith(b"#!"):
            return ("shebang_script", "Shebang Script", ["", ".sh", ".py", ".pl", ".rb", ".bash", ".js", ".sample"])

        # Printable ratio check (UTF-8 / ASCII / UTF-16)
        if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
            return ("text", "UTF-16 Text / Script", TEXT_FRIENDLY_EXTENSIONS)
        printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126 or b >= 0xC0)
        if printable / len(sample) > 0.85:
            if stripped.startswith((b"{", b"[")) and ext == ".json":
                return ("json", "JSON Document", [".json", ".txt", ".js", ".sample", ".dat"])
            return ("text", "Plain Text / Source / Config", TEXT_FRIENDLY_EXTENSIONS)

    return ("unknown", "Generic / Unknown Binary Format", list(GENERIC_BINARY_EXTENSIONS))


def scan_identity(file_path: str, filename: str, data: bytes) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []

    md5 = hashlib.md5(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    size = len(data)
    header_hex = " ".join(f"{b:02X}" for b in data[:16])
    header_ascii = "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:16])

    true_type, true_desc, expected_exts = detect_magic(data, filename)
    _, ext = os.path.splitext(filename.lower())

    # 1. Check Unicode BiDi / RLO spoofing in filename
    found_bidi = []
    for ch, name in BIDI_SPOOF_CHARS.items():
        if ch in filename:
            found_bidi.append(f"U+{ord(ch):04X} ({name})")
    if found_bidi:
        findings.append(Finding(
            check_id="ID-001",
            engine="Identity & Magic",
            title="Unicode BiDi / Right-to-Left Override (RLO) Filename Spoofing",
            severity="CRITICAL",
            category="File Masquerading",
            description=(
                "The filename contains invisible Unicode directional override characters. "
                "Attackers use this to visually disguise an executable (e.g., making 'invoice_fdp.exe' appear as 'invoice_exe.pdf')."
            ),
            evidence=[
                Evidence(label="Filename (repr)", value=repr(filename)),
                Evidence(label="Detected Control Characters", value=", ".join(found_bidi)),
            ],
            recommendation="Do not open this file. Rename or quarantine immediately.",
        ))

    # 2. Double extension check (e.g., invoice.pdf.exe)
    parts = filename.lower().split(".")
    if len(parts) >= 3:
        final_ext = "." + parts[-1]
        prev_ext = "." + parts[-2]
        if final_ext in DANGEROUS_EXTENSIONS and prev_ext in DECOY_EXTENSIONS:
            findings.append(Finding(
                check_id="ID-002",
                engine="Identity & Magic",
                title=f"Double Extension Masquerading ({prev_ext}{final_ext})",
                severity="HIGH",
                category="File Masquerading",
                description=(
                    f"Filename ends with a dangerous extension '{final_ext}' immediately preceded by a benign decoy extension '{prev_ext}'. "
                    "When Windows hides known file extensions, users only see the decoy extension."
                ),
                evidence=[
                    Evidence(label="Filename", value=filename),
                    Evidence(label="Decoy Extension", value=prev_ext),
                    Evidence(label="Actual Extension", value=final_ext),
                ],
                recommendation="Treat as high-risk social engineering / malware delivery.",
            ))

    # 3. Magic Bytes vs Extension Mismatch (skip generic container/binary extensions like .bin/.dat/.sample/.upgrade/.bundle)
    if (
        true_type != "unknown"
        and ext
        and ext not in GENERIC_BINARY_EXTENSIONS
        and expected_exts
        and ext not in expected_exts
    ):
        is_exec_disguise = true_type in ("pe", "elf", "macho", "dos_mz", "lnk", "chm", "iso")
        sev = "CRITICAL" if is_exec_disguise else "HIGH"
        findings.append(Finding(
            check_id="ID-003",
            engine="Identity & Magic",
            title=f"Magic Bytes Mismatch: Claims '{ext}' but is actually {true_desc}",
            severity=sev,
            category="File Masquerading",
            description=(
                f"The file extension is '{ext}', but the file's actual magic bytes "
                f"identify it as '{true_desc}' (expected extensions: {', '.join(expected_exts[:10])})."
            ),
            evidence=[
                Evidence(label="Declared Extension", value=ext),
                Evidence(label="True File Type (Magic)", value=true_desc),
                Evidence(
                    label="File Header Bytes",
                    value=f"{header_hex}  |{header_ascii}|",
                    offset=0,
                    hex_context=hex_dump_context(data, 0, before=0, after=48),
                ),
            ],
            recommendation="Inspect why the file type does not match its extension. Executables disguised as documents/images are strongly malicious.",
        ))

    # 4. Dangerous extension warning
    if ext in DANGEROUS_EXTENSIONS:
        findings.append(Finding(
            check_id="ID-004",
            engine="Identity & Magic",
            title=f"Active / Executable File Extension ({ext})",
            severity="LOW",
            category="File Type Policy",
            description=f"Files with the '{ext}' extension can execute code, installers, or scripts directly.",
            evidence=[
                Evidence(label="Extension", value=ext),
                Evidence(label="Detected Type", value=true_desc),
            ],
            recommendation="Only run executables/scripts/packages from verified, trusted sources.",
            score_impact=5,
        ))

    # 5. Polyglot / Appended payload detection (e.g. ZIP or PE embedded after JPEG/PNG/PDF EOF)
    if true_type in ("jpeg", "png", "gif", "pdf") and size > 128:
        eof_markers = {
            "jpeg": b"\xff\xd9",
            "png": b"IEND\xaeB`\x82",
            "pdf": b"%%EOF",
        }
        marker = eof_markers.get(true_type)
        if marker:
            last_eof = data.rfind(marker)
            if last_eof != -1:
                trailing_start = last_eof + len(marker)
                trailing = data[trailing_start:]
                if len(trailing.strip(b"\r\n\t\x00 ")) > 64:
                    embedded_sigs = []
                    for sig_name, sig_bytes in [
                        ("ZIP Archive (PK\\x03\\x04)", b"PK\x03\x04"),
                        ("PE Executable (MZ)", b"MZ"),
                        ("RAR Archive", b"Rar!"),
                        ("7z Archive", b"7z\xbc\xaf\x27\x1c"),
                    ]:
                        pos = trailing.find(sig_bytes)
                        if pos != -1:
                            embedded_sigs.append((sig_name, trailing_start + pos))
                    if embedded_sigs:
                        sig_name, abs_off = embedded_sigs[0]
                        findings.append(Finding(
                            check_id="ID-005",
                            engine="Identity & Magic",
                            title=f"Polyglot / Appended {sig_name} After {true_type.upper()} EOF",
                            severity="HIGH",
                            category="Steganography / Polyglot",
                            description=(
                                f"Found {len(trailing)} bytes appended after the {true_type.upper()} End-Of-File marker, "
                                f"containing a '{sig_name}' signature at offset 0x{abs_off:08X}."
                            ),
                            evidence=[
                                Evidence(label="EOF Marker Offset", value=f"0x{last_eof:08X}", offset=last_eof),
                                Evidence(label="Trailing Bytes Count", value=f"{len(trailing)} bytes"),
                                Evidence(
                                    label="Embedded Signature",
                                    value=sig_name,
                                    offset=abs_off,
                                    hex_context=hex_dump_context(data, abs_off),
                                ),
                            ],
                            recommendation="Extract and inspect the trailing payload separately.",
                        ))

    # 6. Empty file check
    if size == 0:
        findings.append(Finding(
            check_id="ID-006",
            engine="Identity & Magic",
            title="Empty File (0 Bytes)",
            severity="INFO",
            category="File Identity",
            description="The uploaded file has 0 bytes of content.",
            evidence=[Evidence(label="File Size", value="0 bytes")],
        ))

    if not findings:
        findings.append(Finding(
            check_id="ID-PASS",
            engine="Identity & Magic",
            title="File Extension Matches Magic Bytes",
            severity="PASS",
            category="File Identity",
            description=f"File header matches expected type '{true_desc}' with no filename spoofing or polyglot anomalies.",
            evidence=[
                Evidence(label="True Type", value=true_desc),
                Evidence(label="Header (16B)", value=f"{header_hex}  |{header_ascii}|", offset=0),
            ],
        ))

    duration_ms = (time.perf_counter() - t0) * 1000
    return EngineResult(
        engine="Identity & Magic",
        status="completed",
        duration_ms=duration_ms,
        summary=f"Type: {true_desc} | Size: {size:,} bytes | SHA256: {sha256[:16]}...",
        findings=findings,
        metadata={
            "filename": filename,
            "extension": ext,
            "size_bytes": size,
            "md5": md5,
            "sha1": sha1,
            "sha256": sha256,
            "true_type": true_type,
            "true_description": true_desc,
            "header_hex": header_hex,
            "header_ascii": header_ascii,
        },
    )
