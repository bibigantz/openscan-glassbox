from __future__ import annotations

import base64
import re
import time
from typing import Any, Dict, List

from .models import EngineResult, Evidence, Finding, hex_dump_context, shannon_entropy

URL_RE = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,200}")
IPV4_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)\b")
REG_PERSIST_RE = re.compile(
    rb"(?i)(?:CurrentVersion\\(?:Run|RunOnce|RunServices)|Winlogon\\Shell|Image File Execution Options|CurrentControlSet\\Services)"
)
LOLBIN_RE = re.compile(
    rb"(?i)\b(powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|"
    rb"mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|regsvr32(?:\.exe)?|rundll32(?:\.exe)?|"
    rb"schtasks(?:\.exe)?|vssadmin(?:\.exe)?|bcdedit(?:\.exe)?|wmic(?:\.exe)?)\b"
)
BASE64_BLOB_RE = re.compile(rb"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{64,}={0,2}(?![A-Za-z0-9+/=])")
ASCII_STR_RE = re.compile(rb"[ -~]{5,200}")
UTF16LE_STR_RE = re.compile(rb"(?:[ -~]\x00){5,120}")

# Compressed/encrypted formats naturally have high entropy
NATURALLY_HIGH_ENTROPY_TYPES = {"zip", "rar", "7z", "gzip", "bzip2", "xz", "png", "jpeg", "gif", "pdf", "cab", "esd", "rpm", "deb", "chm"}


def _extract_strings(data: bytes, max_strings: int = 350) -> List[Dict[str, Any]]:
    """Extract ASCII and UTF-16LE strings with exact byte offsets for Strings Explorer."""
    # Cap scan window to first 2 MB for fast interactive UI
    window = data[:2 * 1024 * 1024]
    results: List[Dict[str, Any]] = []
    seen = set()

    for m in ASCII_STR_RE.finditer(window):
        s = m.group(0).decode("ascii", errors="ignore").strip()
        if len(s) >= 5 and s not in seen:
            seen.add(s)
            results.append({"offset": m.start(), "offset_hex": f"0x{m.start():08X}", "encoding": "ASCII", "value": s})
            if len(results) >= max_strings - 80:
                break

    for m in UTF16LE_STR_RE.finditer(window):
        s = m.group(0).decode("utf-16le", errors="ignore").strip()
        if len(s) >= 5 and s not in seen:
            seen.add(s)
            results.append({"offset": m.start(), "offset_hex": f"0x{m.start():08X}", "encoding": "UTF-16LE", "value": s})
            if len(results) >= max_strings:
                break

    results.sort(key=lambda x: x["offset"])
    return results


def _compute_entropy_profile(data: bytes, buckets: int = 32) -> List[Dict[str, Any]]:
    if not data:
        return []
    n = len(data)
    if n < buckets:
        return [{"offset": 0, "offset_hex": "0x00000000", "entropy": shannon_entropy(data)}]
    chunk_size = max(1, n // buckets)
    profile = []
    for i in range(buckets):
        start = i * chunk_size
        end = n if i == buckets - 1 else min(n, start + chunk_size)
        if start >= n:
            break
        profile.append({
            "offset": start,
            "offset_hex": f"0x{start:08X}",
            "entropy": shannon_entropy(data[start:end]),
        })
    return profile


def scan_entropy_and_iocs(data: bytes, true_type: str) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []

    overall_entropy = shannon_entropy(data)
    profile = _compute_entropy_profile(data, buckets=32)

    # 1. Entropy assessment
    if overall_entropy >= 7.2 and true_type not in NATURALLY_HIGH_ENTROPY_TYPES:
        findings.append(Finding(
            check_id="ENT-001",
            engine="Entropy & IOCs",
            title=f"Very High File Entropy ({overall_entropy:.2f} / 8.00) — Likely Packed or Encrypted",
            severity="MEDIUM",
            category="Obfuscation / Packing",
            description=(
                f"The file's Shannon entropy is {overall_entropy:.4f} (out of 8.0), which is unusually high for '{true_type}'. "
                "Malware frequently packs or encrypts its payload to evade static signature detection."
            ),
            evidence=[
                Evidence(label="Overall Shannon Entropy", value=f"{overall_entropy:.4f} / 8.0000"),
                Evidence(label="File Type", value=true_type),
            ],
            recommendation="Check if this file is packed (e.g., UPX, Themida) or contains an encrypted payload.",
        ))
    elif overall_entropy >= 7.2:
        findings.append(Finding(
            check_id="ENT-INFO",
            engine="Entropy & IOCs",
            title=f"High Entropy ({overall_entropy:.2f}) — Expected for Compressed Format ({true_type})",
            severity="INFO",
            category="Entropy Analysis",
            description=f"Entropy is {overall_entropy:.4f}, which is normal for compressed/media formats like '{true_type}'.",
            evidence=[Evidence(label="Overall Shannon Entropy", value=f"{overall_entropy:.4f}")],
        ))

    # 2. Extract URLs (ASCII)
    urls = []
    seen_urls = set()
    for m in URL_RE.finditer(data):
        u = m.group(0).decode("ascii", errors="ignore")
        if u not in seen_urls:
            seen_urls.add(u)
            urls.append((u, m.start()))
            if len(urls) >= 30:
                break

    if urls:
        # Filter out standard XML schema URLs when deciding severity
        non_schema_urls = [
            (u, off) for u, off in urls
            if not any(d in u.lower() for d in (
                "schemas.openxmlformats.org", "schemas.microsoft.com", "www.w3.org/2000/xmlns",
                "www.w3.org/2000/svg", "www.w3.org/1999/xlink", "purl.org/dc", "ns.adobe.com",
            ))
        ]
        if non_schema_urls:
            findings.append(Finding(
                check_id="IOC-001",
                engine="Entropy & IOCs",
                title=f"Embedded URLs Detected ({len(non_schema_urls)})",
                severity="LOW",
                category="Network Indicators",
                description="Hardcoded HTTP/HTTPS URLs were extracted from the file bytes.",
                evidence=[
                    Evidence(label=f"URL #{i+1}", value=u, offset=off)
                    for i, (u, off) in enumerate(non_schema_urls[:12])
                ],
                recommendation="Verify whether these domains are expected and legitimate.",
                score_impact=3,
            ))

    # 3. Extract IPv4 addresses (excluding common benign/version-like ones)
    ips = []
    seen_ips = set()
    for m in IPV4_RE.finditer(data):
        ip = m.group(0).decode("ascii", errors="ignore")
        if ip.startswith(("0.", "127.", "255.")) or ip in ("1.0.0.0", "2.0.0.0", "1.1.1.1"):
            continue
        if ip not in seen_ips:
            seen_ips.add(ip)
            ips.append((ip, m.start()))
            if len(ips) >= 20:
                break

    if ips:
        findings.append(Finding(
            check_id="IOC-002",
            engine="Entropy & IOCs",
            title=f"Hardcoded IPv4 Addresses Found ({len(ips)})",
            severity="LOW",
            category="Network Indicators",
            description="IPv4 addresses were found embedded in the file. Malware often uses hardcoded C2 IP addresses.",
            evidence=[
                Evidence(label=f"IP #{i+1}", value=ip, offset=off, hex_context=hex_dump_context(data, off, before=8, after=24))
                for i, (ip, off) in enumerate(ips[:10])
            ],
            recommendation="Check if these IPs belong to known infrastructure or suspicious C2 servers.",
            score_impact=5,
        ))

    # 4. Registry Persistence Keys
    reg_hits = []
    for m in REG_PERSIST_RE.finditer(data):
        val = m.group(0).decode("ascii", errors="ignore")
        reg_hits.append((val, m.start()))
        if len(reg_hits) >= 10:
            break
    if reg_hits:
        findings.append(Finding(
            check_id="IOC-003",
            engine="Entropy & IOCs",
            title=f"Windows Registry Persistence Keys Referenced ({len(reg_hits)})",
            severity="HIGH",
            category="Persistence Indicators",
            description="The file references Windows Registry autorun/persistence locations commonly abused by malware to survive reboots.",
            evidence=[
                Evidence(label=f"Registry Key #{i+1}", value=val, offset=off, hex_context=hex_dump_context(data, off))
                for i, (val, off) in enumerate(reg_hits[:6])
            ],
            recommendation="Verify why this file references Windows startup/persistence registry keys.",
        ))

    # 5. LOLBins / System Tool References
    lolbins_map: Dict[str, int] = {}
    for m in LOLBIN_RE.finditer(data):
        name = m.group(1).decode("ascii", errors="ignore").lower()
        if name not in lolbins_map:
            lolbins_map[name] = m.start()
    if lolbins_map:
        sev = "MEDIUM" if len(lolbins_map) >= 2 else "LOW"
        findings.append(Finding(
            check_id="IOC-004",
            engine="Entropy & IOCs",
            title=f"Living-off-the-Land Binary (LOLBin) References ({len(lolbins_map)})",
            severity=sev,
            category="Execution Indicators",
            description=(
                "The file contains references to built-in Windows administrative/scripting tools "
                "(such as PowerShell, cmd, certutil, mshta, vssadmin) often abused to execute payloads or disable defenses."
            ),
            evidence=[
                Evidence(label=name, value=f"Matched '{name}'", offset=off, hex_context=hex_dump_context(data, off, before=8, after=32))
                for name, off in list(lolbins_map.items())[:8]
            ],
            recommendation="Review context around these tool references to verify intent.",
        ))

    # 6. Suspicious Base64 blobs that decode to readable commands/PE
    decoded_b64_hits = []
    if true_type not in ("png", "jpeg", "gif", "zip", "pdf"):
        for m in BASE64_BLOB_RE.finditer(data):
            blob = m.group(0)
            if len(blob) > 100_000:
                continue
            try:
                raw = base64.b64decode(blob, validate=True)
                # Check if decoded content is MZ/PE or readable ASCII/UTF-16LE commands
                if raw.startswith(b"MZ"):
                    decoded_b64_hits.append(("Base64-encoded PE Executable (MZ)", m.start(), f"Length: {len(raw)} bytes, starts with MZ"))
                else:
                    # Try UTF-8 or UTF-16LE (PowerShell -EncodedCommand uses UTF-16LE!)
                    preview = ""
                    if b"\x00" in raw[:40]:
                        try:
                            text16 = raw.decode("utf-16le")
                            if sum(1 for c in text16 if 32 <= ord(c) <= 126) / max(1, len(text16)) > 0.8:
                                preview = f"[UTF-16LE] {text16[:200]}"
                        except Exception:
                            pass
                    else:
                        printable = sum(1 for b in raw if b in (9, 10, 13) or 32 <= b <= 126)
                        if len(raw) >= 20 and printable / len(raw) > 0.85:
                            preview = raw.decode("ascii", errors="ignore")[:200]
                    if preview:
                        decoded_b64_hits.append(("Decoded Base64 Payload", m.start(), preview))
            except Exception:
                pass
            if len(decoded_b64_hits) >= 5:
                break

    if decoded_b64_hits:
        findings.append(Finding(
            check_id="IOC-005",
            engine="Entropy & IOCs",
            title=f"Embedded Base64-Encoded Payload(s) Decoded ({len(decoded_b64_hits)})",
            severity="HIGH",
            category="Obfuscation / Encoding",
            description="Found Base64-encoded strings that decode into readable commands/text or an executable binary.",
            evidence=[
                Evidence(label=lbl, value=prev, offset=off)
                for lbl, off, prev in decoded_b64_hits
            ],
            recommendation="Inspect the decoded Base64 payload carefully.",
        ))

    if not findings:
        findings.append(Finding(
            check_id="ENT-PASS",
            engine="Entropy & IOCs",
            title="Normal Entropy & No Suspicious IOCs Found",
            severity="PASS",
            category="Entropy & IOCs",
            description=f"Overall entropy is {overall_entropy:.2f}/8.00 and no suspicious URLs, C2 IPs, persistence keys, or hidden Base64 payloads were detected.",
            evidence=[Evidence(label="Shannon Entropy", value=f"{overall_entropy:.4f}")],
        ))

    extracted_strings = _extract_strings(data, max_strings=350)

    duration_ms = (time.perf_counter() - t0) * 1000
    return EngineResult(
        engine="Entropy & IOCs",
        status="completed",
        duration_ms=duration_ms,
        summary=f"Entropy: {overall_entropy:.2f}/8.00 | URLs: {len(urls)} | IPs: {len(ips)} | Strings: {len(extracted_strings)}",
        findings=findings,
        metadata={
            "overall_entropy": overall_entropy,
            "entropy_profile": profile,
            "url_count": len(urls),
            "ip_count": len(ips),
            "lolbins": list(lolbins_map.keys()),
            "strings": extracted_strings,
        },
    )
