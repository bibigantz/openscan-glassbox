from __future__ import annotations

import re
import struct
import time
from typing import Any, Dict, List

from .models import EngineResult, Evidence, Finding, hex_dump_context

HTTP_REQ_RE = re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+([^\r\n ]{1,200})\s+HTTP/1\.[01]")
HTTP_HOST_RE = re.compile(rb"(?i)Host:\s*([^\r\n]{1,120})")
CLEARTEXT_AUTH_RE = re.compile(rb"(?i)(Authorization:\s*Basic\s+[A-Za-z0-9+/=]{8,}|(?:USER|PASS)\s+[^\r\n]{2,60})")
USER_AGENT_SUSP_RE = re.compile(rb"(?i)User-Agent:\s*([^\r\n]*(?:curl|wget|powershell|python-requests|sqlmap|nikto|nmap|hydra|meterpreter)[^\r\n]*)")


def _count_pcap_packets(data: bytes) -> int:
    """Count packets in classic libpcap format."""
    if len(data) < 24:
        return 0
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    pos = 24
    count = 0
    n = len(data)
    while pos + 16 <= n and count < 500_000:
        _, _, incl_len, _ = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16 + incl_len
        count += 1
        if incl_len == 0 and pos >= n:
            break
    return count


def _count_pcapng_blocks(data: bytes) -> int:
    pos = 0
    n = len(data)
    packets = 0
    while pos + 12 <= n:
        btype, blen = struct.unpack("<II", data[pos:pos + 8])
        if blen < 12 or pos + blen > n:
            break
        if btype in (3, 6):  # Simple Packet Block / Enhanced Packet Block
            packets += 1
        pos += blen
    return packets


def scan_pcap(data: bytes, true_type: str) -> EngineResult:
    t0 = time.perf_counter()
    if true_type not in ("pcap", "pcapng"):
        return EngineResult(
            engine="PCAP Network Capture",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="Not a PCAP/PCAPNG file.",
        )

    findings: List[Finding] = []
    pkt_count = _count_pcap_packets(data) if true_type == "pcap" else _count_pcapng_blocks(data)

    # 1. Cleartext credentials (HTTP Basic Auth, FTP/Telnet/POP3 USER/PASS)
    creds = []
    for m in CLEARTEXT_AUTH_RE.finditer(data):
        creds.append((m.group(1).decode("latin-1", errors="replace").strip(), m.start()))
        if len(creds) >= 8:
            break
    if creds:
        findings.append(Finding(
            check_id="PCAP-001",
            engine="PCAP Network Capture",
            title=f"Cleartext Credentials / Basic Auth in Capture ({len(creds)})",
            severity="HIGH",
            category="Network Credential Leak",
            description="Unencrypted authentication headers or USER/PASS commands were detected inside captured network packets.",
            evidence=[Evidence(label=f"Credential #{i+1}", value=val[:120], offset=off) for i, (val, off) in enumerate(creds)],
            recommendation="Rotate any exposed credentials and switch protocols to TLS/SSH.",
        ))

    # 2. Embedded Windows PE executable transferred in cleartext over the network
    mz_hits = []
    search_pos = 0
    while len(mz_hits) < 3:
        idx = data.find(b"MZ", search_pos)
        if idx == -1:
            break
        if idx + 64 < len(data):
            pe_off = int.from_bytes(data[idx + 60:idx + 64], "little")
            if 0x40 <= pe_off <= 0x400 and idx + pe_off + 4 < len(data) and data[idx + pe_off:idx + pe_off + 4] == b"PE\x00\x00":
                mz_hits.append(idx)
                search_pos = idx + pe_off + 4
                continue
        search_pos = idx + 2
    if mz_hits:
        findings.append(Finding(
            check_id="PCAP-002",
            engine="PCAP Network Capture",
            title=f"Windows PE Executable Transferred in Cleartext ({len(mz_hits)})",
            severity="HIGH",
            category="Network Payload Delivery",
            description="Found a Windows PE (MZ + PE\\0\\0) executable header inside captured network traffic — common in malware download traffic.",
            evidence=[
                Evidence(label=f"PE Header #{i+1}", value=f"MZ/PE found at offset 0x{off:08X}", offset=off, hex_context=hex_dump_context(data, off))
                for i, off in enumerate(mz_hits)
            ],
        ))

    # 3. Suspicious automated/scanner User-Agents
    ua_hits = []
    for m in USER_AGENT_SUSP_RE.finditer(data):
        ua_hits.append((m.group(1).decode("latin-1", errors="replace").strip(), m.start()))
        if len(ua_hits) >= 5:
            break
    if ua_hits:
        findings.append(Finding(
            check_id="PCAP-003",
            engine="PCAP Network Capture",
            title=f"Suspicious / Automated Tool User-Agent(s) ({len(ua_hits)})",
            severity="MEDIUM",
            category="Network Reconnaissance / Tooling",
            description="Detected HTTP User-Agent strings associated with scripting tools or offensive scanners.",
            evidence=[Evidence(label=f"User-Agent #{i+1}", value=val, offset=off) for i, (val, off) in enumerate(ua_hits)],
        ))

    # 4. Extract HTTP Requests & Hosts (INFO)
    http_reqs = []
    for m in HTTP_REQ_RE.finditer(data):
        req = f"{m.group(1).decode('ascii', errors='ignore')} {m.group(2).decode('latin-1', errors='replace')}"
        http_reqs.append((req, m.start()))
        if len(http_reqs) >= 12:
            break
    if http_reqs:
        findings.append(Finding(
            check_id="PCAP-HTTP",
            engine="PCAP Network Capture",
            title=f"Cleartext HTTP Requests Observed ({len(http_reqs)})",
            severity="INFO",
            category="Network Activity",
            description="Extracted HTTP request lines from the packet capture.",
            evidence=[Evidence(label=f"HTTP #{i+1}", value=r, offset=off) for i, (r, off) in enumerate(http_reqs[:8])],
        ))

    if not findings:
        findings.append(Finding(
            check_id="PCAP-PASS",
            engine="PCAP Network Capture",
            title=f"Clean Packet Capture ({pkt_count:,} packets inspected)",
            severity="PASS",
            category="Network Capture",
            description="No cleartext credentials, transferred PE executables, or suspicious scanner User-Agents were detected.",
        ))

    return EngineResult(
        engine="PCAP Network Capture",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"{true_type.upper()} | {pkt_count:,} packet(s) | {len(http_reqs)} HTTP req(s)",
        findings=findings,
        metadata={"format": true_type, "packet_count": pkt_count, "http_requests": len(http_reqs)},
    )
