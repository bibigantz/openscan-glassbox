from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Tuple

from .models import EngineResult, Evidence, Finding, hex_dump_context

# (check_id, token_regex, title, severity, description)
PDF_CHECKS: List[Tuple[str, bytes, str, str, str]] = [
    (
        "PDF-001",
        rb"/JavaScript\b|/JS\b",
        "Embedded JavaScript (/JavaScript or /JS)",
        "HIGH",
        "PDF contains JavaScript code. While occasionally used in interactive forms, embedded JS is the #1 vector for PDF exploits and phishing.",
    ),
    (
        "PDF-002",
        rb"/Launch\b",
        "External Program Launch Action (/Launch)",
        "CRITICAL",
        "PDF contains a /Launch action, which attempts to execute an external application or command on the host system.",
    ),
    (
        "PDF-003",
        rb"/OpenAction\b|/AA\b",
        "Automatic Action Trigger (/OpenAction or /AA)",
        "HIGH",
        "PDF specifies an automatic action that executes immediately when the document or a page is opened without user interaction.",
    ),
    (
        "PDF-004",
        rb"/EmbeddedFile\b",
        "Embedded File Attachment (/EmbeddedFile)",
        "MEDIUM",
        "PDF carries an embedded file stream. Attackers hide executables, scripts, or secondary documents inside PDF attachments.",
    ),
    (
        "PDF-005",
        rb"/RichMedia\b",
        "RichMedia / Flash Object (/RichMedia)",
        "HIGH",
        "PDF embeds RichMedia (Flash/multimedia) content, frequently abused in PDF reader exploits.",
    ),
    (
        "PDF-006",
        rb"/XFA\b",
        "XML Forms Architecture (/XFA)",
        "MEDIUM",
        "PDF uses XFA dynamic forms, a complex parser surface historically associated with Adobe Reader vulnerabilities.",
    ),
    (
        "PDF-007",
        rb"/JBIG2Decode\b",
        "JBIG2 Image Filter (/JBIG2Decode)",
        "MEDIUM",
        "Uses JBIG2 decompression, historically targeted by zero-click and memory-corruption exploits.",
    ),
    (
        "PDF-008",
        rb"/Encrypt\b",
        "Encrypted PDF Document (/Encrypt)",
        "LOW",
        "PDF is encrypted, which can obscure internal payloads from static inspection.",
    ),
]

PDF_HEX_OBFUSCATION_RE = re.compile(rb"/[A-Za-z0-9]*#[0-9A-Fa-f]{2}[A-Za-z0-9#]*")
PDF_URI_RE = re.compile(rb"/URI\s*\(([^)]{3,300})\)")


def _deobfuscate_pdf_name(raw_name: bytes) -> str:
    def _repl(m: re.Match) -> str:
        return chr(int(m.group(1), 16))
    text = raw_name.decode("ascii", errors="ignore")
    return re.sub(r"#([0-9A-Fa-f]{2})", _repl, text)


def scan_pdf(data: bytes, true_type: str) -> EngineResult:
    t0 = time.perf_counter()
    if true_type != "pdf":
        return EngineResult(
            engine="PDF Structural Analysis",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="Not a PDF document.",
        )

    findings: List[Finding] = []
    token_counts: Dict[str, int] = {}

    # 1. Check for hex-encoded obfuscated PDF names (e.g. /J#61vaScript)
    obf_names = []
    for m in PDF_HEX_OBFUSCATION_RE.finditer(data):
        raw = m.group(0)
        decoded = _deobfuscate_pdf_name(raw)
        if any(k in decoded.lower() for k in ("javascript", "js", "launch", "openaction", "embeddedfile", "uri", "aa", "richmedia")):
            obf_names.append((raw.decode("ascii", errors="ignore"), decoded, m.start()))
            if len(obf_names) >= 10:
                break

    if obf_names:
        findings.append(Finding(
            check_id="PDF-OBF",
            engine="PDF Structural Analysis",
            title=f"Obfuscated Hex-Encoded PDF Keywords ({len(obf_names)})",
            severity="CRITICAL",
            category="PDF Evasion",
            description="PDF uses hex-escaped characters inside keyword names (e.g., /J#61vaScript) to evade simple signature scanners.",
            evidence=[
                Evidence(label=f"Raw: {raw}", value=f"Decodes to: {dec}", offset=off, hex_context=hex_dump_context(data, off))
                for raw, dec, off in obf_names[:6]
            ],
            recommendation="Treat as deliberate evasion / malicious PDF.",
        ))

    # 2. Run standard PDF structural token checks
    for check_id, pattern, title, severity, desc in PDF_CHECKS:
        matches = list(re.finditer(pattern, data))
        token_counts[check_id] = len(matches)
        if matches:
            evidences = []
            for i, m in enumerate(matches[:5]):
                snippet = data[m.start():min(len(data), m.start() + 140)].decode("latin-1", errors="replace").replace("\r", " ").replace("\n", " ")
                evidences.append(Evidence(
                    label=f"Occurrence #{i+1}",
                    value=snippet,
                    offset=m.start(),
                    hex_context=hex_dump_context(data, m.start(), before=8, after=48),
                ))
            findings.append(Finding(
                check_id=check_id,
                engine="PDF Structural Analysis",
                title=f"{title} — {len(matches)} occurrence(s)",
                severity=severity,
                category="PDF Structure",
                description=desc,
                evidence=evidences,
                recommendation="Inspect the exact PDF object at the reported byte offset before opening.",
            ))

    # 3. Extract /URI links
    uris = []
    seen = set()
    for m in PDF_URI_RE.finditer(data):
        u = m.group(1).decode("latin-1", errors="ignore").strip()
        if u and u not in seen:
            seen.add(u)
            uris.append((u, m.start()))
            if len(uris) >= 15:
                break
    if uris:
        findings.append(Finding(
            check_id="PDF-URI",
            engine="PDF Structural Analysis",
            title=f"External URI Links in PDF ({len(uris)})",
            severity="INFO",
            category="PDF Links",
            description="Clickable external URI actions found inside the PDF.",
            evidence=[Evidence(label=f"URI #{i+1}", value=u, offset=off) for i, (u, off) in enumerate(uris[:10])],
        ))

    if not findings:
        findings.append(Finding(
            check_id="PDF-PASS",
            engine="PDF Structural Analysis",
            title="Clean PDF Structure (No JS, Auto-Actions, Launch, or Embedded Files)",
            severity="PASS",
            category="PDF Structure",
            description="No active scripting, auto-execution triggers, launch actions, obfuscated names, or embedded payloads were detected.",
        ))

    duration_ms = (time.perf_counter() - t0) * 1000
    return EngineResult(
        engine="PDF Structural Analysis",
        status="completed",
        duration_ms=duration_ms,
        summary=f"{len([f for f in findings if f.severity not in ('PASS', 'INFO')])} structural alert(s) | {len(uris)} URI(s)",
        findings=findings,
        metadata={"uri_count": len(uris), "token_counts": token_counts},
    )
