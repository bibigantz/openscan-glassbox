from __future__ import annotations

import io
import os
import re
import time
import zipfile
from typing import Any, Dict, List

from .models import EngineResult, Evidence, Finding

try:
    import olefile
    OLEFILE_AVAILABLE = True
except ImportError:
    OLEFILE_AVAILABLE = False

VBA_AUTOEXEC_RE = re.compile(
    rb"(?i)\b(AutoOpen|Auto_Open|AutoExec|AutoClose|Auto_Close|Document_Open|DocumentOpen|Workbook_Open|Worksheet_Activate)\b"
)
VBA_DANGEROUS_RE = re.compile(
    rb"(?i)\b(WScript\.Shell|CreateObject|ShellExecute|Shell\s*\(|PowerShell|URLDownloadToFile|MSXML2\.XMLHTTP|ADODB\.Stream|CallByName|VirtualAlloc|RtlMoveMemory|Environ\s*\(|ChrW?\s*\()\b"
)
EXTERNAL_REL_RE = re.compile(rb'TargetMode\s*=\s*["\']External["\'][^>]*Target\s*=\s*["\']([^"\']+)["\']|Target\s*=\s*["\']([^"\']+)["\'][^>]*TargetMode\s*=\s*["\']External["\']', re.IGNORECASE)
DDE_RE = re.compile(rb"(?i)(?:DDEAUTO|(?:\x13|\<w:instrText[^>]*\>)\s*DDE\s+)")

OOXML_EXTENSIONS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".dotx", ".xlam", ".ppsm"}


def _scan_ole2(data: bytes) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    meta: Dict[str, Any] = {"format": "OLE2"}

    if not OLEFILE_AVAILABLE:
        return EngineResult(
            engine="Office Document Analysis",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="olefile is not installed.",
        )

    try:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            streams = ["/".join(s) for s in ole.listdir()]
            meta["streams"] = streams[:60]
            meta["stream_count"] = len(streams)

            macro_streams = [s for s in streams if any(k in s.lower() for k in ("vba", "macros", "_vba_project"))]
            if macro_streams:
                ev = [Evidence(label="Macro Streams", value=", ".join(macro_streams[:10]))]
                autoexec_hits = set()
                danger_hits = set()
                for s_path in macro_streams:
                    try:
                        raw = ole.openstream(s_path.split("/")).read()
                        for m in VBA_AUTOEXEC_RE.finditer(raw):
                            autoexec_hits.add(m.group(1).decode("ascii", errors="ignore"))
                        for m in VBA_DANGEROUS_RE.finditer(raw):
                            danger_hits.add(m.group(1).decode("ascii", errors="ignore"))
                    except Exception:
                        pass

                if autoexec_hits:
                    ev.append(Evidence(label="Auto-Exec Triggers", value=", ".join(sorted(autoexec_hits))))
                if danger_hits:
                    ev.append(Evidence(label="Dangerous VBA APIs", value=", ".join(sorted(danger_hits))))

                sev = "CRITICAL" if (autoexec_hits and danger_hits) else ("HIGH" if (autoexec_hits or danger_hits) else "MEDIUM")
                findings.append(Finding(
                    check_id="OFF-001",
                    engine="Office Document Analysis",
                    title="OLE2 Document Contains VBA Macros",
                    severity=sev,
                    category="Office Macros",
                    description=(
                        "Embedded VBA macro streams were detected inside this legacy OLE2 Office document. "
                        + ("Both auto-execution triggers and dangerous execution APIs were found!" if sev == "CRITICAL" else "")
                    ),
                    evidence=ev,
                    recommendation="Disable macros and inspect the VBA source code before trusting this document.",
                ))

            # Embedded OLE objects / Package
            embed_streams = [s for s in streams if any(k in s.lower() for k in ("objectpool", "ole10native", "package"))]
            if embed_streams:
                findings.append(Finding(
                    check_id="OFF-002",
                    engine="Office Document Analysis",
                    title=f"Embedded OLE Objects Detected ({len(embed_streams)})",
                    severity="MEDIUM",
                    category="Office Embedded Objects",
                    description="The document contains embedded OLE objects (ObjectPool / Ole10Native), which can carry hidden executables or scripts.",
                    evidence=[Evidence(label="Embedded Streams", value=", ".join(embed_streams[:10]))],
                ))

            # Equation Editor exploit stream (CVE-2017-11882 / CVE-2018-0802)
            eq_streams = [s for s in streams if "equation native" in s.lower()]
            if eq_streams:
                findings.append(Finding(
                    check_id="OFF-003",
                    engine="Office Document Analysis",
                    title="Equation Native Stream Detected (CVE-2017-11882 Vector)",
                    severity="HIGH",
                    category="Office Exploit Vector",
                    description="Contains an 'Equation Native' OLE stream historically targeted by Microsoft Equation Editor memory corruption exploits.",
                    evidence=[Evidence(label="Stream", value=", ".join(eq_streams))],
                ))

            # Windows Installer (.msi) CustomAction / Script Execution check
            is_msi = any("customaction" in s.lower() or "_summaryinformation" in s.lower() for s in streams) and (
                b"CustomAction" in data or b"Windows Installer" in data
            )
            if is_msi:
                msi_hits = []
                for kw in (b"powershell", b"cmd.exe", b"WScript.Shell", b"mshta", b"certutil", b"VBScript", b"JScript"):
                    if re.search(kw, data, re.IGNORECASE):
                        msi_hits.append(kw.decode("ascii"))
                if msi_hits:
                    findings.append(Finding(
                        check_id="MSI-001",
                        engine="Office Document Analysis",
                        title=f"MSI Installer References Script/Command Execution ({', '.join(msi_hits)})",
                        severity="HIGH",
                        category="MSI Installer Analysis",
                        description="Windows Installer (.msi) contains references to scripting engines or command shells often abused in malicious MSI CustomActions.",
                        evidence=[Evidence(label="Matched References", value=", ".join(msi_hits))],
                        recommendation="Inspect MSI CustomAction table (e.g., with Orca or lessmsi) before installing.",
                    ))

    except Exception as exc:
        findings.append(Finding(
            check_id="OFF-ERR",
            engine="Office Document Analysis",
            title="OLE2 Parsing Error",
            severity="MEDIUM",
            category="Office Structure",
            description=f"Failed to cleanly parse OLE2 structure: {exc}",
            evidence=[Evidence(label="Error", value=str(exc))],
        ))

    if not findings:
        findings.append(Finding(
            check_id="OFF-PASS",
            engine="Office Document Analysis",
            title="No Macros or Suspicious OLE2 Streams Found",
            severity="PASS",
            category="Office Analysis",
            description=f"Inspected {meta.get('stream_count', 0)} OLE2 streams; no VBA macros, embedded packages, or exploit streams detected.",
        ))

    return EngineResult(
        engine="Office Document Analysis",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"OLE2 | {meta.get('stream_count', 0)} streams | {len([f for f in findings if f.severity != 'PASS'])} alert(s)",
        findings=findings,
        metadata=meta,
    )


def _scan_ooxml(data: bytes, ext: str) -> EngineResult:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    meta: Dict[str, Any] = {"format": "OOXML"}

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = zf.namelist()
            meta["entry_count"] = len(names)

            # 1. VBA Macros (vbaProject.bin)
            vba_files = [n for n in names if n.lower().endswith("vbaproject.bin") or "vbadata.xml" in n.lower()]
            if vba_files:
                hidden_in_macro_free = ext in (".docx", ".xlsx", ".pptx")
                ev = [Evidence(label="Macro Binary", value=", ".join(vba_files))]
                autoexec_hits = set()
                danger_hits = set()
                for vf in vba_files:
                    try:
                        raw = zf.read(vf)
                        for m in VBA_AUTOEXEC_RE.finditer(raw):
                            autoexec_hits.add(m.group(1).decode("ascii", errors="ignore"))
                        for m in VBA_DANGEROUS_RE.finditer(raw):
                            danger_hits.add(m.group(1).decode("ascii", errors="ignore"))
                    except Exception:
                        pass
                if autoexec_hits:
                    ev.append(Evidence(label="Auto-Exec Triggers", value=", ".join(sorted(autoexec_hits))))
                if danger_hits:
                    ev.append(Evidence(label="Dangerous VBA APIs", value=", ".join(sorted(danger_hits))))

                sev = "CRITICAL" if (hidden_in_macro_free or (autoexec_hits and danger_hits)) else "HIGH"
                findings.append(Finding(
                    check_id="OFF-101",
                    engine="Office Document Analysis",
                    title="OOXML Contains VBA Macros (vbaProject.bin)" + (" Inside Macro-Free Extension!" if hidden_in_macro_free else ""),
                    severity=sev,
                    category="Office Macros",
                    description="This OOXML Office document contains an embedded VBA macro project binary.",
                    evidence=ev,
                    recommendation="Inspect macro code before opening in Microsoft Office.",
                ))

            # 2. External Relationships (Remote Template Injection / Follina / Tracking)
            ext_rels = []
            for n in names:
                if n.lower().endswith(".rels"):
                    try:
                        raw = zf.read(n)
                        for m in EXTERNAL_REL_RE.finditer(raw):
                            target = (m.group(1) or m.group(2) or b"").decode("utf-8", errors="ignore")
                            # Distinguish harmless hyperlinks vs template/oleObject/ms-msdt
                            is_high_risk = (
                                "settings.xml.rels" in n.lower()
                                or target.lower().startswith(("ms-msdt:", "mhtml:", "file:", "\\\\"))
                                or target.lower().endswith((".dotm", ".dotx", ".hta", ".exe", ".dll", ".sct"))
                            )
                            ext_rels.append((n, target, is_high_risk))
                    except Exception:
                        pass

            high_risk_rels = [r for r in ext_rels if r[2]]
            if high_risk_rels:
                findings.append(Finding(
                    check_id="OFF-102",
                    engine="Office Document Analysis",
                    title=f"High-Risk External Relationship / Remote Template Injection ({len(high_risk_rels)})",
                    severity="CRITICAL",
                    category="Office Remote Template / Exploit",
                    description=(
                        "The document references an external template, SMB share, or dangerous URI protocol (e.g., ms-msdt / Follina) "
                        "inside its .rels XML file. Opening it can fetch and execute remote malicious payloads automatically."
                    ),
                    evidence=[
                        Evidence(label=rel_file, value=target)
                        for rel_file, target, _ in high_risk_rels[:8]
                    ],
                    recommendation="Block and quarantine immediately; inspect the external target URL.",
                ))
            elif ext_rels:
                findings.append(Finding(
                    check_id="OFF-103",
                    engine="Office Document Analysis",
                    title=f"External Hyperlinks in Document Relationships ({len(ext_rels)})",
                    severity="INFO",
                    category="Office External Links",
                    description="The document contains external hyperlink targets in its .rels files.",
                    evidence=[
                        Evidence(label=rel_file, value=target)
                        for rel_file, target, _ in ext_rels[:8]
                    ],
                ))

            # 3. Embedded Objects & ActiveX
            embedded = [n for n in names if "/embeddings/" in n.lower() or n.lower().startswith("embeddings/")]
            if embedded:
                findings.append(Finding(
                    check_id="OFF-104",
                    engine="Office Document Analysis",
                    title=f"Embedded Files/Objects Inside OOXML ({len(embedded)})",
                    severity="MEDIUM",
                    category="Office Embedded Objects",
                    description="Files are embedded inside the document's embeddings/ folder.",
                    evidence=[Evidence(label="Embedded Entry", value=e) for e in embedded[:10]],
                ))

            activex = [n for n in names if "activex/" in n.lower()]
            if activex:
                findings.append(Finding(
                    check_id="OFF-105",
                    engine="Office Document Analysis",
                    title=f"ActiveX Controls Present ({len(activex)})",
                    severity="HIGH",
                    category="Office ActiveX",
                    description="Embedded ActiveX controls can execute code or exploit COM vulnerabilities.",
                    evidence=[Evidence(label="ActiveX Entry", value=a) for a in activex[:10]],
                ))

            # 4. DDE / DDEAUTO in XML parts
            dde_hits = []
            for n in names:
                if n.lower().endswith(".xml") and ("document.xml" in n.lower() or "sheet" in n.lower()):
                    try:
                        raw = zf.read(n)
                        m = DDE_RE.search(raw)
                        if m:
                            snippet = raw[max(0, m.start() - 20):m.end() + 120].decode("utf-8", errors="ignore")
                            dde_hits.append((n, snippet))
                    except Exception:
                        pass
            if dde_hits:
                findings.append(Finding(
                    check_id="OFF-106",
                    engine="Office Document Analysis",
                    title="Dynamic Data Exchange (DDE / DDEAUTO) Command Detected",
                    severity="CRITICAL",
                    category="Office DDE Execution",
                    description="DDE fields allow Office documents to execute arbitrary OS commands without using macros.",
                    evidence=[Evidence(label=fn, value=snip) for fn, snip in dde_hits[:5]],
                ))

    except Exception as exc:
        findings.append(Finding(
            check_id="OFF-ERR",
            engine="Office Document Analysis",
            title="OOXML Parsing Error",
            severity="MEDIUM",
            category="Office Structure",
            description=f"Failed to inspect OOXML container: {exc}",
            evidence=[Evidence(label="Error", value=str(exc))],
        ))

    if not findings:
        findings.append(Finding(
            check_id="OFF-PASS",
            engine="Office Document Analysis",
            title="Clean OOXML Document (No Macros, DDE, ActiveX, or Malicious External Links)",
            severity="PASS",
            category="Office Analysis",
            description=f"Inspected {meta.get('entry_count', 0)} internal XML/package entries with no security issues.",
        ))

    return EngineResult(
        engine="Office Document Analysis",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"OOXML | {meta.get('entry_count', 0)} parts | {len([f for f in findings if f.severity not in ('PASS', 'INFO')])} alert(s)",
        findings=findings,
        metadata=meta,
    )


def scan_office(data: bytes, filename: str, true_type: str) -> EngineResult:
    _, ext = os.path.splitext(filename.lower())
    if true_type == "ole2":
        return _scan_ole2(data)
    if true_type == "zip" and (ext in OOXML_EXTENSIONS or b"[Content_Types].xml" in data[:4096]):
        return _scan_ooxml(data, ext)
    return EngineResult(
        engine="Office Document Analysis",
        status="skipped",
        duration_ms=0.0,
        summary="Not an Office (OLE2/OOXML) document.",
    )
