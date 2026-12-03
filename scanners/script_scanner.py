from __future__ import annotations

import os
import re
import time
from typing import List, Tuple

from .models import EngineResult, Evidence, Finding

SCRIPT_EXTENSIONS = {
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".mjs", ".cjs", ".ts",
    ".wsf", ".hta", ".py", ".sh", ".bash", ".php", ".jsp", ".jspx", ".cs", ".java",
    ".html", ".htm", ".svg", ".xml", ".pom", ".yaml", ".yml", ".json", ".css", ".md", ".txt", ".reg",
}

# (check_id, regex, title, severity, category, description, allowed_exts_or_None)
SCRIPT_RULES: List[Tuple[str, str, str, str, str, str]] = [
    (
        "SCR-001",
        r"(?i)(?:-(?:e|en|enc|enco|encod|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|FromBase64String\s*\()",
        "PowerShell / Script Encoded Command (Base64)",
        "HIGH",
        "Script Obfuscation",
        "Script uses Base64-encoded commands or FromBase64String() to conceal its true payload.",
    ),
    (
        "SCR-002",
        r"(?i)\b(?:Invoke-Expression|IEX)\b|\b(?:iex|eval)\s*\(",
        "Dynamic Code Execution (Invoke-Expression / IEX / eval)",
        "HIGH",
        "Dynamic Execution",
        "Dynamically executes strings as code at runtime — a hallmark of fileless malware and download-cradles.",
    ),
    (
        "SCR-003",
        r"(?i)(?:DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|Net\.WebClient|XMLHTTP|ADODB\.Stream|URLDownloadToFile)",
        "Remote Payload Download Cradle",
        "HIGH",
        "Downloader / Dropper",
        "Script contains network download primitives commonly used to fetch second-stage payloads from remote servers.",
    ),
    (
        "SCR-004",
        r"(?i)(?:AmsiUtils|amsiInitFailed|Set-MpPreference\s+.*DisableRealtimeMonitoring|Add-MpPreference\s+.*ExclusionPath)",
        "Defense Evasion / AMSI or Defender Tampering",
        "CRITICAL",
        "Defense Evasion",
        "Script attempts to bypass AMSI (Antimalware Scan Interface) or disable/exclude Windows Defender.",
    ),
    (
        "SCR-005",
        r"(?i)(?:-(?:w|win|windowstyle)\s+(?:hidden|h)|-ExecutionPolicy\s+Bypass|-ep\s+bypass|-nop\b|-NoProfile)",
        "Hidden Window / ExecutionPolicy Bypass Flags",
        "MEDIUM",
        "Execution Evasion",
        "Uses PowerShell flags to hide the console window or bypass local script execution policies.",
    ),
    (
        "SCR-006",
        r"(?i)(?:WScript\.Shell|ActiveXObject|Scripting\.FileSystemObject|Shell\.Application|mshta(?:\.exe)?)",
        "Windows Script Host / COM Object Execution",
        "HIGH",
        "Script Execution",
        "Invokes Windows Script Host (WSH) or ActiveX/COM objects capable of spawning arbitrary processes and modifying files.",
    ),
    (
        "SCR-007",
        r"(?i)(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit(?:\.exe)?\s+/set\s+\{default\}\s+recoveryenabled\s+no)",
        "Ransomware Behavior: Shadow Copy / Backup Deletion",
        "CRITICAL",
        "Ransomware Indicator",
        "Attempts to delete Windows Volume Shadow Copies or disable recovery mode — a classic ransomware pre-encryption step.",
    ),
    (
        "SCR-008",
        r"(?i)(?:/dev/tcp/\d|nc\s+.*-e\s+/bin/|bash\s+-i\s+>&|New-Object\s+System\.Net\.Sockets\.TCPClient|curl\s+[^|\n]+\|\s*(?:ba)?sh|wget\s+[^|\n]+\|\s*(?:ba)?sh)",
        "Reverse Shell or Pipe-to-Shell Execution",
        "CRITICAL",
        "Reverse Shell / C2",
        "Contains patterns for spawning an interactive reverse shell or piping remote content directly into a shell interpreter.",
    ),
    (
        "SCR-009",
        r"(?i)(?:certutil(?:\.exe)?\s+.*(?:-urlcache|-decode)|bitsadmin(?:\.exe)?\s+/transfer)",
        "LOLBin File Download / Decode (certutil / bitsadmin)",
        "HIGH",
        "LOLBin Abuse",
        "Abuses built-in Windows utilities (certutil/bitsadmin) to download or decode hidden payloads.",
    ),
    (
        "SCR-010",
        r"(?i)(?:String\.fromCharCode\s*\((?:\s*\d+\s*,){5,}|(?:\[char\]\s*\d+\s*\+?){4,})",
        "Character-Code String Obfuscation",
        "MEDIUM",
        "Script Obfuscation",
        "Reconstructs hidden strings from numeric character codes (fromCharCode / [char]) to evade keyword detection.",
    ),
    # Python (.py)
    (
        "SCR-PY-001",
        r"(?:os\.system\s*\(|subprocess\.(?:Popen|call|run|check_output)\s*\(|__import__\s*\(\s*['\"](?:os|subprocess|socket)['\"]|pickle\.loads\s*\(|marshal\.loads\s*\()",
        "Python OS Command / Dynamic Execution / Unsafe Deserialization",
        "HIGH",
        "Python Security",
        "Python source invokes OS shell commands, dynamic imports, or unsafe pickle/marshal deserialization.",
    ),
    # C# (.cs)
    (
        "SCR-CS-001",
        r"(?:DllImport\s*\(\s*\"(?:kernel32|ntdll|advapi32|user32)(?:\.dll)?\"|Assembly\.Load\s*\(|Process\.Start\s*\(|VirtualAlloc\b|Marshal\.Copy\s*\()",
        "C# P/Invoke / Reflective Assembly Loading / Process Execution",
        "HIGH",
        "C# / .NET Security",
        "C# code uses native Win32 P/Invoke (kernel32/ntdll), reflective Assembly.Load, or direct Process.Start — common in .NET loaders and shellcode runners.",
    ),
    # JSP (.jsp)
    (
        "SCR-JSP-001",
        r"(?:Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(|request\.getParameter\s*\(.*(?:cmd|exec|sh|command))",
        "JSP Webshell / Server-Side Command Execution",
        "CRITICAL",
        "JSP Webshell",
        "JavaServer Pages (JSP) file executes OS commands via Runtime.exec or ProcessBuilder — classic JSP webshell indicator.",
    ),
    # SVG / HTML XSS & HTML Smuggling
    (
        "SCR-WEB-001",
        r"(?i)(?:<script[\s>]|on(?:load|error|mouseover|click|focus)\s*=\s*['\"]|javascript:\s*[a-zA-Z0-9_(]|data:text/html;base64,)",
        "Embedded Script / XSS / Event Handler in HTML or SVG",
        "HIGH",
        "Web / SVG Active Content",
        "Contains embedded <script> tags, inline JS event handlers (onload/onerror), or javascript:/data: URIs. SVG images with scripts are widely used for XSS and phishing.",
    ),
    (
        "SCR-WEB-002",
        r"(?i)(?:URL\.createObjectURL\s*\(\s*new\s+Blob|msSaveOrOpenBlob|window\.atob\s*\(.*Uint8Array)",
        "HTML Smuggling Pattern Detected",
        "HIGH",
        "HTML Smuggling",
        "Reconstructs a binary payload in browser memory via Base64/Blob + createObjectURL to bypass network security gateways.",
    ),
    # XML / Maven POM (.xml, .pom)
    (
        "SCR-XML-001",
        r"(?i)(?:<!ENTITY\s+\S+\s+SYSTEM\s+['\"]|exec-maven-plugin|maven-antrun-plugin|gmavenplus-plugin)",
        "XML XXE Entity or Maven Build Command Execution Plugin",
        "HIGH",
        "XML / Build Supply Chain",
        "Contains an External XML Entity (XXE) declaration or a Maven plugin capable of executing arbitrary OS commands during build (pom.xml).",
    ),
    # YAML (.yaml, .yml)
    (
        "SCR-YAML-001",
        r"(?:!!python/object(?:/apply|/new)?|!!javax\.script\.ScriptEngineManager|!!java\.lang\.Runtime)",
        "YAML Unsafe Deserialization / RCE Tag",
        "CRITICAL",
        "YAML Deserialization RCE",
        "YAML contains explicit object instantiation tags that trigger Remote Code Execution in unsafe YAML loaders.",
    ),
    # JSON (package.json lifecycle hooks)
    (
        "SCR-JSON-001",
        r'(?i)"(?:preinstall|postinstall|preuninstall|prepare)"\s*:\s*"[^"]*(?:curl|wget|powershell|cmd|bash|sh\s+-c|node\s+-e|python)',
        "Suspicious Package Lifecycle Script Hook in JSON",
        "HIGH",
        "Supply Chain Hook",
        "JSON manifest defines an automatic install hook (preinstall/postinstall) that invokes a shell or downloader.",
    ),
    # CSS exfiltration / legacy expression
    (
        "SCR-CSS-001",
        r"(?i)(?:expression\s*\(|behavior\s*:\s*url\(|@import\s+url\(\s*['\"]?https?://)",
        "Suspicious CSS External Import or Legacy Script Expression",
        "MEDIUM",
        "CSS Security",
        "CSS references external remote @import stylesheets or legacy IE script expressions.",
    ),
]


def _build_code_context(lines: List[str], target_idx_1based: int, highlight: str = "", radius: int = 2) -> List[dict]:
    """Build a 5-line code window (target +/- radius) with line numbers and highlight token."""
    start = max(1, target_idx_1based - radius)
    end = min(len(lines), target_idx_1based + radius)
    ctx = []
    for ln in range(start, end + 1):
        raw = lines[ln - 1]
        if len(raw) > 260:
            raw = raw[:257] + "..."
        ctx.append({
            "line": ln,
            "text": raw,
            "is_match": ln == target_idx_1based,
            "highlight": highlight if ln == target_idx_1based else "",
        })
    return ctx


def scan_script(data: bytes, filename: str, true_type: str) -> EngineResult:
    t0 = time.perf_counter()
    _, ext = os.path.splitext(filename.lower())

    is_text_like = true_type in ("text", "html", "xml", "svg", "jsp", "json", "shebang_script") or ext in SCRIPT_EXTENSIONS
    if not is_text_like or not data:
        return EngineResult(
            engine="Script & Source Analysis",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="Not a text, web, config, or script file.",
        )

    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    else:
        text = data.decode("utf-8", errors="replace")

    lines = text.splitlines()
    findings: List[Finding] = []

    for check_id, pattern, title, severity, category, desc in SCRIPT_RULES:
        if check_id == "SCR-WEB-001" and ext not in (".html", ".htm", ".svg", ".xml", ".hta", ".jsp", ".md", ".txt", ""):
            continue
        if check_id == "SCR-CSS-001" and ext not in (".css", ".scss", ".html", ".htm", ".svg"):
            continue
        if check_id == "SCR-JSON-001" and ext not in (".json",):
            continue

        rx = re.compile(pattern)
        hit_evidences: List[Evidence] = []
        for idx, line in enumerate(lines, start=1):
            m = rx.search(line)
            if m:
                matched_tok = m.group(0)
                preview = line.strip()
                if len(preview) > 220:
                    start = max(0, m.start() - 40)
                    preview = "..." + line[start:start + 200].strip() + "..."
                hit_evidences.append(Evidence(
                    label=f"Line {idx} (matched: {matched_tok[:50]})",
                    value=preview,
                    line=idx,
                    code_context=_build_code_context(lines, idx, highlight=matched_tok[:80], radius=2),
                ))
                if len(hit_evidences) >= 6:
                    break
        if hit_evidences:
            findings.append(Finding(
                check_id=check_id,
                engine="Script & Source Analysis",
                title=title,
                severity=severity,
                category=category,
                description=desc,
                evidence=hit_evidences,
                recommendation="Review the exact matched lines before executing or deploying this file.",
            ))

    # Obfuscation heuristic: excessive caret (^) or backtick (`) escaping in Batch/PS
    caret_count = text.count("^")
    backtick_count = text.count("`")
    if (ext in (".bat", ".cmd") and caret_count > 30) or (ext in (".ps1", ".psm1") and backtick_count > 25):
        obf_char = "^" if ext in (".bat", ".cmd") else "`"
        obf_name = "Caret (^)" if obf_char == "^" else "Backtick (`)"
        # Find top 3 lines with the most escape characters so user sees EXACTLY where they are!
        scored_lines = sorted(
            [(i, ln.count(obf_char), ln) for i, ln in enumerate(lines, start=1) if ln.count(obf_char) > 0],
            key=lambda x: -x[1],
        )[:3]
        obf_evidences = [
            Evidence(label=f"Total {obf_name} count", value=f"{caret_count if obf_char == '^' else backtick_count} occurrences across {len(lines)} lines"),
        ]
        for ln_no, cnt, ln_txt in scored_lines:
            obf_evidences.append(Evidence(
                label=f"Line {ln_no} ({cnt}x '{obf_char}' escape chars)",
                value=ln_txt.strip()[:220],
                line=ln_no,
                code_context=_build_code_context(lines, ln_no, highlight=obf_char, radius=2),
            ))
        findings.append(Finding(
            check_id="SCR-OBF",
            engine="Script & Source Analysis",
            title="Heavy Escape-Character Obfuscation Detected",
            severity="HIGH",
            category="Script Obfuscation",
            description="Excessive use of caret (^) or backtick (`) escape characters is a classic technique to break keyword signatures in Batch/PowerShell.",
            evidence=obf_evidences,
            recommendation="Inspect the highlighted lines below after removing escape characters to see the true command.",
        ))

    if not findings:
        findings.append(Finding(
            check_id="SCR-PASS",
            engine="Script & Source Analysis",
            title=f"No Malicious Script/Source Patterns Detected ({len(lines)} lines scanned)",
            severity="PASS",
            category="Script Analysis",
            description="Scanned all lines for encoded commands, download cradles, webshells, XXE, unsafe YAML/Python/C# execution, XSS/SVG scripts, and obfuscation.",
        ))

    duration_ms = (time.perf_counter() - t0) * 1000
    return EngineResult(
        engine="Script & Source Analysis",
        status="completed",
        duration_ms=duration_ms,
        summary=f"{len(lines)} lines scanned | {len([f for f in findings if f.severity != 'PASS'])} pattern(s) matched",
        findings=findings,
        metadata={"line_count": len(lines)},
    )
