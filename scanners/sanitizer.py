from __future__ import annotations

import hashlib
import io
import os
import random
import re
import string
import zipfile
from typing import Any, Dict, List, Set, Tuple

from .archive_scanner import DANGEROUS_INNER_EXTS, ODF_EXTENSIONS, OOXML_EXTENSIONS

BIDI_CHARS = "\u202e\u202d\u202b\u202a\u2066\u2067\u200f\u200e"


def _clean_filename(filename: str, strip_macro_ext: bool = False) -> str:
    clean = "".join(c for c in filename if c not in BIDI_CHARS)
    base, ext = os.path.splitext(clean)
    if strip_macro_ext and ext.lower() in (".docm", ".xlsm", ".pptm"):
        ext = ext[:-1] + "x"
    return f"{base}_clean{ext}"


def _neutralize_pdf_token(buf: bytearray, pattern: bytes, replacement_word: bytes) -> int:
    """Replace matched PDF keyword with same-length harmless token so xref byte offsets stay valid."""
    count = 0
    for m in re.finditer(pattern, bytes(buf)):
        length = m.end() - m.start()
        if len(replacement_word) <= length:
            repl = replacement_word + b" " * (length - len(replacement_word))
        else:
            repl = replacement_word[:length]
        buf[m.start():m.end()] = repl
        count += 1
    return count


def _sanitize_ooxml(data: bytes, selected_ids: Set[str], actions: List[str]) -> Tuple[bytes, bool]:
    """Surgically strip macros, external rels, embeddings, ActiveX, and DDE from OOXML."""
    out_buf = io.BytesIO()
    removed_macros = False
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin, zipfile.ZipFile(out_buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            name = item.filename
            low = name.lower()

            if "OFF-101" in selected_ids and (low.endswith("vbaproject.bin") or "vbadata.xml" in low):
                actions.append(f"Removed VBA macro binary: {name}")
                removed_macros = True
                continue
            if "OFF-104" in selected_ids and ("/embeddings/" in low or low.startswith("embeddings/")):
                actions.append(f"Removed embedded object: {name}")
                continue
            if "OFF-105" in selected_ids and "activex/" in low:
                actions.append(f"Removed ActiveX control: {name}")
                continue

            raw = zin.read(item.filename)

            if ("OFF-102" in selected_ids or "OFF-103" in selected_ids) and low.endswith(".rels"):
                new_raw, n = re.subn(
                    rb'<Relationship\b[^>]*TargetMode\s*=\s*["\']External["\'][^>]*/>',
                    b"",
                    raw,
                    flags=re.IGNORECASE,
                )
                if n:
                    actions.append(f"Removed {n} external relationship(s) from {name}")
                    raw = new_raw

            if "OFF-106" in selected_ids and low.endswith(".xml"):
                new_raw, n = re.subn(rb"(?i)DDEAUTO|(?<=<w:instrText[^>]{0,60}>)\s*DDE\s+[^<]+", b"DISABLED_DDE", raw)
                if n:
                    actions.append(f"Neutralized {n} DDE field(s) in {name}")
                    raw = new_raw

            if removed_macros and low == "[content_types].xml":
                raw = raw.replace(b"macroEnabled", b"document")

            zout.writestr(item, raw)

    return out_buf.getvalue(), removed_macros


def _sanitize_zip_archive(
    data: bytes,
    selected_ids: Set[str],
    selected_findings: List[Dict[str, Any]],
    actions: List[str],
) -> bytes:
    """Rebuild ZIP archive in memory removing traversal entries, dangerous inner files, or flagged inner paths."""
    flagged_inner_entries: Set[str] = set()
    for f in selected_findings:
        sp = f.get("source_path") or ""
        if " -> " in sp:
            # First hop inside root archive
            parts = sp.split(" -> ")
            if len(parts) >= 2:
                flagged_inner_entries.add(parts[1])

    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin, zipfile.ZipFile(out_buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            name = item.filename
            norm = name.replace("\\", "/")
            _, iext = os.path.splitext(name.lower())

            if name in flagged_inner_entries:
                actions.append(f"Removed malicious inner archive entry: {name}")
                continue
            if "ARC-001" in selected_ids and (norm.startswith("/") or ".." in norm.split("/") or (len(norm) >= 2 and norm[1] == ":")):
                actions.append(f"Removed Zip-Slip traversal entry: {name}")
                continue
            if "ARC-004" in selected_ids and iext in DANGEROUS_INNER_EXTS:
                actions.append(f"Removed dangerous inner executable/script: {name}")
                continue
            if "ARC-NUGET-001" in selected_ids and name.lower().endswith(".ps1"):
                actions.append(f"Removed NuGet PowerShell script: {name}")
                continue
            if "ARC-ODF-001" in selected_ids and (name.lower().startswith("basic/") or "scripts/" in name.lower()):
                actions.append(f"Removed OpenDocument macro/script: {name}")
                continue

            try:
                raw = zin.read(item.filename)
                zout.writestr(item, raw)
            except Exception:
                # Skip unreadable encrypted entry if ARC-003 selected
                if "ARC-003" in selected_ids:
                    actions.append(f"Removed encrypted archive entry: {name}")
                else:
                    raise

    return out_buf.getvalue()


def _sanitize_text_or_script(
    data: bytes,
    filename: str,
    selected_ids: Set[str],
    selected_findings: List[Dict[str, Any]],
    actions: List[str],
) -> bytes:
    """Surgically clean scripts, HTML, SVG, XML/POM, YAML, JSON, and exposed keys/secrets."""
    is_utf16 = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    text = data.decode("utf-16" if is_utf16 else "utf-8", errors="replace")
    _, ext = os.path.splitext(filename.lower())

    # 1. SVG / HTML script & event handler stripping
    if "SCR-WEB-001" in selected_ids:
        text, n1 = re.subn(r"(?is)<script\b[^>]*>.*?</script>", "<!-- [OpenScan: script removed] -->", text)
        text, n2 = re.subn(r"(?i)\s+on(?:load|error|mouseover|click|focus)\s*=\s*(['\"]).*?\1", "", text)
        text, n3 = re.subn(r"(?i)javascript\s*:", "disabled-js:", text)
        if n1 or n2 or n3:
            actions.append(f"Stripped {n1} <script> block(s), {n2} event handler(s), {n3} javascript: URI(s)")

    # 2. XML / POM XXE & Maven exec plugin stripping
    if "SCR-XML-001" in selected_ids:
        text, n1 = re.subn(r"(?is)<!ENTITY\b[^>]*SYSTEM[^>]*>", "<!-- [OpenScan: XXE removed] -->", text)
        text, n2 = re.subn(r"(?is)<plugin>\s*(?:(?!</plugin>).)*(?:exec-maven-plugin|maven-antrun-plugin|gmavenplus-plugin).*?</plugin>", "<!-- [OpenScan: build exec plugin removed] -->", text)
        if n1 or n2:
            actions.append(f"Removed {n1} XXE entity(ies) and {n2} Maven exec plugin(s)")

    # 3. YAML unsafe RCE deserialization tags
    if "SCR-YAML-001" in selected_ids:
        text, n = re.subn(r"!!(?:python/object(?:/apply|/new)?|javax\.script\.ScriptEngineManager|java\.lang\.Runtime)[^\r\n]*", '"[OpenScan: unsafe YAML tag removed]"', text)
        if n:
            actions.append(f"Neutralized {n} unsafe YAML RCE tag(s)")

    # 4. Private keys & hardcoded secrets redaction
    if "KEY-001" in selected_ids:
        text, n = re.subn(
            r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----.*?-----END (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----",
            "[OpenScan: PRIVATE KEY REDACTED]",
            text,
            flags=re.DOTALL,
        )
        if n:
            actions.append(f"Redacted {n} exposed Private Key block(s)")

    if "KEY-002" in selected_ids:
        text, n = re.subn(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]", text)
        if n:
            actions.append(f"Redacted {n} hardcoded AWS Access Key(s)")

    if "KEY-003" in selected_ids:
        text, n = re.subn(
            r"(?i)((?:api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[:=]\s*['\"])[A-Za-z0-9_\-/+=]{16,}(['\"])",
            r"\1[REDACTED_SECRET]\2",
            text,
        )
        if n:
            actions.append(f"Redacted {n} hardcoded secret/password assignment(s)")

    # 5. Line-based removal/commenting for any script findings that reported exact line numbers
    comment_prefix = "REM " if ext in (".bat", ".cmd") else ("// " if ext in (".js", ".ts", ".cs", ".java", ".css") else "# ")
    lines = text.splitlines(keepends=True)
    lines_to_neutralize: Set[int] = set()

    for f in selected_findings:
        cid = f.get("check_id", "")
        if cid in ("SCR-WEB-001", "SCR-XML-001", "SCR-YAML-001", "KEY-001", "KEY-002", "KEY-003"):
            continue
        if cid == "SCR-OBF":
            # Strip obfuscation escape chars (^ or `) on every line containing them
            obf_char = "^" if ext in (".bat", ".cmd") else "`"
            cleaned_lines = 0
            for i in range(len(lines)):
                if obf_char in lines[i]:
                    lines[i] = lines[i].replace(obf_char, "")
                    cleaned_lines += 1
            if cleaned_lines:
                actions.append(f"Stripped '{obf_char}' obfuscation escape characters across {cleaned_lines} line(s)")
            continue

        for ev in f.get("evidence", []):
            ln = ev.get("line")
            if isinstance(ln, int) and 1 <= ln <= len(lines):
                lines_to_neutralize.add(ln)

    if lines_to_neutralize:
        for ln in sorted(lines_to_neutralize):
            orig = lines[ln - 1]
            eol = "\r\n" if orig.endswith("\r\n") else ("\n" if orig.endswith("\n") else "")
            if ext == ".json":
                lines[ln - 1] = ""
            else:
                lines[ln - 1] = f"{comment_prefix}[OpenScan REMOVED line {ln}]{eol}"
        actions.append(f"Removed/disabled {len(lines_to_neutralize)} suspicious line(s): {', '.join(str(x) for x in sorted(lines_to_neutralize))}")

    text = "".join(lines)
    return text.encode("utf-16" if is_utf16 else "utf-8")


def sanitize_file(
    data: bytes,
    filename: str,
    report: Dict[str, Any],
    selected_check_ids: List[str],
) -> Tuple[bytes, str, List[str]]:
    """
    Universal, 100% offline, in-memory Glass-Box CDR sanitizer.
    Removes or neutralizes ONLY the findings chosen by the user and returns:
      (sanitized_bytes, suggested_clean_filename, list_of_actions_taken)
    """
    selected_set = set(selected_check_ids)
    all_findings = report.get("findings", [])
    selected_findings = [f for f in all_findings if f.get("check_id") in selected_set]
    true_type = (report.get("file_info") or {}).get("true_type", "unknown")
    _, ext = os.path.splitext(filename.lower())

    actions: List[str] = []
    out = data
    strip_macro_ext = False

    # 1. Polyglot / Appended EOF payload truncation
    if "ID-005" in selected_set and true_type in ("jpeg", "png", "pdf"):
        markers = {"jpeg": b"\xff\xd9", "png": b"IEND\xaeB`\x82", "pdf": b"%%EOF"}
        m = markers.get(true_type)
        if m:
            pos = out.rfind(m)
            if pos != -1:
                cut = pos + len(m)
                removed = len(out) - cut
                out = out[:cut]
                actions.append(f"Truncated {removed:,} trailing polyglot bytes after {true_type.upper()} EOF marker")

    # 2. OOXML Office sanitization
    if true_type == "zip" and (ext in OOXML_EXTENSIONS or b"[Content_Types].xml" in out[:4096]):
        if selected_set.intersection({"OFF-101", "OFF-102", "OFF-103", "OFF-104", "OFF-105", "OFF-106"}):
            out, strip_macro_ext = _sanitize_ooxml(out, selected_set, actions)

    # 3. ZIP Archive / Package sanitization (including removing malicious recursive inner files)
    elif true_type == "zip":
        has_inner = any(f.get("source_path") for f in selected_findings)
        if has_inner or selected_set.intersection({"ARC-001", "ARC-003", "ARC-004", "ARC-NUGET-001", "ARC-ODF-001"}):
            out = _sanitize_zip_archive(out, selected_set, selected_findings, actions)

    # 4. PDF structural neutralization (same-length safe replacement preserves PDF readability!)
    elif true_type == "pdf":
        buf = bytearray(out)
        pdf_map = {
            "PDF-001": (rb"/JavaScript\b|/JS\b", b"/NoJS"),
            "PDF-002": (rb"/Launch\b", b"/NoLnch"),
            "PDF-003": (rb"/OpenAction\b|/AA\b", b"/NoAct"),
            "PDF-004": (rb"/EmbeddedFile\b", b"/NoEmbedFile"),
            "PDF-005": (rb"/RichMedia\b", b"/NoMedia"),
            "PDF-006": (rb"/XFA\b", b"/NoX"),
            "PDF-OBF": (rb"/[A-Za-z0-9]*#[0-9A-Fa-f]{2}[A-Za-z0-9#]*", b"/NoObf"),
        }
        for cid, (pat, repl) in pdf_map.items():
            if cid in selected_set:
                n = _neutralize_pdf_token(buf, pat, repl)
                if n:
                    actions.append(f"Neutralized {n} PDF token(s) for {cid} (in-place safe padding)")
        out = bytes(buf)

    # 5. Text / Script / SVG / HTML / XML / POM / YAML / JSON / Keys
    elif true_type in ("text", "html", "xml", "svg", "jsp", "json", "shebang_script", "pem_key", "pem_cert") or ext in (
        ".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".cs", ".jsp", ".html", ".htm", ".svg",
        ".xml", ".pom", ".yaml", ".yml", ".json", ".css", ".txt", ".key", ".pem", ".md",
    ):
        out = _sanitize_text_or_script(out, filename, selected_set, selected_findings, actions)

    # 6. Universal fallback: neutralize exact byte offsets for ANY remaining selected findings (YARA, IOCs, PCAP, CHM, binaries)
    buf = bytearray(out)
    generic_count = 0
    for f in selected_findings:
        cid = f.get("check_id", "")
        if cid.startswith(("YARA-", "IOC-", "PCAP-", "CHM-")) or not actions:
            for ev in f.get("evidence", []):
                off = ev.get("offset")
                val = ev.get("value") or ""
                if isinstance(off, int) and 0 <= off < len(buf):
                    # Determine safe span length
                    span = min(len(val), 64, len(buf) - off)
                    if span >= 3:
                        pad = b"*" * span if true_type in ("text", "html", "xml", "svg", "json", "pcap") else b"\x00" * span
                        buf[off:off + span] = pad
                        generic_count += 1
    if generic_count:
        out = bytes(buf)
        actions.append(f"Neutralized {generic_count} exact matched byte span(s) at reported offsets")

    # 7. Filename spoofing cleanup
    clean_name = _clean_filename(filename, strip_macro_ext=strip_macro_ext)
    if "ID-001" in selected_set:
        actions.append(f"Stripped Unicode BiDi/RLO spoofing characters from filename -> {clean_name}")
    if not actions:
        actions.append("Saved sanitized copy with cleaned filename (no mutable payload bytes matched selected rules)")

    return out, clean_name, actions


def vary_hash_safely(data: bytes, filename: str, true_type: str) -> Tuple[bytes, str, str, str, str]:
    """
    Create a format-valid copy of a file with a single harmless random character/comment
    in a structurally appropriate location so its SHA256 changes cleanly (for testing whether
    a detection is hash-based vs. content-based without introducing structural anomalies).

    Returns: (new_bytes, suggested_filename, old_sha256, new_sha256, action_description)
    """
    old_sha = hashlib.sha256(data).hexdigest()
    ch = random.choice(string.ascii_lowercase + string.digits)
    base, ext = os.path.splitext(filename)
    low_ext = ext.lower()
    out_name = f"{base}_newhash{ext}"

    # 1. ZIP / OOXML / ODF / JAR / APK / WHL / NUPKG: set 1-byte valid ZIP EOCD archive comment
    if true_type == "zip":
        try:
            buf = io.BytesIO(data)
            with zipfile.ZipFile(buf, "a") as zf:
                zf.comment = (zf.comment or b"") + ch.encode("ascii")
            new_data = buf.getvalue()
            return new_data, out_name, old_sha, hashlib.sha256(new_data).hexdigest(), f"Added 1-byte valid ZIP archive comment ('{ch}')"
        except Exception:
            pass

    # 2. PDF: insert valid PDF comment '%<ch>\n' right before %%EOF (preserves valid PDF & avoids trailing-EOF polyglot alert)
    if true_type == "pdf":
        eof_pos = data.rfind(b"%%EOF")
        if eof_pos != -1:
            new_data = data[:eof_pos] + f"%{ch}\n".encode("ascii") + data[eof_pos:]
            return new_data, out_name, old_sha, hashlib.sha256(new_data).hexdigest(), f"Inserted 1-char valid PDF comment ('%{ch}') before %%EOF"

    # 3. JSON: trailing space after root JSON object/array (100% RFC 8259 valid)
    if true_type == "json" or low_ext == ".json":
        new_data = data + b" "
        if hashlib.sha256(new_data).hexdigest() == old_sha:
            new_data = data + b"\n"
        return new_data, out_name, old_sha, hashlib.sha256(new_data).hexdigest(), "Appended harmless trailing whitespace (valid JSON)"

    # 4. XML / HTML / SVG / POM: valid XML comment at end
    if true_type in ("xml", "html", "svg") or low_ext in (".xml", ".html", ".htm", ".svg", ".pom"):
        new_data = data + f"\n<!-- {ch} -->".encode("utf-8")
        return new_data, out_name, old_sha, hashlib.sha256(new_data).hexdigest(), f"Appended valid XML/HTML comment ('<!-- {ch} -->')"

    # 5. Scripts / Source / Plain Text / YAML / CSS / MD
    if true_type in ("text", "shebang_script", "jsp") or low_ext in (
        ".txt", ".md", ".ps1", ".bat", ".cmd", ".py", ".js", ".ts", ".cs", ".java", ".sh", ".yaml", ".yml", ".css", ".ini", ".cfg", ".log",
    ):
        is_u16 = data.startswith((b"\xff\xfe", b"\xfe\xff"))
        if low_ext in (".bat", ".cmd"):
            suffix = f"\r\nREM {ch}\r\n"
        elif low_ext in (".js", ".ts", ".cs", ".java"):
            suffix = f"\n// {ch}\n"
        elif low_ext == ".css":
            suffix = f"\n/* {ch} */\n"
        elif low_ext in (".ps1", ".py", ".sh", ".yaml", ".yml"):
            suffix = f"\n# {ch}\n"
        else:
            suffix = f"\n{ch}\n"
        new_data = data + suffix.encode("utf-16le" if is_u16 else "utf-8")
        return new_data, out_name, old_sha, hashlib.sha256(new_data).hexdigest(), f"Appended harmless 1-char comment/character ('{ch}') at end of file"

    # 6. Binary fallback (1 trailing null/char byte; note for PE that modifying any byte invalidates Authenticode signature)
    new_data = data + ch.encode("ascii")
    note = f"Appended 1 benign byte ('{ch}') at EOF"
    if true_type == "pe":
        note += " (Note: modifying any byte of a signed PE invalidates its Authenticode signature)"
    return new_data, out_name, old_sha, hashlib.sha256(new_data).hexdigest(), note
