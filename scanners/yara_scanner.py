from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional, Tuple

from .models import EngineResult, Evidence, Finding, hex_dump_context

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

DEFAULT_EXTERNALS = {
    "filepath": "",
    "filename": "",
    "extension": "",
    "filetype": "",
    "owner": "",
}

# Simple mtime-based cache so compiling 100+ YARA rules only happens when files change
_YARA_CACHE: Dict[str, Any] = {
    "signature": None,
    "compiled": None,
    "loaded": [],
    "errors": [],
}


def _discover_yara_files(rules_dir: str) -> List[str]:
    files: List[str] = []
    if not os.path.isdir(rules_dir):
        return files
    for root, _, filenames in os.walk(rules_dir):
        for fn in filenames:
            if fn.lower().endswith((".yar", ".yara")):
                files.append(os.path.join(root, fn))
    return sorted(files)


def list_yara_rule_files(rules_dir: str) -> List[Dict[str, Any]]:
    """Return metadata about all .yar/.yara files in rules_dir (including community/)."""
    result = []
    for fp in _discover_yara_files(rules_dir):
        rel = os.path.relpath(fp, rules_dir).replace("\\", "/")
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            rule_names = [
                line.strip().split()[1].split("{")[0].split(":")[0]
                for line in content.splitlines()
                if line.strip().startswith("rule ")
            ]
            result.append({
                "filename": rel,
                "path": fp,
                "is_community": rel.startswith("community/"),
                "rule_count": len(rule_names),
                "rules": rule_names[:50],
                "content": content if len(content) <= 60_000 else content[:60_000] + "\n/* ... truncated in UI preview ... */",
            })
        except Exception as exc:
            result.append({
                "filename": rel,
                "path": fp,
                "error": str(exc),
            })
    return result


def _compile_rules(rules_dir: str) -> Tuple[Optional[Any], List[str], List[str]]:
    """Compile all .yar/.yara files in rules_dir (with mtime caching)."""
    if not YARA_AVAILABLE:
        return None, [], ["yara-python is not installed"]

    files = _discover_yara_files(rules_dir)
    if not files:
        return None, [], []

    sig = tuple((fp, os.path.getmtime(fp)) for fp in files)
    if _YARA_CACHE["signature"] == sig and _YARA_CACHE["compiled"] is not None:
        return _YARA_CACHE["compiled"], _YARA_CACHE["loaded"], _YARA_CACHE["errors"]

    filepaths = {}
    errors = []
    loaded = []
    for fp in files:
        rel = os.path.relpath(fp, rules_dir).replace("\\", "/")
        ns = rel.replace("/", "_").replace(".", "_")
        try:
            yara.compile(filepath=fp, externals=DEFAULT_EXTERNALS)
            filepaths[ns] = fp
            loaded.append(rel)
        except Exception as exc:
            errors.append(f"{rel}: {exc}")

    if not filepaths:
        return None, loaded, errors

    compiled = yara.compile(filepaths=filepaths, externals=DEFAULT_EXTERNALS)
    _YARA_CACHE["signature"] = sig
    _YARA_CACHE["compiled"] = compiled
    _YARA_CACHE["loaded"] = loaded
    _YARA_CACHE["errors"] = errors
    return compiled, loaded, errors


def scan_yara(data: bytes, rules_dir: str, filename: str = "", true_type: str = "") -> EngineResult:
    t0 = time.perf_counter()
    if not YARA_AVAILABLE:
        return EngineResult(
            engine="YARA Rules",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="yara-python is not installed.",
        )

    compiled, loaded_files, compile_errors = _compile_rules(rules_dir)
    if compiled is None:
        return EngineResult(
            engine="YARA Rules",
            status="error" if compile_errors else "skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="; ".join(compile_errors) if compile_errors else "No YARA rule files found.",
            metadata={"loaded_files": loaded_files, "errors": compile_errors},
        )

    _, ext = os.path.splitext(filename.lower())
    externals = {
        "filepath": filename,
        "filename": filename,
        "extension": ext,
        "filetype": true_type,
        "owner": "",
    }

    findings: List[Finding] = []
    matches = compiled.match(data=data, externals=externals, timeout=15)

    for match in matches:
        meta = match.meta or {}
        severity = str(meta.get("severity", "")).upper()
        if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            # Infer from score meta (used by signature-base) or default HIGH
            score_meta = meta.get("score")
            if isinstance(score_meta, int):
                severity = "CRITICAL" if score_meta >= 80 else ("HIGH" if score_meta >= 65 else "MEDIUM")
            else:
                severity = "HIGH"

        description = meta.get("description", f"File matched YARA rule '{match.rule}' in namespace '{match.namespace}'.")
        category = meta.get("category", "YARA Signature")
        recommendation = meta.get("recommendation", "Inspect the exact matched strings and hex offsets below.")

        evidences: List[Evidence] = [
            Evidence(label="Rule Name", value=f"{match.namespace}.{match.rule}"),
        ]
        if match.tags:
            evidences.append(Evidence(label="Tags", value=", ".join(match.tags)))
        if meta.get("author"):
            evidences.append(Evidence(label="Rule Author", value=str(meta["author"])))
        if meta.get("reference"):
            evidences.append(Evidence(label="Reference", value=str(meta["reference"])))

        shown = 0
        for s_match in match.strings:
            ident = getattr(s_match, "identifier", str(s_match))
            instances = getattr(s_match, "instances", [])
            for inst in instances:
                if shown >= 8:
                    break
                offset = getattr(inst, "offset", 0)
                matched_bytes = getattr(inst, "matched_data", b"")
                ascii_repr = "".join(chr(b) if 32 <= b <= 126 else f"\\x{b:02x}" for b in matched_bytes[:80])
                evidences.append(Evidence(
                    label=f"Matched String {ident}",
                    value=ascii_repr,
                    offset=offset,
                    hex_context=hex_dump_context(data, offset, before=16, after=48),
                ))
                shown += 1

        findings.append(Finding(
            check_id=f"YARA-{match.rule}",
            engine="YARA Rules",
            title=f"YARA Match: {match.rule}",
            severity=severity,
            category=category,
            description=description,
            evidence=evidences,
            recommendation=recommendation,
        ))

    if not findings:
        findings.append(Finding(
            check_id="YARA-PASS",
            engine="YARA Rules",
            title=f"No YARA Rule Matches ({len(loaded_files)} rule files checked)",
            severity="PASS",
            category="YARA Signature",
            description=f"Scanned cleanly against {len(loaded_files)} open-source & community YARA rule files.",
            evidence=[Evidence(label="Loaded Rule Files", value=", ".join(loaded_files[:12]))],
        ))

    duration_ms = (time.perf_counter() - t0) * 1000
    return EngineResult(
        engine="YARA Rules",
        status="completed",
        duration_ms=duration_ms,
        summary=f"{len(matches)} rule match(es) across {len(loaded_files)} rule file(s)",
        findings=findings,
        metadata={
            "loaded_files": loaded_files,
            "match_count": len(matches),
            "compile_errors": compile_errors,
        },
    )
