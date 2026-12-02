from __future__ import annotations

import glob
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from .models import EngineResult, Evidence, Finding, hex_dump_context

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False


def list_yara_rule_files(rules_dir: str) -> List[Dict[str, Any]]:
    """Return metadata about all .yar/.yara files in rules_dir for full transparency."""
    result = []
    if not os.path.isdir(rules_dir):
        return result
    patterns = [os.path.join(rules_dir, "*.yar"), os.path.join(rules_dir, "*.yara")]
    files = sorted({p for pat in patterns for p in glob.glob(pat)})
    for fp in files:
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            rule_names = [
                line.strip().split()[1].split("{")[0].split(":")[0]
                for line in content.splitlines()
                if line.strip().startswith("rule ")
            ]
            result.append({
                "filename": os.path.basename(fp),
                "path": fp,
                "rule_count": len(rule_names),
                "rules": rule_names,
                "content": content,
            })
        except Exception as exc:
            result.append({
                "filename": os.path.basename(fp),
                "path": fp,
                "error": str(exc),
            })
    return result


def _compile_rules(rules_dir: str) -> Tuple[Optional[Any], List[str], List[str]]:
    """Compile all .yar/.yara files in rules_dir."""
    if not YARA_AVAILABLE:
        return None, [], ["yara-python is not installed"]
    if not os.path.isdir(rules_dir):
        return None, [], [f"Rules directory not found: {rules_dir}"]

    patterns = [os.path.join(rules_dir, "*.yar"), os.path.join(rules_dir, "*.yara")]
    files = sorted({p for pat in patterns for p in glob.glob(pat)})
    if not files:
        return None, [], []

    filepaths = {}
    errors = []
    loaded = []
    for fp in files:
        ns = os.path.splitext(os.path.basename(fp))[0]
        try:
            # Validate individually so one broken user rule doesn't break all rules
            yara.compile(filepath=fp)
            filepaths[ns] = fp
            loaded.append(os.path.basename(fp))
        except Exception as exc:
            errors.append(f"{os.path.basename(fp)}: {exc}")

    if not filepaths:
        return None, loaded, errors

    compiled = yara.compile(filepaths=filepaths)
    return compiled, loaded, errors


def scan_yara(data: bytes, rules_dir: str) -> EngineResult:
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

    findings: List[Finding] = []
    matches = compiled.match(data=data, timeout=15)

    for match in matches:
        meta = match.meta or {}
        severity = str(meta.get("severity", "HIGH")).upper()
        if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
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

        # Extract exact string matches with byte offsets and hex context (yara-python 4.3+ API)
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
            description=f"Scanned cleanly against {len(loaded_files)} open-source YARA rule files: {', '.join(loaded_files)}.",
            evidence=[Evidence(label="Loaded Rule Files", value=", ".join(loaded_files))],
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
