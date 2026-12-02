from __future__ import annotations

import datetime
import time
import uuid
from typing import Any, Dict, List

from .archive_scanner import scan_archive
from .binary_pkg_scanner import scan_binary_packages
from .crypto_key_scanner import scan_crypto_and_keys
from .defender_scanner import find_defender_cli, scan_defender
from .entropy_iocs_scanner import scan_entropy_and_iocs
from .identity_scanner import scan_identity
from .models import EngineResult, Finding, SEVERITY_ORDER
from .office_scanner import scan_office
from .pcap_scanner import scan_pcap
from .pdf_scanner import scan_pdf
from .pe_scanner import scan_pe
from .script_scanner import scan_script
from .yara_scanner import scan_yara


def run_full_scan(
    file_path: str,
    filename: str,
    rules_dir: str,
    enable_defender: bool = False,
) -> Dict[str, Any]:
    """
    Execute all applicable offline Glass-Box scanning engines on a file
    and return a fully transparent, explainable JSON report.
    """
    t0 = time.perf_counter()
    with open(file_path, "rb") as f:
        data = f.read()

    # Step 1: Identity & Magic bytes (needed to route format-specific engines)
    id_res = scan_identity(file_path, filename, data)
    true_type = id_res.metadata.get("true_type", "unknown")

    # Step 2: Run all offline engines
    engine_results: List[EngineResult] = [
        id_res,
        scan_yara(data, rules_dir),
        scan_pe(data, true_type),
        scan_office(data, filename, true_type),
        scan_pdf(data, true_type),
        scan_archive(data, filename, true_type),
        scan_binary_packages(data, filename, true_type),
        scan_script(data, filename, true_type),
        scan_crypto_and_keys(data, filename, true_type),
        scan_pcap(data, true_type),
        scan_entropy_and_iocs(data, true_type),
        scan_defender(file_path, enabled=enable_defender),
    ]

    # Collect & sort all findings (worst severity first)
    all_findings: List[Finding] = []
    for er in engine_results:
        all_findings.extend(er.findings)

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -(f.score_impact or 0), f.engine))

    # Transparent score calculation (every single point is explained!)
    score_breakdown = []
    raw_score = 0
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "PASS": 0}
    for f in all_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        pts = f.score_impact or 0
        if pts > 0:
            raw_score += pts
            score_breakdown.append({
                "check_id": f.check_id,
                "engine": f.engine,
                "title": f.title,
                "severity": f.severity,
                "points": pts,
            })

    risk_score = min(100, raw_score)
    if counts["CRITICAL"] > 0 or risk_score >= 60:
        verdict = "MALICIOUS"
    elif counts["HIGH"] > 0 or risk_score >= 25:
        verdict = "SUSPICIOUS"
    elif counts["MEDIUM"] > 0 or counts["LOW"] > 0:
        verdict = "LOW RISK"
    else:
        verdict = "CLEAN"

    total_ms = round((time.perf_counter() - t0) * 1000, 2)

    # Extract entropy profile for UI chart
    entropy_meta = next((er.metadata for er in engine_results if er.engine == "Entropy & IOCs"), {})
    pe_meta = next((er.metadata for er in engine_results if er.engine == "PE Executable Analysis" and er.status == "completed"), None)
    archive_meta = next((er.metadata for er in engine_results if er.engine == "Archive Deep Inspection" and er.status == "completed"), None)

    return {
        "scan_id": str(uuid.uuid4())[:12],
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "verdict": verdict,
        "risk_score": risk_score,
        "raw_score": raw_score,
        "score_breakdown": score_breakdown,
        "severity_counts": counts,
        "total_duration_ms": total_ms,
        "defender_available": find_defender_cli() is not None,
        "file_info": id_res.metadata,
        "entropy": {
            "overall": entropy_meta.get("overall_entropy", 0.0),
            "profile": entropy_meta.get("entropy_profile", []),
        },
        "pe_info": pe_meta,
        "archive_info": archive_meta,
        "engines": [er.to_dict() for er in engine_results],
        "findings": [f.to_dict() for f in all_findings],
    }
