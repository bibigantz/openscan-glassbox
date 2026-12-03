from __future__ import annotations

import datetime
import io
import os
import subprocess
import tarfile
import tempfile
import time
import uuid
import zipfile
from typing import Any, Callable, Dict, List, Optional, Tuple

from .archive_scanner import OOXML_EXTENSIONS, scan_archive
from .binary_pkg_scanner import scan_binary_packages
from .crypto_key_scanner import scan_crypto_and_keys
from .defender_scanner import find_defender_cli, scan_defender
from .entropy_iocs_scanner import scan_entropy_and_iocs
from .identity_scanner import scan_identity
from .models import EngineResult, Evidence, Finding, SEVERITY_ORDER
from .office_scanner import scan_office
from .pcap_scanner import scan_pcap
from .pdf_scanner import scan_pdf
from .pe_scanner import scan_pe
from .script_scanner import scan_script
from .yara_scanner import scan_yara

# Strict safety caps for in-memory recursive archive inspection (NEVER writes or executes inner files)
MAX_RECURSION_DEPTH = 3
MAX_INNER_FILES_PER_ARCHIVE = 40
MAX_INNER_FILE_SIZE = 15 * 1024 * 1024       # 15 MB per inner file
MAX_TOTAL_EXTRACTED_BYTES = 50 * 1024 * 1024 # 50 MB total in memory
RECURSIVE_CONTAINER_TYPES = ("zip", "tar", "gzip", "bzip2", "xz", "7z", "rar", "iso")


def _extract_iso9660_in_memory(data: bytes, budget: List[int]) -> List[Tuple[str, bytes]]:
    """
    Pure-Python ISO-9660 reader operating 100% in memory (no disk writes, no execution).
    Walks Primary Volume Descriptor (sector 16 = 0x8000) and extracts regular file slices.
    """
    SECTOR = 2048
    if len(data) < 0x8000 + 200 or data[0x8001:0x8006] != b"CD001":
        return []
    # Root directory record sits at PVD + 156 (34 bytes)
    pvd = data[0x8000:0x8000 + SECTOR]
    root_rec = pvd[156:190]
    root_lba = int.from_bytes(root_rec[2:6], "little")
    root_size = int.from_bytes(root_rec[10:14], "little")

    members: List[Tuple[str, bytes]] = []
    visited_lbas = set()

    def _walk_dir(lba: int, size: int, prefix: str, dir_depth: int) -> None:
        if dir_depth > 6 or lba in visited_lbas or len(members) >= MAX_INNER_FILES_PER_ARCHIVE:
            return
        visited_lbas.add(lba)
        base = lba * SECTOR
        end = min(len(data), base + size)
        pos = base
        while pos < end and len(members) < MAX_INNER_FILES_PER_ARCHIVE:
            rec_len = data[pos]
            if rec_len == 0:
                # Advance to next 2048-byte sector boundary
                next_sec = ((pos // SECTOR) + 1) * SECTOR
                if next_sec >= end:
                    break
                pos = next_sec
                continue
            if pos + rec_len > end or rec_len < 34:
                break
            rec = data[pos:pos + rec_len]
            pos += rec_len

            entry_lba = int.from_bytes(rec[2:6], "little")
            entry_size = int.from_bytes(rec[10:14], "little")
            flags = rec[25]
            name_len = rec[32]
            raw_name = rec[33:33 + name_len]

            # Skip '.' (0x00) and '..' (0x01)
            if raw_name in (b"\x00", b"\x01"):
                continue
            name = raw_name.decode("latin-1", errors="ignore").split(";")[0].rstrip(".")
            if not name:
                continue
            full_name = f"{prefix}/{name}" if prefix else name
            is_dir = bool(flags & 0x02)

            if is_dir:
                _walk_dir(entry_lba, entry_size, full_name, dir_depth + 1)
            else:
                if entry_size > MAX_INNER_FILE_SIZE or entry_size > budget[0]:
                    continue
                fstart = entry_lba * SECTOR
                fend = fstart + entry_size
                if 0 <= fstart < fend <= len(data):
                    raw = data[fstart:fend]
                    budget[0] -= len(raw)
                    members.append((full_name, raw))

    _walk_dir(root_lba, root_size, "", 0)
    return members


def _extract_via_bsdtar_stream(data: bytes, ext: str, budget: List[int]) -> Tuple[List[Tuple[str, bytes]], List[str]]:
    """
    Safely read members from 7z/RAR/UDF-ISO using Windows built-in bsdtar (tar -tf + tar -xOf).
    Streams each member directly to stdout in memory — NEVER extracts inner files to disk.
    """
    members: List[Tuple[str, bytes]] = []
    notes: List[str] = []
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix="openscan_rec_", suffix=ext or ".bin")
        os.close(fd)
        with open(tmp, "wb") as f:
            f.write(data)

        ls = subprocess.run(["tar", "-tf", tmp], capture_output=True, text=True, timeout=12)
        if ls.returncode != 0 or not ls.stdout.strip():
            return [], [f"bsdtar could not list {ext}: {(ls.stderr or '').strip()[:120]}"]

        entry_names = [ln.strip() for ln in ls.stdout.splitlines() if ln.strip() and not ln.strip().endswith("/")]
        for entry in entry_names[:MAX_INNER_FILES_PER_ARCHIVE]:
            if budget[0] <= 0:
                break
            ex = subprocess.run(["tar", "-xOf", tmp, entry], capture_output=True, timeout=12)
            if ex.returncode == 0 and ex.stdout is not None:
                raw = ex.stdout
                if len(raw) > MAX_INNER_FILE_SIZE or len(raw) > budget[0]:
                    notes.append(f"Skipped large entry '{entry}' ({len(raw):,} B).")
                    continue
                budget[0] -= len(raw)
                members.append((entry, raw))
    except Exception as exc:
        notes.append(f"bsdtar stream error: {exc}")
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return members, notes


def _extract_inner_members(
    data: bytes,
    filename: str,
    true_type: str,
    password: Optional[str],
    budget: List[int],
) -> Tuple[List[Tuple[str, bytes]], List[str]]:
    """
    Safely read inner archive entries purely in memory (io.BytesIO).
    Never writes to disk and never executes anything.
    Returns (list of (entry_name, bytes), list of notes/errors).
    """
    _, ext = os.path.splitext(filename.lower())
    if true_type == "zip" and (ext in OOXML_EXTENSIONS or b"[Content_Types].xml" in data[:4096]):
        return [], []

    members: List[Tuple[str, bytes]] = []
    notes: List[str] = []
    pwd_bytes = password.encode("utf-8") if password else None

    if true_type == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if len(members) >= MAX_INNER_FILES_PER_ARCHIVE:
                        notes.append(f"Reached max inner file limit ({MAX_INNER_FILES_PER_ARCHIVE}) for {filename}.")
                        break
                    if info.file_size > MAX_INNER_FILE_SIZE or info.file_size > budget[0]:
                        notes.append(f"Skipped large entry '{info.filename}' ({info.file_size:,} B).")
                        continue
                    try:
                        raw = zf.read(info, pwd=pwd_bytes)
                        budget[0] -= len(raw)
                        members.append((info.filename, raw))
                    except RuntimeError as exc:
                        notes.append(f"Could not decrypt '{info.filename}': {exc}")
                    except Exception as exc:
                        notes.append(f"Skipped '{info.filename}': {exc}")
        except Exception as exc:
            notes.append(f"ZIP recursion error: {exc}")

    elif true_type in ("tar", "gzip", "bzip2", "xz"):
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf.getmembers():
                    if not m.isfile():
                        continue
                    if len(members) >= MAX_INNER_FILES_PER_ARCHIVE:
                        notes.append(f"Reached max inner file limit ({MAX_INNER_FILES_PER_ARCHIVE}) for {filename}.")
                        break
                    if m.size > MAX_INNER_FILE_SIZE or m.size > budget[0]:
                        notes.append(f"Skipped large entry '{m.name}' ({m.size:,} B).")
                        continue
                    fobj = tf.extractfile(m)
                    if fobj is not None:
                        raw = fobj.read(MAX_INNER_FILE_SIZE)
                        budget[0] -= len(raw)
                        members.append((m.name, raw))
        except Exception:
            pass

    elif true_type == "iso":
        # Pure-Python ISO-9660 reader first; fallback to bsdtar stdout stream for Joliet/UDF ISOs
        iso_members = _extract_iso9660_in_memory(data, budget)
        if iso_members:
            members.extend(iso_members)
        else:
            b_members, b_notes = _extract_via_bsdtar_stream(data, ".iso", budget)
            members.extend(b_members)
            notes.extend(b_notes)

    elif true_type in ("7z", "rar"):
        b_members, b_notes = _extract_via_bsdtar_stream(data, f".{true_type}", budget)
        members.extend(b_members)
        notes.extend(b_notes)

    return members, notes


def _run_static_engines_in_memory(
    data: bytes,
    filename: str,
    rules_dir: str,
    source_path: str = "",
) -> Tuple[List[EngineResult], Dict[str, Any]]:
    """Run all static offline engines purely on bytes in memory (no execution, no disk writes)."""
    id_res = scan_identity("", filename, data)
    true_type = id_res.metadata.get("true_type", "unknown")

    engines: List[EngineResult] = [
        id_res,
        scan_yara(data, rules_dir, filename=filename, true_type=true_type),
        scan_pe(data, true_type),
        scan_office(data, filename, true_type),
        scan_pdf(data, true_type),
        scan_archive(data, filename, true_type),
        scan_binary_packages(data, filename, true_type),
        scan_script(data, filename, true_type),
        scan_crypto_and_keys(data, filename, true_type),
        scan_pcap(data, true_type),
        scan_entropy_and_iocs(data, true_type),
    ]

    if source_path:
        for er in engines:
            for f in er.findings:
                f.source_path = source_path

    return engines, id_res.metadata


def _scan_recursive_children(
    data: bytes,
    parent_filename: str,
    parent_true_type: str,
    parent_path: str,
    rules_dir: str,
    password: Optional[str],
    depth: int,
    budget: List[int],
    tree_nodes: List[Dict[str, Any]],
    bubbled_findings: List[Finding],
) -> None:
    if depth > MAX_RECURSION_DEPTH or budget[0] <= 0:
        return
    if parent_true_type not in RECURSIVE_CONTAINER_TYPES:
        return

    members, _ = _extract_inner_members(data, parent_filename, parent_true_type, password, budget)
    for entry_name, raw in members:
        inner_basename = os.path.basename(entry_name.replace("\\", "/")) or entry_name
        node_path = f"{parent_path} -> {entry_name}"
        child_engines, child_id = _run_static_engines_in_memory(raw, inner_basename, rules_dir, source_path=node_path)
        child_true_type = child_id.get("true_type", "unknown")

        # Collect non-PASS/non-INFO findings from this inner file
        child_alerts = []
        child_score = 0
        for er in child_engines:
            for f in er.findings:
                if f.severity not in ("PASS", "INFO"):
                    child_alerts.append(f)
                    child_score += f.score_impact or 0

        child_score = min(100, child_score)
        if any(f.severity == "CRITICAL" for f in child_alerts) or child_score >= 60:
            child_verdict = "MALICIOUS"
        elif any(f.severity == "HIGH" for f in child_alerts) or child_score >= 25:
            child_verdict = "SUSPICIOUS"
        elif child_alerts:
            child_verdict = "LOW RISK"
        else:
            child_verdict = "CLEAN"

        tree_nodes.append({
            "path": node_path,
            "entry": entry_name,
            "depth": depth,
            "size_bytes": len(raw),
            "true_type": child_id.get("true_description", child_true_type),
            "sha256": child_id.get("sha256", ""),
            "verdict": child_verdict,
            "risk_score": child_score,
            "alert_count": len(child_alerts),
            "top_alerts": [f.title for f in child_alerts[:3]],
        })

        bubbled_findings.extend(child_alerts)

        # Recurse deeper if this inner file is itself an archive
        if child_true_type in RECURSIVE_CONTAINER_TYPES and depth < MAX_RECURSION_DEPTH:
            _scan_recursive_children(
                data=raw,
                parent_filename=inner_basename,
                parent_true_type=child_true_type,
                parent_path=node_path,
                rules_dir=rules_dir,
                password=password,
                depth=depth + 1,
                budget=budget,
                tree_nodes=tree_nodes,
                bubbled_findings=bubbled_findings,
            )


def run_full_scan(
    file_path: str,
    filename: str,
    rules_dir: str,
    enable_defender: bool = False,
    archive_password: Optional[str] = None,
    hash_lookup_fn: Optional[Callable[[str], Optional[Dict[str, str]]]] = None,
) -> Dict[str, Any]:
    """
    Execute all applicable offline Glass-Box scanning engines on a file
    (including safe in-memory recursive archive scanning up to depth 3)
    and return a fully transparent, explainable JSON report.
    """
    t0 = time.perf_counter()
    with open(file_path, "rb") as f:
        data = f.read()

    # Step 1: Run all static in-memory engines on the root file
    engine_results, id_meta = _run_static_engines_in_memory(data, filename, rules_dir)
    true_type = id_meta.get("true_type", "unknown")
    sha256 = id_meta.get("sha256", "")

    # Step 2: Optional local Windows Defender CLI (never executes the file, -DisableRemediation)
    engine_results.append(scan_defender(file_path, enabled=enable_defender))

    # Step 3: Safe in-memory recursive archive scanning (depth <= 3, including ZIP/TAR/GZ/BZ2/XZ/7z/RAR/ISO)
    archive_tree: List[Dict[str, Any]] = []
    recursive_findings: List[Finding] = []
    if true_type in RECURSIVE_CONTAINER_TYPES:
        budget = [MAX_TOTAL_EXTRACTED_BYTES]
        _scan_recursive_children(
            data=data,
            parent_filename=filename,
            parent_true_type=true_type,
            parent_path=filename,
            rules_dir=rules_dir,
            password=archive_password,
            depth=1,
            budget=budget,
            tree_nodes=archive_tree,
            bubbled_findings=recursive_findings,
        )

    # Step 4: Local Hash Whitelist (Allowlist) / Blacklist (Blocklist) check
    allowlisted = False
    blocklisted = False
    hash_policy = None
    hash_list_finding: Optional[Finding] = None
    if hash_lookup_fn and sha256:
        entry = hash_lookup_fn(sha256)
        if entry:
            hash_policy = entry
            if entry.get("list_type") == "block":
                blocklisted = True
                hash_list_finding = Finding(
                    check_id="HASH-BLOCK",
                    engine="Local Hash Policy",
                    title=f"SHA256 Matched Local Blocklist: {entry.get('label', 'Blocked Hash')}",
                    severity="CRITICAL",
                    category="Hash Blocklist",
                    description="This file's SHA256 hash is explicitly listed in your local Blocklist.",
                    evidence=[
                        Evidence(label="SHA256", value=sha256),
                        Evidence(label="Blocklist Label", value=entry.get("label", "")),
                    ],
                    recommendation="Block and quarantine immediately according to your local hash policy.",
                    score_impact=100,
                )
            elif entry.get("list_type") == "allow":
                allowlisted = True
                hash_list_finding = Finding(
                    check_id="HASH-ALLOW",
                    engine="Local Hash Policy",
                    title=f"SHA256 Matched Local Allowlist: {entry.get('label', 'Trusted File')}",
                    severity="PASS",
                    category="Hash Allowlist",
                    description="This file's SHA256 hash is explicitly trusted in your local Allowlist. Risk score is overridden to 0 while all technical findings remain visible for transparency.",
                    evidence=[
                        Evidence(label="SHA256", value=sha256),
                        Evidence(label="Allowlist Label", value=entry.get("label", "")),
                    ],
                    score_impact=0,
                )

    # Collect & sort all findings (worst severity first)
    all_findings: List[Finding] = []
    if hash_list_finding:
        all_findings.append(hash_list_finding)
    for er in engine_results:
        all_findings.extend(er.findings)
    all_findings.extend(recursive_findings)

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -(f.score_impact or 0), f.engine))

    # Transparent score calculation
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
                "title": f"{f.title} [{f.source_path}]" if f.source_path else f.title,
                "severity": f.severity,
                "points": pts,
            })

    if allowlisted and not blocklisted:
        risk_score = 0
        verdict = "CLEAN"
    else:
        risk_score = min(100, raw_score)
        if blocklisted or counts["CRITICAL"] > 0 or risk_score >= 60:
            verdict = "MALICIOUS"
        elif counts["HIGH"] > 0 or risk_score >= 25:
            verdict = "SUSPICIOUS"
        elif counts["MEDIUM"] > 0 or counts["LOW"] > 0:
            verdict = "LOW RISK"
        else:
            verdict = "CLEAN"

    total_ms = round((time.perf_counter() - t0) * 1000, 2)

    entropy_meta = next((er.metadata for er in engine_results if er.engine == "Entropy & IOCs"), {})
    pe_meta = next((er.metadata for er in engine_results if er.engine == "PE Executable Analysis" and er.status == "completed"), None)
    archive_meta = next((er.metadata for er in engine_results if er.engine == "Archive Deep Inspection" and er.status == "completed"), None)

    return {
        "scan_id": str(uuid.uuid4())[:12],
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "verdict": verdict,
        "allowlisted": allowlisted,
        "blocklisted": blocklisted,
        "hash_policy": hash_policy,
        "risk_score": risk_score,
        "raw_score": raw_score,
        "score_breakdown": score_breakdown,
        "severity_counts": counts,
        "total_duration_ms": total_ms,
        "defender_available": find_defender_cli() is not None,
        "file_info": id_meta,
        "entropy": {
            "overall": entropy_meta.get("overall_entropy", 0.0),
            "profile": entropy_meta.get("entropy_profile", []),
        },
        "strings": entropy_meta.get("strings", []),
        "pe_info": pe_meta,
        "archive_info": archive_meta,
        "archive_tree": archive_tree,
        "engines": [er.to_dict() for er in engine_results],
        "findings": [f.to_dict() for f in all_findings],
    }
