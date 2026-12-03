from __future__ import annotations

import argparse
import base64
from collections import OrderedDict
import datetime
import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import urllib.parse
import webbrowser
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from flask import Flask, Response, jsonify, render_template, request

from scanners.defender_scanner import find_defender_cli
from scanners.html_exporter import render_standalone_html_report
from scanners.office_scanner import OLEFILE_AVAILABLE
from scanners.orchestrator import run_full_scan
from scanners.pe_scanner import PEFILE_AVAILABLE
from scanners.sanitizer import sanitize_file, vary_hash_safely
from scanners.yara_scanner import YARA_AVAILABLE, list_yara_rule_files

# In-memory cache of recently scanned file bytes for interactive CDR sanitization (never written permanently to disk)
SCAN_BYTES_CACHE: "OrderedDict[str, Tuple[str, bytes]]" = OrderedDict()
MAX_CACHED_SCANS = 30
MAX_CACHED_FILE_BYTES = 60 * 1024 * 1024


def _cache_scan_bytes(scan_id: str, filename: str, raw: bytes) -> None:
    if len(raw) > MAX_CACHED_FILE_BYTES:
        return
    SCAN_BYTES_CACHE[scan_id] = (filename, raw)
    SCAN_BYTES_CACHE.move_to_end(scan_id)
    while len(SCAN_BYTES_CACHE) > MAX_CACHED_SCANS:
        SCAN_BYTES_CACHE.popitem(last=False)

IS_FROZEN = getattr(sys, "frozen", False)
BUNDLE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.dirname(sys.executable) if IS_FROZEN else BUNDLE_DIR

RULES_DIR = os.path.join(DATA_DIR, "rules")
DB_PATH = os.path.join(DATA_DIR, "scans.db")


def ensure_rules_dir() -> None:
    """When running as a standalone EXE, seed writable rules/ (including community/) next to the EXE on first launch."""
    os.makedirs(RULES_DIR, exist_ok=True)
    bundled_rules = os.path.join(BUNDLE_DIR, "rules")
    if IS_FROZEN and os.path.isdir(bundled_rules):
        for root, _, filenames in os.walk(bundled_rules):
            rel = os.path.relpath(root, bundled_rules)
            dst_dir = RULES_DIR if rel == "." else os.path.join(RULES_DIR, rel)
            os.makedirs(dst_dir, exist_ok=True)
            for fn in filenames:
                if fn.lower().endswith((".yar", ".yara")):
                    dst = os.path.join(dst_dir, fn)
                    if not os.path.exists(dst):
                        shutil.copy2(os.path.join(root, fn), dst)


app = Flask(
    __name__,
    template_folder=os.path.join(BUNDLE_DIR, "templates"),
    static_folder=os.path.join(BUNDLE_DIR, "static"),
)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB max upload


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                true_type TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS hash_lists (
                sha256 TEXT PRIMARY KEY,
                list_type TEXT NOT NULL CHECK(list_type IN ('allow', 'block')),
                label TEXT NOT NULL,
                added_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def lookup_hash_policy(sha256: str) -> Optional[Dict[str, str]]:
    if not sha256:
        return None
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT sha256, list_type, label, added_at FROM hash_lists WHERE sha256 = ?",
            (sha256.lower(),),
        ).fetchone()
    return dict(row) if row else None


def save_scan(report: Dict[str, Any]) -> None:
    fi = report.get("file_info", {})
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO scans
            (scan_id, timestamp, filename, sha256, size_bytes, true_type, verdict, risk_score, report_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report["scan_id"],
                report["timestamp"],
                fi.get("filename", "unknown"),
                fi.get("sha256", ""),
                int(fi.get("size_bytes", 0)),
                fi.get("true_description", fi.get("true_type", "unknown")),
                report["verdict"],
                int(report["risk_score"]),
                json.dumps(report, ensure_ascii=False),
            ),
        )
        conn.commit()


@app.route("/")
def index() -> str:
    return render_template("index.html")


@app.route("/api/status", methods=["GET"])
def api_status():
    rules = list_yara_rule_files(RULES_DIR)
    total_rules = sum(r.get("rule_count", 0) for r in rules)
    return jsonify({
        "offline_mode": True,
        "standalone_exe": IS_FROZEN,
        "version": "2.0.0",
        "engines": {
            "identity_magic": True,
            "yara": YARA_AVAILABLE,
            "yara_rule_files": len(rules),
            "yara_rule_count": total_rules,
            "pefile": PEFILE_AVAILABLE,
            "olefile": OLEFILE_AVAILABLE,
            "pdf": True,
            "archive": True,
            "recursive_archive": True,
            "binary_packages": True,
            "script": True,
            "crypto_keys": True,
            "pcap": True,
            "entropy_iocs": True,
            "windows_defender": find_defender_cli() is not None,
        },
    })


@app.route("/api/scan", methods=["POST"])
def api_scan():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400

    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Empty filename."}), 400

    original_filename = os.path.basename(uploaded.filename)
    enable_defender = request.form.get("enable_defender", "false").lower() == "true"
    archive_password = request.form.get("archive_password", "").strip() or None

    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="openscan_", suffix=".bin")
        os.close(fd)
        uploaded.save(tmp_path)

        report = run_full_scan(
            file_path=tmp_path,
            filename=original_filename,
            rules_dir=RULES_DIR,
            enable_defender=enable_defender,
            archive_password=archive_password,
            hash_lookup_fn=lookup_hash_policy,
        )
        with open(tmp_path, "rb") as rf:
            raw_bytes = rf.read()
        _cache_scan_bytes(report["scan_id"], original_filename, raw_bytes)
        report["can_sanitize"] = report["scan_id"] in SCAN_BYTES_CACHE
        save_scan(report)
        return jsonify(report)
    except Exception as exc:
        return jsonify({"error": f"Scan failed: {exc}"}), 500
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


@app.route("/api/history", methods=["GET"])
def api_history():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT scan_id, timestamp, filename, sha256, size_bytes, true_type, verdict, risk_score
            FROM scans
            ORDER BY timestamp DESC
            LIMIT 100
            """
        ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/scan/<scan_id>", methods=["GET"])
def api_get_scan(scan_id: str):
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT report_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if not row:
        return jsonify({"error": "Scan not found."}), 404
    rep = json.loads(row[0])
    # Always reflect live Whitelist/Blacklist status even on historical reports!
    sha = (rep.get("file_info") or {}).get("sha256", "")
    policy = lookup_hash_policy(sha)
    _apply_policy_to_report(rep, policy)
    rep["can_sanitize"] = scan_id in SCAN_BYTES_CACHE
    return jsonify(rep)


def _apply_policy_to_report(rep: Dict[str, Any], policy: Optional[Dict[str, str]]) -> None:
    """Apply current SQLite Whitelist/Blacklist policy cleanly onto a report dict."""
    sha = (rep.get("file_info") or {}).get("sha256", "")
    # Remove any old HASH-ALLOW / HASH-BLOCK findings first
    rep["findings"] = [f for f in rep.get("findings", []) if f.get("check_id") not in ("HASH-ALLOW", "HASH-BLOCK")]
    rep["score_breakdown"] = [b for b in rep.get("score_breakdown", []) if b.get("check_id") not in ("HASH-ALLOW", "HASH-BLOCK")]
    rep["hash_policy"] = policy
    rep["allowlisted"] = bool(policy and policy.get("list_type") == "allow")
    rep["blocklisted"] = bool(policy and policy.get("list_type") == "block")

    if rep["blocklisted"]:
        f_blk = {
            "check_id": "HASH-BLOCK",
            "engine": "Local Hash Policy",
            "title": f"SHA256 Matched Local Blacklist: {policy.get('label', 'Blocked Hash')}",
            "severity": "CRITICAL",
            "category": "Hash Blacklist",
            "description": "This file's SHA256 hash is explicitly listed in your local Blacklist.",
            "evidence": [{"label": "SHA256", "value": sha}, {"label": "Label", "value": policy.get("label", "")}],
            "recommendation": "Block and quarantine immediately according to your local hash policy.",
            "score_impact": 100,
        }
        rep["findings"].insert(0, f_blk)
        rep["score_breakdown"].insert(0, {"check_id": "HASH-BLOCK", "engine": "Local Hash Policy", "title": f_blk["title"], "severity": "CRITICAL", "points": 100})
    elif rep["allowlisted"]:
        f_alw = {
            "check_id": "HASH-ALLOW",
            "engine": "Local Hash Policy",
            "title": f"SHA256 Matched Local Whitelist: {policy.get('label', 'Trusted File')}",
            "severity": "PASS",
            "category": "Hash Whitelist",
            "description": "This file's SHA256 hash is explicitly trusted in your local Whitelist. Risk score is overridden to 0 while all technical findings remain visible for transparency.",
            "evidence": [{"label": "SHA256", "value": sha}, {"label": "Label", "value": policy.get("label", "")}],
            "recommendation": "",
            "score_impact": 0,
        }
        rep["findings"].insert(0, f_alw)

    # Recalculate counts & verdict
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "PASS": 0}
    raw_score = 0
    for f in rep["findings"]:
        s = f.get("severity", "INFO")
        counts[s] = counts.get(s, 0) + 1
        raw_score += int(f.get("score_impact") or 0)
    rep["severity_counts"] = counts
    rep["raw_score"] = raw_score
    if rep["allowlisted"] and not rep["blocklisted"]:
        rep["risk_score"] = 0
        rep["verdict"] = "CLEAN"
    else:
        rep["risk_score"] = min(100, raw_score)
        if rep["blocklisted"] or counts["CRITICAL"] > 0 or rep["risk_score"] >= 60:
            rep["verdict"] = "MALICIOUS"
        elif counts["HIGH"] > 0 or rep["risk_score"] >= 25:
            rep["verdict"] = "SUSPICIOUS"
        elif counts["MEDIUM"] > 0 or counts["LOW"] > 0:
            rep["verdict"] = "LOW RISK"
        else:
            rep["verdict"] = "CLEAN"


@app.route("/api/scan/<scan_id>/refresh-policy", methods=["POST"])
def api_refresh_policy(scan_id: str):
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT report_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if not row:
        return jsonify({"error": "Scan not found."}), 404
    rep = json.loads(row[0])
    sha = (rep.get("file_info") or {}).get("sha256", "")
    _apply_policy_to_report(rep, lookup_hash_policy(sha))
    rep["can_sanitize"] = scan_id in SCAN_BYTES_CACHE
    save_scan(rep)
    return jsonify(rep)


@app.route("/api/scan/<scan_id>/sanitize", methods=["POST"])
def api_sanitize_scan(scan_id: str):
    if scan_id not in SCAN_BYTES_CACHE:
        return jsonify({"error": "Original file is no longer in RAM cache. Please re-upload the file to sanitize it."}), 404
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT report_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if not row:
        return jsonify({"error": "Scan not found."}), 404

    body = request.get_json(silent=True) or {}
    selected_ids = body.get("selected_check_ids") or []
    if not selected_ids:
        return jsonify({"error": "Please select at least one finding to remove/sanitize."}), 400

    filename, raw_bytes = SCAN_BYTES_CACHE[scan_id]
    rep = json.loads(row[0])
    try:
        clean_bytes, clean_name, actions = sanitize_file(raw_bytes, filename, rep, selected_ids)
        return Response(
            clean_bytes,
            mimetype="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{urllib.parse.quote(clean_name)}"',
                "X-Sanitized-Filename": urllib.parse.quote(clean_name),
                "X-Sanitized-Actions": urllib.parse.quote(json.dumps(actions, ensure_ascii=False)),
                "Access-Control-Expose-Headers": "X-Sanitized-Filename, X-Sanitized-Actions",
            },
        )
    except Exception as exc:
        return jsonify({"error": f"Sanitization failed: {exc}"}), 500


@app.route("/api/scan/<scan_id>/vary-hash", methods=["POST"])
def api_vary_hash(scan_id: str):
    if scan_id not in SCAN_BYTES_CACHE:
        return jsonify({"error": "Original file is no longer in RAM cache. Please re-upload the file first."}), 404
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT report_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if not row:
        return jsonify({"error": "Scan not found."}), 404

    filename, raw_bytes = SCAN_BYTES_CACHE[scan_id]
    rep = json.loads(row[0])
    true_type = (rep.get("file_info") or {}).get("true_type", "unknown")
    try:
        new_bytes, out_name, old_sha, new_sha, action_desc = vary_hash_safely(raw_bytes, filename, true_type)
        return Response(
            new_bytes,
            mimetype="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{urllib.parse.quote(out_name)}"',
                "X-Sanitized-Filename": urllib.parse.quote(out_name),
                "X-Old-Sha256": old_sha,
                "X-New-Sha256": new_sha,
                "X-Sanitized-Actions": urllib.parse.quote(action_desc),
                "Access-Control-Expose-Headers": "X-Sanitized-Filename, X-Old-Sha256, X-New-Sha256, X-Sanitized-Actions",
            },
        )
    except Exception as exc:
        return jsonify({"error": f"Hash variation failed: {exc}"}), 500


@app.route("/api/scan/<scan_id>/ablation-set", methods=["POST"])
def api_ablation_set(scan_id: str):
    """
    Generate an isolation / ablation bundle:
      - 00_<base>_ONLY_NEW_HASH<ext> (only 1 benign random char, nothing removed)
      - 01_<base>_NO_<CHECK_ID><ext> ... (one file per finding, removing ONLY that single finding)
      - 99_<base>_CLEAN_ALL<ext>     (all findings removed together, if >1)
      - 00_INDEX_SUMMARY.txt         (manifest listing every file, rule removed, and SHA256)
    Supports JSON (default, for showDirectoryPicker) or ?format=zip fallback.
    """
    if scan_id not in SCAN_BYTES_CACHE:
        return jsonify({"error": "Original file is no longer in RAM cache. Please re-upload the file first."}), 404
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT report_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if not row:
        return jsonify({"error": "Scan not found."}), 404

    body = request.get_json(silent=True) or {}
    rep = json.loads(row[0])
    filename, raw_bytes = SCAN_BYTES_CACHE[scan_id]
    true_type = (rep.get("file_info") or {}).get("true_type", "unknown")
    base, ext = os.path.splitext(filename)
    safe_base = "".join(c if c.isalnum() or c in "._-" else "_" for c in base)

    # Use user-selected check_ids, or default to ALL suspicious findings if none checked
    req_ids = body.get("selected_check_ids") or []
    if not req_ids:
        seen = set()
        req_ids = []
        for f in rep.get("findings", []):
            cid = f.get("check_id", "")
            if f.get("severity") not in ("PASS", "INFO") and cid not in ("HASH-ALLOW", "HASH-BLOCK") and cid not in seen:
                seen.add(cid)
                req_ids.append(cid)

    generated: List[Dict[str, Any]] = []
    summary_lines = [
        f"OpenScan Glass-Box — Isolation / Ablation Test Set",
        f"Original File : {filename}",
        f"Original SHA256: {(rep.get('file_info') or {}).get('sha256', '')}",
        f"Generated At  : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 78,
        "",
    ]

    # 1. File with ONLY new hash (1 random harmless char)
    nh_bytes, _, _, nh_sha, nh_act = vary_hash_safely(raw_bytes, filename, true_type)
    nh_name = f"00_{safe_base}_ONLY_NEW_HASH{ext}"
    generated.append({
        "filename": nh_name,
        "check_id": "ONLY_NEW_HASH",
        "sha256": nh_sha,
        "actions": [nh_act],
        "bytes": nh_bytes,
    })
    summary_lines.append(f"[00] {nh_name}")
    summary_lines.append(f"     Purpose : Hash-only test (no findings removed)")
    summary_lines.append(f"     Action  : {nh_act}")
    summary_lines.append(f"     SHA256  : {nh_sha}\n")

    # 2. One separate file per finding (removing ONLY that finding)
    for idx, cid in enumerate(req_ids, start=1):
        safe_cid = "".join(c if c.isalnum() or c in "_-" else "_" for c in cid)[:48]
        c_bytes, c_suggested, c_actions = sanitize_file(raw_bytes, filename, rep, [cid])
        _, c_ext = os.path.splitext(c_suggested)
        out_fn = f"{idx:02d}_{safe_base}_NO_{safe_cid}{c_ext or ext}"
        c_sha = hashlib.sha256(c_bytes).hexdigest()
        generated.append({
            "filename": out_fn,
            "check_id": cid,
            "sha256": c_sha,
            "actions": c_actions,
            "bytes": c_bytes,
        })
        summary_lines.append(f"[{idx:02d}] {out_fn}")
        summary_lines.append(f"     Removed : {cid}")
        summary_lines.append(f"     Actions : {'; '.join(c_actions)}")
        summary_lines.append(f"     SHA256  : {c_sha}\n")

    # 3. Bonus: ALL selected findings removed together (if >1)
    if len(req_ids) > 1:
        all_bytes, all_suggested, all_actions = sanitize_file(raw_bytes, filename, rep, req_ids)
        _, all_ext = os.path.splitext(all_suggested)
        all_fn = f"99_{safe_base}_CLEAN_ALL{all_ext or ext}"
        all_sha = hashlib.sha256(all_bytes).hexdigest()
        generated.append({
            "filename": all_fn,
            "check_id": "CLEAN_ALL",
            "sha256": all_sha,
            "actions": all_actions,
            "bytes": all_bytes,
        })
        summary_lines.append(f"[99] {all_fn}")
        summary_lines.append(f"     Removed : ALL ({', '.join(req_ids)})")
        summary_lines.append(f"     Actions : {'; '.join(all_actions)}")
        summary_lines.append(f"     SHA256  : {all_sha}\n")

    # 4. Index summary text file
    idx_bytes = "\n".join(summary_lines).encode("utf-8")
    generated.append({
        "filename": "00_INDEX_SUMMARY.txt",
        "check_id": "INDEX",
        "sha256": hashlib.sha256(idx_bytes).hexdigest(),
        "actions": ["Manifest of all generated isolation files"],
        "bytes": idx_bytes,
    })

    if request.args.get("format") == "zip":
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
            for item in generated:
                zf.writestr(item["filename"], item["bytes"])
        zip_name = f"{safe_base}_isolation_set.zip"
        return Response(
            zbuf.getvalue(),
            mimetype="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{urllib.parse.quote(zip_name)}"',
                "X-Sanitized-Filename": urllib.parse.quote(zip_name),
                "Access-Control-Expose-Headers": "X-Sanitized-Filename",
            },
        )

    return jsonify({
        "count": len(generated),
        "files": [
            {
                "filename": item["filename"],
                "check_id": item["check_id"],
                "sha256": item["sha256"],
                "actions": item["actions"],
                "content_b64": base64.b64encode(item["bytes"]).decode("ascii"),
            }
            for item in generated
        ],
    })


@app.route("/api/scan/<scan_id>", methods=["DELETE"])
def api_delete_scan(scan_id: str):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        conn.commit()
    return jsonify({"deleted": scan_id})


@app.route("/api/scan/<scan_id>/export", methods=["GET"])
def api_export_scan(scan_id: str):
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT filename, report_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if not row:
        return jsonify({"error": "Scan not found."}), 404
    safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in row[0])
    return Response(
        row[1],
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="openscan_{safe_name}_{scan_id}.json"'},
    )


@app.route("/api/scan/<scan_id>/export-html", methods=["GET"])
def api_export_scan_html(scan_id: str):
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT filename, report_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if not row:
        return jsonify({"error": "Scan not found."}), 404
    report = json.loads(row[1])
    html_str = render_standalone_html_report(report)
    safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in row[0])
    return Response(
        html_str,
        mimetype="text/html; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="openscan_{safe_name}_{scan_id}.html"'},
    )


# ==================== HASH ALLOWLIST / BLOCKLIST ====================
@app.route("/api/hashes", methods=["GET"])
def api_list_hashes():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT sha256, list_type, label, added_at FROM hash_lists ORDER BY added_at DESC").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/hashes", methods=["POST"])
def api_add_hash():
    body = request.get_json(silent=True) or {}
    sha = (body.get("sha256") or "").strip().lower()
    list_type = (body.get("list_type") or "").strip().lower()
    label = (body.get("label") or "Manual Entry").strip()
    if len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha):
        return jsonify({"error": "Invalid SHA256 hash (must be 64 hex characters)."}), 400
    if list_type not in ("allow", "block"):
        return jsonify({"error": "list_type must be 'allow' or 'block'."}), 400

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO hash_lists (sha256, list_type, label, added_at) VALUES (?, ?, ?, ?)",
            (sha, list_type, label, now),
        )
        conn.commit()
    return jsonify({"saved": sha, "list_type": list_type, "label": label})


@app.route("/api/hashes/from-file", methods=["POST"])
def api_add_hash_from_file():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400
    f = request.files["file"]
    list_type = (request.form.get("list_type") or "allow").strip().lower()
    if list_type not in ("allow", "block"):
        return jsonify({"error": "list_type must be 'allow' or 'block'."}), 400
    raw = f.read()
    sha = hashlib.sha256(raw).hexdigest().lower()
    label = (request.form.get("label") or os.path.basename(f.filename or "Uploaded File")).strip()
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO hash_lists (sha256, list_type, label, added_at) VALUES (?, ?, ?, ?)",
            (sha, list_type, label, now),
        )
        conn.commit()
    return jsonify({"saved": sha, "list_type": list_type, "label": label})


@app.route("/api/hashes/<sha256>", methods=["DELETE"])
def api_delete_hash(sha256: str):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM hash_lists WHERE sha256 = ?", (sha256.lower(),))
        conn.commit()
    return jsonify({"deleted": sha256.lower()})


# ==================== YARA RULES ====================
@app.route("/api/rules", methods=["GET"])
def api_list_rules():
    return jsonify(list_yara_rule_files(RULES_DIR))


@app.route("/api/rules", methods=["POST"])
def api_add_rule():
    if not YARA_AVAILABLE:
        return jsonify({"error": "yara-python is not installed."}), 400
    import yara

    body = request.get_json(silent=True) or {}
    filename = (body.get("filename") or "").strip()
    content = body.get("content") or ""
    if not filename or not content.strip():
        return jsonify({"error": "Filename and rule content are required."}), 400

    safe_name = "".join(c for c in filename if c.isalnum() or c in "._-")
    if not safe_name.endswith((".yar", ".yara")):
        safe_name += ".yar"

    try:
        yara.compile(
            source=content,
            externals={"filepath": "", "filename": "", "extension": "", "filetype": "", "owner": ""},
        )
    except Exception as exc:
        return jsonify({"error": f"YARA syntax error: {exc}"}), 400

    os.makedirs(RULES_DIR, exist_ok=True)
    target = os.path.join(RULES_DIR, safe_name)
    with open(target, "w", encoding="utf-8") as f:
        f.write(content)

    return jsonify({"saved": safe_name, "rules": list_yara_rule_files(RULES_DIR)})


@app.route("/api/rules/update-community", methods=["POST"])
def api_update_community_rules():
    try:
        from update_rules import update_community_rules
        res = update_community_rules(os.path.join(RULES_DIR, "community"))
        return jsonify(res)
    except Exception as exc:
        return jsonify({"error": f"Update failed (are you offline?): {exc}"}), 500


# ==================== CLI MODE (--scan) ====================
def run_cli_scan(args: argparse.Namespace) -> int:
    target = args.scan
    if not os.path.exists(target):
        print(f"[ERROR] Path not found: {target}", file=sys.stderr)
        return 2

    files_to_scan: List[str] = []
    if os.path.isfile(target):
        files_to_scan.append(target)
    else:
        for root, _, filenames in os.walk(target):
            for fn in sorted(filenames):
                files_to_scan.append(os.path.join(root, fn))

    if not files_to_scan:
        print("No files found to scan.")
        return 0

    reports = []
    worst_code = 0  # 0=CLEAN/LOW, 1=SUSPICIOUS, 2=MALICIOUS

    print(f"OpenScan Glass-Box v2.0 CLI — Scanning {len(files_to_scan)} file(s) offline...")
    print("-" * 80)
    for fp in files_to_scan:
        rel = os.path.basename(fp) if len(files_to_scan) == 1 else os.path.relpath(fp, target)
        rep = run_full_scan(
            file_path=fp,
            filename=os.path.basename(fp),
            rules_dir=RULES_DIR,
            enable_defender=args.defender,
            archive_password=args.password,
            hash_lookup_fn=lookup_hash_policy,
        )
        rep["cli_path"] = rel
        reports.append(rep)
        v = rep["verdict"]
        if v == "MALICIOUS":
            worst_code = max(worst_code, 2)
        elif v == "SUSPICIOUS":
            worst_code = max(worst_code, 1)
        fails = [f["check_id"] for f in rep["findings"] if f["severity"] not in ("PASS", "INFO")]
        print(f"[{v:10s}] {rep['risk_score']:3d}/100 | {rel} | Alerts: {', '.join(fails[:5]) or 'None'}")

    print("-" * 80)
    print(f"Done. Scanned {len(reports)} file(s). Exit code: {worst_code} (0=Clean, 1=Suspicious, 2=Malicious)")

    if args.json:
        payload = reports[0] if len(reports) == 1 else {"scanned_count": len(reports), "exit_code": worst_code, "reports": reports}
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        print(f"JSON report written to: {args.json}")

    if args.html and reports:
        html_str = render_standalone_html_report(reports[0])
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(html_str)
        print(f"HTML report written to: {args.html}")

    return worst_code


ensure_rules_dir()
init_db()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="OpenScan Glass-Box v2.0 — 100% Offline File Scanner")
    parser.add_argument("--scan", help="Headless CLI mode: scan a file or folder and exit (0=Clean, 1=Suspicious, 2=Malicious)")
    parser.add_argument("--json", help="Write CLI scan result to a JSON file")
    parser.add_argument("--html", help="Write CLI scan result (first/single file) to a standalone HTML report")
    parser.add_argument("--password", help="Optional password for encrypted ZIP archives")
    parser.add_argument("--defender", action="store_true", help="Include local Windows Defender CLI offline scan")
    parser.add_argument("--port", type=int, default=int(os.environ.get("OPENSCAN_PORT", "5050")), help="Web UI port (default 5050)")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser on startup")
    cli_args = parser.parse_args()

    if cli_args.scan:
        sys.exit(run_cli_scan(cli_args))

    url = f"http://127.0.0.1:{cli_args.port}"
    print("=" * 64)
    print("  OpenScan Glass-Box v2.0 — 100% Offline Transparent Scanner")
    print(f"  Web UI: {url}")
    print(f"  Rules folder: {RULES_DIR}")
    print("  Press Ctrl+C to stop.")
    print("=" * 64)
    if not cli_args.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    app.run(host="127.0.0.1", port=cli_args.port, debug=False)
