from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import webbrowser
from typing import Any, Dict, List, Optional

from flask import Flask, Response, jsonify, render_template, request

from scanners.defender_scanner import find_defender_cli
from scanners.html_exporter import render_standalone_html_report
from scanners.office_scanner import OLEFILE_AVAILABLE
from scanners.orchestrator import run_full_scan
from scanners.pe_scanner import PEFILE_AVAILABLE
from scanners.yara_scanner import YARA_AVAILABLE, list_yara_rule_files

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
    return Response(row[0], mimetype="application/json")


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
