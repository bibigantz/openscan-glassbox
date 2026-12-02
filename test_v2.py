import hashlib
import io
import os
import subprocess
import sys
import tempfile
import zipfile

from app import app


def main():
    client = app.test_client()

    # 1. Check status & community YARA count
    st = client.get("/api/status").get_json()
    print("STATUS v2:", st["version"], "YARA files:", st["engines"]["yara_rule_files"], "YARA rules:", st["engines"]["yara_rule_count"])
    assert st["engines"]["yara_rule_count"] >= 100

    # 2. Recursive archive scan (outer.zip -> nested.zip -> invoice.pdf)
    pdf_bad = b"%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /J#61vaScript /JS (app.alert(1)) >> >>\nendobj\n%%EOF"
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as zf:
        zf.writestr("invoice.pdf", pdf_bad)
    outer_buf = io.BytesIO()
    with zipfile.ZipFile(outer_buf, "w") as zf:
        zf.writestr("nested.zip", inner_buf.getvalue())
        zf.writestr("readme.txt", b"benign readme")
    outer_buf.seek(0)
    r_rec = client.post("/api/scan", data={"file": (outer_buf, "outer.zip")}).get_json()
    print("RECURSIVE TREE:", [(n["path"], n["verdict"], n["risk_score"]) for n in r_rec["archive_tree"]])
    assert r_rec["verdict"] == "MALICIOUS"
    assert any(
        f.get("source_path") == "outer.zip -> nested.zip -> invoice.pdf" and f["check_id"] == "PDF-OBF"
        for f in r_rec["findings"]
    )

    # 3. HTML Export + Strings Explorer
    html_res = client.get(f"/api/scan/{r_rec['scan_id']}/export-html")
    assert html_res.status_code == 200 and b"OpenScan Glass-Box" in html_res.data and b"outer.zip" in html_res.data
    print("HTML EXPORT OK, bytes:", len(html_res.data))
    assert len(r_rec["strings"]) > 0
    print("STRINGS EXPLORER count:", len(r_rec["strings"]))

    # 4. Hash Blocklist & Allowlist
    sample = b"benign internal tool content 12345\n"
    sha = hashlib.sha256(sample).hexdigest()
    client.post("/api/hashes", json={"sha256": sha, "list_type": "block", "label": "Test Blocked"})
    r_blk = client.post("/api/scan", data={"file": (io.BytesIO(sample), "tool.txt")}).get_json()
    print("BLOCKLIST TEST:", r_blk["verdict"], r_blk["risk_score"])
    assert r_blk["verdict"] == "MALICIOUS" and r_blk["blocklisted"] is True

    client.post("/api/hashes", json={"sha256": sha, "list_type": "allow", "label": "Test Trusted"})
    r_alw = client.post("/api/scan", data={"file": (io.BytesIO(sample), "tool.txt")}).get_json()
    print("ALLOWLIST TEST:", r_alw["verdict"], r_alw["risk_score"])
    assert r_alw["verdict"] == "CLEAN" and r_alw["allowlisted"] is True
    client.delete(f"/api/hashes/{sha}")

    # 5. Authenticode real PE signer check (python.exe or explorer.exe)
    for cand in (r"C:\Windows\explorer.exe", r"C:\Windows\System32\notepad.exe"):
        if os.path.isfile(cand):
            with open(cand, "rb") as f:
                r_pe = client.post("/api/scan", data={"file": (io.BytesIO(f.read()), os.path.basename(cand))}).get_json()
            sig = (r_pe.get("pe_info") or {}).get("signature_info")
            print(f"AUTHENTICODE ({os.path.basename(cand)}):", sig)
            break

    # 6. CLI mode test
    with tempfile.TemporaryDirectory() as td:
        p_clean = os.path.join(td, "clean.txt")
        p_bad = os.path.join(td, "bad.pdf")
        p_json = os.path.join(td, "out.json")
        p_html = os.path.join(td, "out.html")
        with open(p_clean, "wb") as f:
            f.write(b"hello clean\n")
        with open(p_bad, "wb") as f:
            f.write(pdf_bad)
        c1 = subprocess.run([sys.executable, "app.py", "--scan", p_clean], capture_output=True, text=True)
        c2 = subprocess.run([sys.executable, "app.py", "--scan", p_bad, "--json", p_json, "--html", p_html], capture_output=True, text=True)
        print("CLI CLEAN exit:", c1.returncode, "| CLI BAD exit:", c2.returncode)
        assert c1.returncode == 0
        assert c2.returncode == 2
        assert os.path.isfile(p_json) and os.path.isfile(p_html)

    print("\nALL V2.0 TESTS PASSED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
