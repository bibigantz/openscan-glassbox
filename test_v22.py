import io
import json
import urllib.parse
import zipfile

from app import app


def make_zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for k, v in files.items():
            zf.writestr(k, v)
    return buf.getvalue()


def main():
    client = app.test_client()

    # 1. Whitelist from-file + live scan + refresh-policy
    sample = b"internal trusted script\n"
    r_add = client.post(
        "/api/hashes/from-file",
        data={"file": (io.BytesIO(sample), "internal_tool.ps1"), "list_type": "allow", "label": "Approved Internal Tool"},
    ).get_json()
    assert r_add["list_type"] == "allow"
    r_wl = client.post("/api/scan", data={"file": (io.BytesIO(sample), "internal_tool.ps1")}).get_json()
    assert r_wl["allowlisted"] is True and r_wl["verdict"] == "CLEAN" and r_wl["risk_score"] == 0
    assert r_wl["hash_policy"]["label"] == "Approved Internal Tool"
    print("[OK] Whitelist from-file & live badge metadata verified")

    # Remove from Whitelist and call refresh-policy
    client.delete(f"/api/hashes/{r_add['saved']}")
    r_ref = client.post(f"/api/scan/{r_wl['scan_id']}/refresh-policy").get_json()
    assert r_ref["allowlisted"] is False and r_ref["hash_policy"] is None
    print("[OK] Instant refresh-policy after removal verified")

    # 2. PDF Selective Sanitization -> re-scan CLEAN
    pdf_bad = b"%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /J#61vaScript /JS (app.alert(1)) >> >>\nendobj\n%%EOF"
    r_pdf = client.post("/api/scan", data={"file": (io.BytesIO(pdf_bad), "invoice.pdf")}).get_json()
    assert r_pdf["verdict"] == "MALICIOUS" and r_pdf["can_sanitize"] is True
    s_pdf = client.post(
        f"/api/scan/{r_pdf['scan_id']}/sanitize",
        json={"selected_check_ids": ["PDF-001", "PDF-003", "PDF-OBF"]},
    )
    assert s_pdf.status_code == 200
    clean_pdf_name = urllib.parse.unquote(s_pdf.headers["X-Sanitized-Filename"])
    actions_pdf = json.loads(urllib.parse.unquote(s_pdf.headers["X-Sanitized-Actions"]))
    r_pdf_clean = client.post("/api/scan", data={"file": (io.BytesIO(s_pdf.data), clean_pdf_name)}).get_json()
    print("[OK] PDF sanitized ->", clean_pdf_name, "| verdict:", r_pdf_clean["verdict"], "| actions:", actions_pdf)
    assert r_pdf_clean["verdict"] == "CLEAN"

    # 3. SVG Selective Sanitization -> re-scan CLEAN
    svg_bad = b'<svg xmlns="http://www.w3.org/2000/svg" onload="evil()"><' + b'script>alert(1)</' + b'script><circle r="5"/></svg>'
    r_svg = client.post("/api/scan", data={"file": (io.BytesIO(svg_bad), "icon.svg")}).get_json()
    s_svg = client.post(f"/api/scan/{r_svg['scan_id']}/sanitize", json={"selected_check_ids": ["SCR-WEB-001"]})
    r_svg_clean = client.post("/api/scan", data={"file": (io.BytesIO(s_svg.data), "icon_clean.svg")}).get_json()
    print("[OK] SVG sanitized -> verdict:", r_svg_clean["verdict"])
    assert r_svg_clean["verdict"] == "CLEAN"

    # 4. OOXML .docm Macro Removal -> renamed to .docx & CLEAN
    docm = make_zip({
        "[Content_Types].xml": "<Types>macroEnabled</Types>",
        "word/document.xml": "<w:document/>",
        "word/vbaProject.bin": b"AutoOpen WScript.Shell",
    })
    r_docm = client.post("/api/scan", data={"file": (io.BytesIO(docm), "report.docm")}).get_json()
    assert any(f["check_id"] == "OFF-101" for f in r_docm["findings"])
    s_docm = client.post(f"/api/scan/{r_docm['scan_id']}/sanitize", json={"selected_check_ids": ["OFF-101"]})
    clean_docm_name = urllib.parse.unquote(s_docm.headers["X-Sanitized-Filename"])
    assert clean_docm_name.endswith("_clean.docx")
    r_docm_clean = client.post("/api/scan", data={"file": (io.BytesIO(s_docm.data), clean_docm_name)}).get_json()
    print("[OK] DOCM sanitized ->", clean_docm_name, "| verdict:", r_docm_clean["verdict"])
    assert r_docm_clean["verdict"] == "CLEAN"

    # 5. ZIP with malicious inner PDF -> inner PDF removed -> CLEAN
    z_bad = make_zip({"readme.txt": "safe notes\n", "evil.pdf": pdf_bad})
    r_zip = client.post("/api/scan", data={"file": (io.BytesIO(z_bad), "bundle.zip")}).get_json()
    assert r_zip["verdict"] == "MALICIOUS"
    s_zip = client.post(f"/api/scan/{r_zip['scan_id']}/sanitize", json={"selected_check_ids": ["PDF-OBF"]})
    r_zip_clean = client.post("/api/scan", data={"file": (io.BytesIO(s_zip.data), "bundle_clean.zip")}).get_json()
    print("[OK] ZIP sanitized -> verdict:", r_zip_clean["verdict"])
    assert r_zip_clean["verdict"] == "CLEAN"

    # 6. PowerShell SCR-OBF backtick stripping
    ps_obf = b"$x = 'p`o`w`e`r`s`h`e`l`l` `t`e`s`t` `a`b`c`d`e`f`g`h`i`j`k`l`m`n`'\n"
    r_ps = client.post("/api/scan", data={"file": (io.BytesIO(ps_obf), "demo.ps1")}).get_json()
    s_ps = client.post(f"/api/scan/{r_ps['scan_id']}/sanitize", json={"selected_check_ids": ["SCR-OBF"]})
    assert b"`" not in s_ps.data
    print("[OK] PS1 SCR-OBF de-obfuscated cleanly")

    # 7. Private Key Redaction
    k_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
    k_ftr = "-----END RSA " + "PRIVATE KEY-----"
    key_data = f"{k_hdr}\nMIIEowIBAAKCAQEA...\n{k_ftr}\n".encode()
    r_key = client.post("/api/scan", data={"file": (io.BytesIO(key_data), "secret.key")}).get_json()
    s_key = client.post(f"/api/scan/{r_key['scan_id']}/sanitize", json={"selected_check_ids": ["KEY-001"]})
    r_key_clean = client.post("/api/scan", data={"file": (io.BytesIO(s_key.data), "secret_clean.key")}).get_json()
    print("[OK] Private Key redacted -> verdict:", r_key_clean["verdict"])
    assert r_key_clean["verdict"] == "CLEAN"

    # 8. Safe 1-char hash variation across PDF, DOCX, JSON, SVG, TXT -> zero new alerts!
    docx_clean = make_zip({"[Content_Types].xml": "<Types/>", "word/document.xml": "<w:document/>"})
    for fn, raw in [
        ("clean.pdf", b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"),
        ("clean.docx", docx_clean),
        ("clean.json", b'{"ok": true}'),
        ("clean.svg", b'<svg xmlns="http://www.w3.org/2000/svg"><circle r="4"/></svg>'),
        ("clean.txt", b"hello world\n"),
    ]:
        r = client.post("/api/scan", data={"file": (io.BytesIO(raw), fn)}).get_json()
        vh = client.post(f"/api/scan/{r['scan_id']}/vary-hash")
        assert vh.status_code == 200
        assert vh.headers["X-Old-Sha256"] != vh.headers["X-New-Sha256"]
        new_fn = urllib.parse.unquote(vh.headers["X-Sanitized-Filename"])
        act = urllib.parse.unquote(vh.headers["X-Sanitized-Actions"])
        r2 = client.post("/api/scan", data={"file": (io.BytesIO(vh.data), new_fn)}).get_json()
        print(f"[OK] Vary-Hash {fn:12s} -> {r2['verdict']:6s} score={r2['risk_score']} | {act}")
        assert r2["verdict"] == "CLEAN"

    # 9. Ablation / Isolation Set (1 file per finding + ONLY_NEW_HASH + CLEAN_ALL + 00_INDEX_SUMMARY.txt)
    r_abl = client.post(f"/api/scan/{r_pdf['scan_id']}/ablation-set", json={}).get_json()
    fnames = [x["filename"] for x in r_abl["files"]]
    print("[OK] Ablation Set files:", fnames)
    assert any("ONLY_NEW_HASH" in n for n in fnames)
    assert any("NO_PDF-001" in n for n in fnames)
    assert any("NO_PDF-003" in n for n in fnames)
    assert any("NO_PDF-OBF" in n for n in fnames)
    assert any("CLEAN_ALL" in n for n in fnames)
    assert "00_INDEX_SUMMARY.txt" in fnames

    r_abl_zip = client.post(f"/api/scan/{r_pdf['scan_id']}/ablation-set?format=zip", json={})
    assert r_abl_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_abl_zip.data), "r") as zf:
        assert set(zf.namelist()) == set(fnames)
    print("[OK] Ablation Set ZIP fallback verified")

    print("\nALL V2.2 SANITIZER, WHITELIST, VARY-HASH & ABLATION TESTS PASSED!")


if __name__ == "__main__":
    main()
