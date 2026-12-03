import io
import os
import struct
import subprocess
import tempfile

from app import app


def build_minimal_iso9660(filename: str, content: bytes) -> bytes:
    """Build a valid minimal ISO-9660 image in memory containing a single file."""
    SECTOR = 2048
    # Layout:
    # Sectors 0..15: system area (zeros)
    # Sector 16: Primary Volume Descriptor (PVD)
    # Sector 17: Volume Descriptor Set Terminator
    # Sector 18: Root Directory
    # Sector 19+: File content
    file_lba = 19
    file_size = len(content)
    iso_name = (filename.upper() + ";1").encode("ascii")

    def make_dir_rec(lba: int, size: int, flags: int, name_bytes: bytes) -> bytes:
        rec_len = 33 + len(name_bytes)
        if rec_len % 2 == 1:
            rec_len += 1
        rec = bytearray(rec_len)
        rec[0] = rec_len
        rec[2:6] = struct.pack("<I", lba)
        rec[6:10] = struct.pack(">I", lba)
        rec[10:14] = struct.pack("<I", size)
        rec[14:18] = struct.pack(">I", size)
        rec[25] = flags
        rec[32] = len(name_bytes)
        rec[33:33 + len(name_bytes)] = name_bytes
        return bytes(rec)

    dot_rec = make_dir_rec(18, SECTOR, 0x02, b"\x00")
    dotdot_rec = make_dir_rec(18, SECTOR, 0x02, b"\x01")
    file_rec = make_dir_rec(file_lba, file_size, 0x00, iso_name)
    root_dir = (dot_rec + dotdot_rec + file_rec).ljust(SECTOR, b"\x00")

    pvd = bytearray(SECTOR)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[40:72] = b"TEST_ISO_VOL".ljust(32, b" ")
    pvd[156:190] = make_dir_rec(18, SECTOR, 0x02, b"\x00")[:34]

    term = bytearray(SECTOR)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1

    file_sectors = content.ljust(((len(content) + SECTOR - 1) // SECTOR) * SECTOR, b"\x00")
    return (b"\x00" * (16 * SECTOR)) + bytes(pvd) + bytes(term) + root_dir + file_sectors


def main():
    client = app.test_client()

    # 1. Test 5-line code_context + highlight on SCR-OBF (.ps1 with heavy backticks)
    ps_obf = (
        "# line 1 header\n"
        "# line 2 setup\n"
        "$cmd = 'p`o`w`e`r`s`h`e`l`l` `d`o`w`n`l`o`a`d` `t`e`s`t` `a`b`c`d`e`f`g`'\n"
        "Write-Host 'line 4'\n"
        "Write-Host 'line 5'\n"
    ).encode()
    r1 = client.post("/api/scan", data={"file": (io.BytesIO(ps_obf), "obf_test.ps1")}).get_json()
    obf_f = next((f for f in r1["findings"] if f["check_id"] == "SCR-OBF"), None)
    assert obf_f is not None, "Expected SCR-OBF finding"
    ctx_evs = [e for e in obf_f["evidence"] if e.get("code_context")]
    assert len(ctx_evs) >= 1 and len(ctx_evs[0]["code_context"]) == 5
    match_row = next(row for row in ctx_evs[0]["code_context"] if row["is_match"])
    assert match_row["line"] == 3 and match_row["highlight"] == "`"
    print("[OK] SCR-OBF 5-line code_context verified (line 3, highlight='`')")

    # 2. Test recursive in-memory ISO-9660 scanning (disk.iso -> BAD.PDF)
    pdf_bad = b"%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /J#61vaScript /JS (app.alert(1)) >> >>\nendobj\n%%EOF"
    iso_data = build_minimal_iso9660("BAD.PDF", pdf_bad)
    r2 = client.post("/api/scan", data={"file": (io.BytesIO(iso_data), "disk.iso")}).get_json()
    print("[OK] ISO RECURSIVE TREE:", [(n["path"], n["verdict"], n["risk_score"]) for n in r2["archive_tree"]])
    assert r2["verdict"] == "MALICIOUS"
    assert any(f.get("source_path") == "disk.iso -> BAD.PDF" and f["check_id"] == "PDF-OBF" for f in r2["findings"])

    # 3. Test recursive .7z scanning via bsdtar stream (bundle.7z -> inner.pdf)
    with tempfile.TemporaryDirectory() as td:
        inner_pdf = os.path.join(td, "inner.pdf")
        arc_7z = os.path.join(td, "bundle.7z")
        with open(inner_pdf, "wb") as f:
            f.write(pdf_bad)
        # Create a real 7z archive using Windows built-in bsdtar
        proc = subprocess.run(["tar", "-a", "-cf", arc_7z, "-C", td, "inner.pdf"], capture_output=True, text=True)
        if proc.returncode == 0 and os.path.isfile(arc_7z):
            with open(arc_7z, "rb") as f:
                r3 = client.post("/api/scan", data={"file": (io.BytesIO(f.read()), "bundle.7z")}).get_json()
            print("[OK] 7Z RECURSIVE TREE:", [(n["path"], n["verdict"], n["risk_score"]) for n in r3["archive_tree"]])
            assert r3["verdict"] == "MALICIOUS"
            assert any(f.get("source_path") == "bundle.7z -> inner.pdf" and f["check_id"] == "PDF-OBF" for f in r3["findings"])
        else:
            print("[INFO] tar -a -cf .7z not supported for creation on this system:", proc.stderr)

    print("\nALL V2.1 TESTS PASSED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
