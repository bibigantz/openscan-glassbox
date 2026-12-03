# OpenScan Glass-Box — 100% Offline Transparent File Scanner

An open-source, **100% offline**, **Glass-Box** file scanner with an intuitive **Hebrew (RTL) & English (LTR)** Web UI — available as a **zero-dependency standalone Windows `.exe`**!

Unlike closed-source scanners (such as OPSWAT MetaDefender) that only return opaque verdicts, **OpenScan Glass-Box** shows you **exactly why a file failed**:
- Exact check ID, engine name, severity, and **transparent score math**
- Exact **byte offsets (`0x...`)** and **Hex + ASCII context dumps**
- Exact **script line numbers** and matched code lines
- Exact **YARA rule & string matches** (with a live in-browser YARA rule viewer & editor)

---

## Quick Start (Zero Dependencies)

1. Download **`OpenScan-GlassBox.exe`** from the [Releases](../../releases) page.
2. Double-click **`OpenScan-GlassBox.exe`**.
3. Your browser opens automatically at **http://127.0.0.1:5050**.
4. Switch between **עברית (RTL)** and **English (LTR)** anytime from the top bar.

> Everything runs **100% offline** — zero internet access, zero cloud uploads, zero Python or external libraries required.

### Documentation / מדריכים
- **[מדריך ונוהל שימוש מלא בעברית (עם צילומי מסך ודוגמאות)](USER_GUIDE_HE.md)**
- **[נוהל עדכון חוקי YARA לעמדות מנותקות (Air-Gap)](UPDATING_RULES.md)**

---

## Run From Source / Build Yourself

```powershell
pip install -r requirements.txt
python app.py
```

To rebuild the standalone `.exe`:
```powershell
build_exe.bat
```

---

## 12 Built-In Offline Scanning Engines

1. **Identity & Magic Bytes** — True file type vs. declared extension mismatch, double extensions (`.pdf.exe`), Unicode RLO (`U+202E`) spoofing, polyglot/appended payloads, MD5/SHA1/SHA256.
2. **YARA Rules Engine** — Compiles all `.yar`/`.yara` rules in `rules/` with exact offsets & hex dumps. View & add custom rules directly from the Web UI.
3. **PE Executable Analysis** — `.exe`, `.dll`, `.sys`, `.scr`: section entropy, RWX sections, packer names (UPX/Themida/VMProtect), suspicious API import groups, Authenticode signature, TLS callbacks, overlays, Imphash.
4. **Office & MSI Analysis** — `.docx`, `.xlsx`, `.pptx`, `.docm`, `.doc`, `.xls`, `.ppt`, `.msi`: VBA macros (`vbaProject.bin`/`Macros`), Remote Template Injection / Follina (`TargetMode="External"`), DDE/DDEAUTO, ActiveX, Equation Native, MSI CustomActions.
5. **PDF Structural Analysis** — `/JavaScript`, `/JS`, `/Launch`, `/OpenAction`, `/AA`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/JBIG2Decode`, `/URI` extraction, hex-obfuscated PDF keywords (`/J#61vaScript`).
6. **Archive Deep Inspection** — `.zip`, `.7z`, `.rar`, `.tar`, `.gz`, `.tgz`, `.xz`, `.apk`, `.jar`, `.aar`, `.whl`, `.nupkg`, `.odg`: Zip-Slip path traversal (`../`), Zip Bombs, encrypted entries, inner executables/scripts, ODF macros, NuGet `install.ps1`.
7. **Binary & Package Inspector** — `.pyc` (safe bytecode symbol inspection), `.chm` (ShortCut/ActiveX execution), `.iso` (MotW bypass `.lnk`/`.exe`/`AUTORUN.INF`), `.deb`/`.debb`, `.rpm`, `.swu` (CPIO), `.esd` (WIM/WLPWM), `.elf`/`.out`/`.bin`.
8. **Script & Source Analysis** — `.ps1`, `.bat`, `.cmd`, `.js`, `.py`, `.cs`, `.jsp`, `.html`, `.svg`, `.css`, `.xml`, `.pom`, `.yaml`, `.json`, `.md`, `.txt`: Base64 commands, download cradles, AMSI/Defender bypass, JSP webshells, C# P/Invoke, SVG/HTML XSS & HTML smuggling, Maven `exec-maven-plugin` & XXE, YAML RCE tags, `package.json` lifecycle hooks.
9. **Certificates & Keys** — `.crt`, `.cer`, `.pem`, `.der`, `.key`: X.509 expiration/weak hash/weak RSA/self-signed checks + unencrypted private key & hardcoded secret detection.
10. **PCAP Network Capture** — `.pcap`, `.pcapng`: packet count, cleartext credentials/Basic Auth, transferred PE executables, HTTP requests, scanner User-Agents.
11. **Entropy & IOC Extraction** — Shannon entropy + 32-chunk visual entropy chart, URLs, IPv4s, persistence registry keys, LOLBins, auto-decoded Base64 payloads.
12. **Optional Local Windows Defender CLI (`MpCmdRun.exe`)** — Offline single-file AV scan with `-DisableRemediation` (report-only, never deletes files).
