from __future__ import annotations

import datetime
import time
from typing import Any, Dict, List

from .models import EngineResult, Evidence, Finding, shannon_entropy

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False

SUSPICIOUS_API_GROUPS: Dict[str, Dict[str, Any]] = {
    "Process Injection / Hollowing": {
        "severity": "HIGH",
        "apis": {
            "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
            "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "QueueUserAPC", "SetThreadContext",
            "NtWriteVirtualMemory", "RtlCreateUserThread", "ResumeThread",
        },
    },
    "Anti-Debugging / Anti-VM": {
        "severity": "MEDIUM",
        "apis": {
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
            "OutputDebugStringA", "OutputDebugStringW", "GetTickCount", "QueryPerformanceCounter",
        },
    },
    "Credential / Secret Access": {
        "severity": "HIGH",
        "apis": {
            "CredEnumerateA", "CredEnumerateW", "CredReadA", "CredReadW",
            "LsaRetrievePrivateData", "CryptUnprotectData", "SamIConnect",
        },
    },
    "Keylogging / Screen Capture": {
        "severity": "HIGH",
        "apis": {
            "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState",
            "BitBlt", "GetDC", "GetForegroundWindow",
        },
    },
    "Network Download / Execution": {
        "severity": "MEDIUM",
        "apis": {
            "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA", "InternetOpenW",
            "InternetOpenUrlA", "InternetOpenUrlW", "WinHttpOpen", "WinExec",
            "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW",
        },
    },
    "Privilege Escalation / Service Manipulation": {
        "severity": "MEDIUM",
        "apis": {
            "AdjustTokenPrivileges", "OpenProcessToken", "OpenSCManagerA", "OpenSCManagerW",
            "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW",
        },
    },
}

PACKER_SECTION_NAMES = {
    "upx0", "upx1", "upx2", ".upx", ".aspack", ".adata", ".nsp0", ".nsp1",
    ".themida", ".vmp0", ".vmp1", ".mpress1", ".mpress2", ".petite", ".packed",
}


def scan_pe(data: bytes, true_type: str) -> EngineResult:
    t0 = time.perf_counter()
    if true_type != "pe":
        return EngineResult(
            engine="PE Executable Analysis",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="Not a Windows PE executable.",
        )
    if not PEFILE_AVAILABLE:
        return EngineResult(
            engine="PE Executable Analysis",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="pefile library is not installed.",
        )

    findings: List[Finding] = []
    meta: Dict[str, Any] = {}

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as exc:
        return EngineResult(
            engine="PE Executable Analysis",
            status="completed",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary=f"Malformed PE header: {exc}",
            findings=[Finding(
                check_id="PE-000",
                engine="PE Executable Analysis",
                title="Malformed / Corrupted PE Header",
                severity="HIGH",
                category="PE Structure",
                description=f"File starts with MZ/PE magic but failed structural parsing: {exc}. Malware sometimes corrupts headers to break analysis tools.",
                evidence=[Evidence(label="Parser Error", value=str(exc))],
            )],
        )

    try:
        # Basic PE metadata
        ts = pe.FILE_HEADER.TimeDateStamp
        compile_dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
        is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        is_64 = pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS
        imphash = ""
        try:
            imphash = pe.get_imphash()
        except Exception:
            pass

        sections_info = []
        rwx_sections = []
        high_ent_sections = []
        packer_sections = []

        for sec in pe.sections:
            name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
            sec_data = sec.get_data()
            ent = shannon_entropy(sec_data)
            chars = sec.Characteristics
            is_exec = bool(chars & 0x20000000)
            is_write = bool(chars & 0x80000000)
            is_read = bool(chars & 0x40000000)
            perms = f"{'R' if is_read else '-'}{'W' if is_write else '-'}{'X' if is_exec else '-'}"

            sections_info.append({
                "name": name,
                "virtual_address": f"0x{sec.VirtualAddress:08X}",
                "raw_size": sec.SizeOfRawData,
                "virtual_size": sec.Misc_VirtualSize,
                "entropy": ent,
                "permissions": perms,
            })

            if is_write and is_exec:
                rwx_sections.append((name, perms, ent, sec.PointerToRawData))
            if ent >= 7.2 and sec.SizeOfRawData > 512:
                high_ent_sections.append((name, ent, sec.SizeOfRawData, sec.PointerToRawData))
            if name.lower().strip() in PACKER_SECTION_NAMES:
                packer_sections.append((name, ent, sec.PointerToRawData))

        # 1. Known Packer Section Names
        if packer_sections:
            findings.append(Finding(
                check_id="PE-001",
                engine="PE Executable Analysis",
                title=f"Known Packer Section Name(s): {', '.join(s[0] for s in packer_sections)}",
                severity="HIGH",
                category="PE Packing",
                description="PE contains section names associated with executable packers/protectors (e.g., UPX, ASPack, Themida, VMProtect).",
                evidence=[
                    Evidence(label=f"Section '{n}'", value=f"Entropy: {e:.2f}", offset=off)
                    for n, e, off in packer_sections
                ],
                recommendation="Unpack the binary before further analysis or verify publisher trust.",
            ))

        # 2. RWX Sections
        if rwx_sections:
            findings.append(Finding(
                check_id="PE-002",
                engine="PE Executable Analysis",
                title=f"Writable AND Executable (RWX) PE Section(s): {', '.join(s[0] for s in rwx_sections)}",
                severity="HIGH",
                category="PE Memory Permissions",
                description="Sections marked both Writable and Executable allow self-modifying code, unpacking stubs, or shellcode execution in memory.",
                evidence=[
                    Evidence(label=f"Section '{n}'", value=f"Permissions: {p}, Entropy: {e:.2f}", offset=off)
                    for n, p, e, off in rwx_sections
                ],
            ))

        # 3. High Entropy Sections
        if high_ent_sections:
            findings.append(Finding(
                check_id="PE-003",
                engine="PE Executable Analysis",
                title=f"High-Entropy PE Section(s) (>= 7.2): {', '.join(s[0] for s in high_ent_sections)}",
                severity="MEDIUM",
                category="PE Packing",
                description="One or more PE sections have very high Shannon entropy, strongly indicating compressed, packed, or encrypted code/data.",
                evidence=[
                    Evidence(label=f"Section '{n}'", value=f"Entropy: {e:.4f}, Raw Size: {sz:,} bytes", offset=off)
                    for n, e, sz, off in high_ent_sections
                ],
            ))

        # 4. Suspicious Imports
        imported_apis = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("ascii", errors="ignore") if entry.dll else ""
                for imp in entry.imports:
                    if imp.name:
                        api_name = imp.name.decode("ascii", errors="ignore")
                        imported_apis.append((dll_name, api_name))

        api_set = {api for _, api in imported_apis}
        for group_name, cfg in SUSPICIOUS_API_GROUPS.items():
            matched = sorted(api_set.intersection(cfg["apis"]))
            # Trigger on >= 2 APIs in a group (or >= 1 for very specific injection/credential APIs)
            threshold = 2 if group_name in ("Anti-Debugging / Anti-VM", "Privilege Escalation / Service Manipulation") else 1
            if len(matched) >= threshold:
                findings.append(Finding(
                    check_id=f"PE-IMP-{group_name[:4].upper()}",
                    engine="PE Executable Analysis",
                    title=f"Suspicious PE Imports: {group_name} ({len(matched)} APIs)",
                    severity=cfg["severity"],
                    category="PE Imports",
                    description=f"The executable imports Windows APIs commonly used for {group_name.lower()}.",
                    evidence=[
                        Evidence(label="Matched APIs", value=", ".join(matched)),
                    ],
                ))

        # 5. Authenticode Digital Signature Check + Real PKCS#7 Signer Certificate Parsing
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        has_signature = sec_dir.VirtualAddress != 0 and sec_dir.Size != 0
        sig_info = None
        if not has_signature:
            findings.append(Finding(
                check_id="PE-004",
                engine="PE Executable Analysis",
                title="Unsigned PE Executable (No Authenticode Signature)",
                severity="LOW",
                category="Code Signing",
                description="This Windows executable does not contain an Authenticode digital signature.",
                evidence=[Evidence(label="Security Directory", value="VirtualAddress=0x0, Size=0")],
                score_impact=5,
            ))
        else:
            # Parse WIN_CERTIFICATE -> PKCS#7 SignedData (offset + 8 skips dwLength, wRevision, wCertificateType)
            try:
                from cryptography.hazmat.primitives.serialization import pkcs7
                sec_off = sec_dir.VirtualAddress
                sec_len = sec_dir.Size
                if sec_off + 8 < len(data):
                    pkcs7_blob = data[sec_off + 8:min(len(data), sec_off + sec_len)]
                    certs = pkcs7.load_der_pkcs7_certificates(pkcs7_blob)
                    if certs:
                        # Prefer leaf/publisher cert (usually first non-CA or first cert)
                        leaf = certs[0]
                        now_utc = datetime.datetime.now(tz=datetime.timezone.utc)
                        nb = leaf.not_valid_before_utc if hasattr(leaf, "not_valid_before_utc") else leaf.not_valid_before.replace(tzinfo=datetime.timezone.utc)
                        na = leaf.not_valid_after_utc if hasattr(leaf, "not_valid_after_utc") else leaf.not_valid_after.replace(tzinfo=datetime.timezone.utc)
                        expired = now_utc > na
                        sig_info = {
                            "subject": leaf.subject.rfc4514_string(),
                            "issuer": leaf.issuer.rfc4514_string(),
                            "not_before": nb.strftime("%Y-%m-%d"),
                            "not_after": na.strftime("%Y-%m-%d"),
                            "expired": expired,
                            "chain_length": len(certs),
                        }
                        findings.append(Finding(
                            check_id="PE-SIGN-EXP" if expired else "PE-SIGN",
                            engine="PE Executable Analysis",
                            title=(
                                f"Authenticode Signature Present (Certificate Expired {sig_info['not_after']})"
                                if expired else f"Authenticode Signature Present ({sig_info['subject'][:80]})"
                            ),
                            severity="LOW" if expired else "INFO",
                            category="Code Signing",
                            description=(
                                "Extracted the embedded Authenticode PKCS#7 certificate from the PE Security Directory."
                            ),
                            evidence=[
                                Evidence(label="Publisher (Subject)", value=sig_info["subject"]),
                                Evidence(label="Issuer", value=sig_info["issuer"]),
                                Evidence(label="Validity", value=f"{sig_info['not_before']} -> {sig_info['not_after']} ({'EXPIRED' if expired else 'Valid'})"),
                                Evidence(label="Certificate Chain", value=f"{len(certs)} certificate(s)"),
                            ],
                            score_impact=3 if expired else 0,
                        ))
            except Exception as sig_exc:
                sig_info = {"parse_error": str(sig_exc)}

        # 6. TLS Callbacks
        if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
            cb_addr = getattr(pe.DIRECTORY_ENTRY_TLS.struct, "AddressOfCallBacks", 0)
            if cb_addr:
                findings.append(Finding(
                    check_id="PE-005",
                    engine="PE Executable Analysis",
                    title="PE Contains TLS Callbacks (Pre-EntryPoint Execution)",
                    severity="MEDIUM",
                    category="PE Anti-Analysis",
                    description="Thread Local Storage (TLS) callbacks execute before the main entry point; malware uses them to run anti-debug checks early.",
                    evidence=[Evidence(label="AddressOfCallBacks", value=f"0x{cb_addr:08X}")],
                ))

        # 7. Timestamp Anomaly
        now_utc = datetime.datetime.now(tz=datetime.timezone.utc)
        if compile_dt.year < 1995 or compile_dt > now_utc + datetime.timedelta(days=7):
            findings.append(Finding(
                check_id="PE-006",
                engine="PE Executable Analysis",
                title=f"Anomalous PE Compile Timestamp ({compile_dt.strftime('%Y-%m-%d')})",
                severity="LOW",
                category="PE Metadata",
                description="The PE header compile timestamp is in the future or unrealistically old, which may indicate timestomping or deliberate stripping.",
                evidence=[Evidence(label="TimeDateStamp", value=f"{compile_dt.isoformat()} (0x{ts:08X})")],
                score_impact=4,
            ))

        # 8. Overlay data
        overlay_offset = pe.get_overlay_data_start_offset()
        overlay_size = len(data) - overlay_offset if overlay_offset is not None else 0
        if overlay_size > 10240 and not has_signature:
            ov_ent = shannon_entropy(data[overlay_offset:])
            findings.append(Finding(
                check_id="PE-007",
                engine="PE Executable Analysis",
                title=f"Large Unsigned Overlay Appended ({overlay_size:,} bytes)",
                severity="MEDIUM",
                category="PE Overlay",
                description="Extra data is appended after the last PE section without a digital signature. Often used to store encrypted payloads or installer stubs.",
                evidence=[
                    Evidence(label="Overlay Offset", value=f"0x{overlay_offset:08X}", offset=overlay_offset),
                    Evidence(label="Overlay Size & Entropy", value=f"{overlay_size:,} bytes (Entropy: {ov_ent:.2f})"),
                ],
            ))

        meta = {
            "arch": "x64 (PE32+)" if is_64 else "x86 (PE32)",
            "is_dll": is_dll,
            "compile_time": compile_dt.isoformat(),
            "imphash": imphash,
            "signed": has_signature,
            "signature_info": sig_info,
            "section_count": len(sections_info),
            "sections": sections_info,
            "import_count": len(imported_apis),
            "overlay_size": overlay_size,
        }
    finally:
        pe.close()

    if not findings:
        findings.append(Finding(
            check_id="PE-PASS",
            engine="PE Executable Analysis",
            title="PE Structure & Imports Appear Normal",
            severity="PASS",
            category="PE Analysis",
            description="No packer sections, RWX sections, suspicious API groups, or structural anomalies were found.",
            evidence=[
                Evidence(label="Architecture", value=meta.get("arch", "")),
                Evidence(label="Imphash", value=meta.get("imphash", "N/A")),
            ],
        ))

    duration_ms = (time.perf_counter() - t0) * 1000
    return EngineResult(
        engine="PE Executable Analysis",
        status="completed",
        duration_ms=duration_ms,
        summary=f"{meta.get('arch')} | {meta.get('section_count')} sections | Signed: {'Yes' if meta.get('signed') else 'No'} | Imphash: {meta.get('imphash', 'N/A')[:12]}",
        findings=findings,
        metadata=meta,
    )
