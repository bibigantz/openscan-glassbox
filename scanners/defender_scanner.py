from __future__ import annotations

import os
import re
import subprocess
import time
from typing import Optional

from .models import EngineResult, Evidence, Finding

DEFENDER_PATHS = [
    r"C:\Program Files\Windows Defender\MpCmdRun.exe",
    os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe"),
]


def find_defender_cli() -> Optional[str]:
    for p in DEFENDER_PATHS:
        if os.path.isfile(p):
            return p
    return None


def scan_defender(file_path: str, enabled: bool = False) -> EngineResult:
    t0 = time.perf_counter()
    if not enabled:
        return EngineResult(
            engine="Windows Defender (Local Offline AV)",
            status="skipped",
            duration_ms=0.0,
            summary="Disabled by user (enable checkbox to include local Defender AV scan).",
        )

    cli = find_defender_cli()
    if not cli:
        return EngineResult(
            engine="Windows Defender (Local Offline AV)",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="MpCmdRun.exe not found on this machine.",
        )

    try:
        # -ScanType 3 = custom single file scan, -DisableRemediation = report only, never delete
        proc = subprocess.run(
            [cli, "-Scan", "-ScanType", "3", "-File", file_path, "-DisableRemediation"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        combined = "\n".join(x for x in (stdout, stderr) if x)

        # Exit code 2 = threat found; 0 = clean
        if proc.returncode == 2 or "found" in stdout.lower() and "no threats" not in stdout.lower():
            threat_match = re.search(r"Threat\s*:\s*(.+)", combined, re.IGNORECASE)
            threat_name = threat_match.group(1).strip() if threat_match else "Detected Threat (see raw output)"
            return EngineResult(
                engine="Windows Defender (Local Offline AV)",
                status="completed",
                duration_ms=(time.perf_counter() - t0) * 1000,
                summary=f"THREAT DETECTED: {threat_name}",
                findings=[Finding(
                    check_id="AV-DEFENDER",
                    engine="Windows Defender (Local Offline AV)",
                    title=f"Windows Defender Detection: {threat_name}",
                    severity="CRITICAL",
                    category="Local Antivirus Signature",
                    description="Local offline Windows Defender engine flagged this file as malicious.",
                    evidence=[
                        Evidence(label="Threat Name", value=threat_name),
                        Evidence(label="Exit Code", value=str(proc.returncode)),
                        Evidence(label="Raw MpCmdRun Output", value=combined[:600]),
                    ],
                    recommendation="Quarantine or delete the file; cross-reference with the transparent Glass-Box findings above.",
                )],
                metadata={"exit_code": proc.returncode, "threat": threat_name},
            )

        return EngineResult(
            engine="Windows Defender (Local Offline AV)",
            status="completed",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="No threats detected by local Windows Defender.",
            findings=[Finding(
                check_id="AV-PASS",
                engine="Windows Defender (Local Offline AV)",
                title="Windows Defender: No Threats Found",
                severity="PASS",
                category="Local Antivirus Signature",
                description="Local offline Windows Defender scan completed with 0 detections.",
                evidence=[Evidence(label="MpCmdRun Output", value=combined[:300] or "Exit code 0")],
            )],
            metadata={"exit_code": proc.returncode},
        )
    except subprocess.TimeoutExpired:
        return EngineResult(
            engine="Windows Defender (Local Offline AV)",
            status="error",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="Windows Defender scan timed out (30s).",
        )
    except Exception as exc:
        return EngineResult(
            engine="Windows Defender (Local Offline AV)",
            status="error",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary=f"Defender invocation error: {exc}",
        )
