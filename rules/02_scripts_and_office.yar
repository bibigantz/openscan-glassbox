rule PowerShell_Download_Cradle_And_Exec {
    meta:
        author = "OpenScan Glass-Box"
        severity = "HIGH"
        category = "Script Dropper"
        description = "Combines PowerShell remote download primitives with in-memory execution (IEX / Invoke-Expression)."
        recommendation = "Decode and inspect the target URL and downloaded payload."
    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadData" ascii wide nocase
        $dl3 = "Net.WebClient" ascii wide nocase
        $ex1 = "Invoke-Expression" ascii wide nocase
        $ex2 = "IEX" ascii wide nocase
        $ex3 = "-EncodedCommand" ascii wide nocase
        $ex4 = "-enc " ascii wide nocase
    condition:
        any of ($dl*) and any of ($ex*)
}

rule PowerShell_AMSI_Bypass {
    meta:
        author = "OpenScan Glass-Box"
        severity = "CRITICAL"
        category = "Defense Evasion"
        description = "Contains known PowerShell AMSI (Antimalware Scan Interface) bypass strings."
        recommendation = "Treat as malicious evasion attempt."
    strings:
        $a1 = "AmsiUtils" ascii wide nocase
        $a2 = "amsiInitFailed" ascii wide nocase
        $a3 = "AmsiScanBuffer" ascii wide nocase
    condition:
        any of them
}

rule Suspicious_Office_Macro_Dropper {
    meta:
        author = "OpenScan Glass-Box"
        severity = "HIGH"
        category = "Office Macro Dropper"
        description = "Contains Office VBA auto-execution triggers combined with shell or download execution."
        recommendation = "Extract and review VBA macro code in an isolated environment."
    strings:
        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $auto3 = "Workbook_Open" ascii wide nocase
        $auto4 = "Auto_Open" ascii wide nocase
        $exec1 = "WScript.Shell" ascii wide nocase
        $exec2 = "powershell" ascii wide nocase
        $exec3 = "cmd.exe" ascii wide nocase
        $exec4 = "URLDownloadToFile" ascii wide nocase
        $exec5 = "CreateObject" ascii wide nocase
    condition:
        any of ($auto*) and any of ($exec*)
}

rule Suspicious_HTA_Script_Dropper {
    meta:
        author = "OpenScan Glass-Box"
        severity = "HIGH"
        category = "HTA Dropper"
        description = "HTML Application (HTA) invoking WScript.Shell or PowerShell to run OS commands."
        recommendation = "Do not execute untrusted HTA files."
    strings:
        $hta = "<hta:application" ascii wide nocase
        $s1  = "WScript.Shell" ascii wide nocase
        $s2  = "ActiveXObject" ascii wide nocase
        $s3  = "powershell" ascii wide nocase
    condition:
        $hta and any of ($s*)
}
