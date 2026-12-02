rule Embedded_Base64_PE_Executable {
    meta:
        author = "OpenScan Glass-Box"
        severity = "HIGH"
        category = "Payload Smuggling"
        description = "Contains a Base64-encoded Windows PE header ('TVqQAAMAAAA' decodes to 'MZ\\x90\\x00\\x03\\x00\\x00\\x00')."
        recommendation = "Decode the Base64 blob and scan the hidden PE executable."
    strings:
        $b64_mz1 = "TVqQAAMAAAA" ascii wide
        $b64_mz2 = "TVpQAAIAAAA" ascii wide
    condition:
        any of them
}

rule UPX_Packed_Executable {
    meta:
        author = "OpenScan Glass-Box"
        severity = "MEDIUM"
        category = "Packer"
        description = "Binary contains UPX packer signatures (UPX0/UPX1/UPX!). UPX is used by both legitimate tools and malware to compress payloads."
        recommendation = "Unpack with 'upx -d' in an isolated environment and re-scan the unpacked binary."
    strings:
        $mz   = { 4D 5A }
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX!" ascii
    condition:
        $mz at 0 and 2 of ($upx*)
}

rule Suspicious_Process_Injection_Strings {
    meta:
        author = "OpenScan Glass-Box"
        severity = "HIGH"
        category = "Process Injection"
        description = "Binary contains the classic Windows API triad used for remote process injection (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)."
        recommendation = "Analyze the binary's purpose; process injection is rarely needed by normal user applications."
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
    condition:
        all of them
}
