
rule ThreatLens_Suspicious_PowerShell_Execution : scripting execution
{
    meta:
        description = "Detects encoded PowerShell execution patterns"
        severity = "medium"
        confidence = "low"
        category = "suspicious_command"

    strings:
        $cmd1 = "powershell -enc" nocase
        $cmd2 = "powershell.exe -encodedcommand" nocase
        $cmd3 = "pwsh -encodedcommand" nocase

    condition:
        any of them
}

rule ThreatLens_Process_Injection_API_Cluster : process_injection
{
    meta:
        description = "Detects a combination of APIs commonly associated with process injection"
        severity = "medium"
        confidence = "low"
        category = "process_injection"

    strings:
        $api1 = "VirtualAllocEx" ascii
        $api2 = "WriteProcessMemory" ascii
        $api3 = "CreateRemoteThread" ascii

    condition:
        all of them
}
