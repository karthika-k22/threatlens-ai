rule ThreatLens_Suspicious_PowerShell_Execution
{
    meta:
        description = "Detects a known PowerShell execution command pattern"
        severity = "medium"
        category = "suspicious_command"

    strings:
        $cmd1 = "powershell -enc" nocase
        $cmd2 = "powershell.exe -encodedcommand" nocase

    condition:
        any of them
}
