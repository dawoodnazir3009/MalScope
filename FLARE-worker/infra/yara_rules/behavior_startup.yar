import "pe"

rule MalScope_Potential_PE_Run_Key_Write : potential_malware persistence static_indicator
{
    meta:
        description = "Contains a Windows Run or RunOnce path and imports a registry write function."
        reference = "https://yara.readthedocs.io/en/stable/modules/pe.html"
    strings:
        $run_key = /Microsoft\\Windows\\CurrentVersion\\Run(Once)?/ ascii wide nocase fullword
    condition:
        pe.is_pe and $run_key and
        pe.imports(/^(advapi32|kernelbase)\.dll$/i, /^RegSet(KeyValue|ValueEx)[AW]$/)
}

rule MalScope_Potential_Script_Run_Key_Write : potential_malware persistence static_indicator
{
    meta:
        description = "Contains a Windows Run or RunOnce path and a PowerShell registry write cmdlet."
    strings:
        $run_key = /Microsoft\\Windows\\CurrentVersion\\Run(Once)?/ ascii wide nocase fullword
        $write_key = /(New|Set)-ItemProperty/ ascii wide nocase fullword
    condition:
        filesize < 2MB and not pe.is_pe and $run_key and $write_key
}

rule MalScope_Potential_PE_Startup_Folder_Write : potential_malware persistence static_indicator
{
    meta:
        description = "Contains the Start Menu Startup path and imports a file copy, move, or write function."
    strings:
        $folder = "Start Menu\\Programs\\Startup" ascii wide nocase fullword
    condition:
        pe.is_pe and $folder and
        pe.imports(/^kernel(32|base)\.dll$/i, /^(CopyFile(Ex)?[AW]|MoveFile(Ex)?[AW]|WriteFile)$/)
}
