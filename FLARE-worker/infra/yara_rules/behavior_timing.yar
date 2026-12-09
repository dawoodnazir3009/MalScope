import "pe"

rule MalScope_Potential_PE_Delay_And_Time_Checks : potential_malware timing static_indicator
{
    meta:
        description = "Imports a wait function and a timing function; review for delayed execution. Common in legitimate software."
        reference = "https://yara.readthedocs.io/en/stable/modules/pe.html"
    condition:
        pe.is_pe and
        (
            pe.imports(/^kernel(32|base)\.dll$/i, /^(Sleep|SleepEx|WaitForSingleObject(Ex)?)$/) or
            pe.imports(/^ntdll\.dll$/i, /^NtDelayExecution$/)
        ) and
        (
            pe.imports(/^kernel(32|base)\.dll$/i, /^(GetTickCount(64)?|QueryPerformanceCounter)$/) or
            pe.imports(/^winmm\.dll$/i, /^timeGetTime$/)
        )
}
