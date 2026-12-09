import "hash"

rule MalScope_VT_Artifacts_91b9d1c287fc2988cf495d3fd5f55fdc : virustotal artifact_match potential_malware
{
    meta:
        description = "VirusTotal-flagged sample hash or all selected artifact strings"
        sample_sha256 = "92730427321a1c4ccfc0d0580834daef98121efa9bb8963da332bfd6cf1fda8a"
        reference = "https://www.virustotal.com/gui/file/92730427321a1c4ccfc0d0580834daef98121efa9bb8963da332bfd6cf1fda8a"
    strings:
        $artifact_1 = "http://huskyhacks.dev" ascii wide
    condition:
        all of ($artifact_*) or hash.sha256(0, filesize) == "92730427321a1c4ccfc0d0580834daef98121efa9bb8963da332bfd6cf1fda8a"
}
