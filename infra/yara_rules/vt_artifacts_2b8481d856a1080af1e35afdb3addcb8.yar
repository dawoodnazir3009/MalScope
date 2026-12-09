import "hash"

rule MalScope_VT_Artifacts_2b8481d856a1080af1e35afdb3addcb8 : virustotal artifact_match potential_malware
{
    meta:
        description = "VirusTotal-flagged sample hash or all selected artifact strings"
        sample_sha256 = "92730427321a1c4ccfc0d0580834daef98121efa9bb8963da332bfd6cf1fda8a"
        reference = "https://www.virustotal.com/gui/file/92730427321a1c4ccfc0d0580834daef98121efa9bb8963da332bfd6cf1fda8a"
    strings:
        $artifact_1 = "C:\\Users\\Public\\Documents\\CR433101.dat.exe" ascii wide
        $artifact_2 = "http://huskyhacks.dev" ascii wide
    condition:
        all of ($artifact_*) or hash.sha256(0, filesize) == "92730427321a1c4ccfc0d0580834daef98121efa9bb8963da332bfd6cf1fda8a"
}
