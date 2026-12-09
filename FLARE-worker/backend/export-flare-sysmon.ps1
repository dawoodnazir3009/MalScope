param(
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$Sha256,
    [Parameter(Mandatory)][datetime]$Since,
    [datetime]$Until = (Get-Date),
    [string]$EvidenceDirectory = (Join-Path $PSScriptRoot 'evidence')
)

$ErrorActionPreference = 'Stop'
if ($Since -ge $Until) { throw 'Since must be earlier than Until.' }

$filter = @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1,3,5,7,11,12,13,14,22,23,26
    StartTime = $Since
    EndTime   = $Until
}
$allowedFields = @(
    'ProcessGuid', 'ParentProcessGuid', 'ProcessId', 'Hashes', 'Image', 'CommandLine',
    'ImageLoaded', 'Signature', 'SignatureStatus', 'TargetFilename', 'TargetObject',
    'EventType', 'Details', 'NewName', 'DestinationIp', 'DestinationHostname',
    'DestinationPort', 'Protocol', 'Initiated', 'QueryName', 'QueryStatus', 'QueryResults'
)
try {
    $events = @(Get-WinEvent -FilterHashtable $filter -Oldest -MaxEvents 5001)
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    $events = @()
}
if ($events.Count -gt 5000) { throw 'More than 5,000 events matched. Use a shorter time window.' }
$records = @(
    foreach ($event in $events) {
        [xml]$xml = $event.ToXml()
        $fields = @{}
        foreach ($field in $xml.Event.EventData.Data) {
            $name = $field.GetAttribute('Name')
            if ($name -in $allowedFields) {
                $value = [string]$field.InnerText
                $fields[$name] = $value.Substring(0, [Math]::Min(1024, $value.Length))
            }
        }
        @{
            id = $event.Id
            timestamp = $event.TimeCreated.ToUniversalTime().ToString('o')
            fields = $fields
        }
    }
)
$recording = @{
    channel = $filter.LogName
    window_start = $Since.ToUniversalTime().ToString('o')
    window_end = $Until.ToUniversalTime().ToString('o')
    requested_event_ids = $filter.Id
    events = $records
}
$json = ConvertTo-Json -InputObject $recording -Depth 6 -Compress
$encoding = [System.Text.UTF8Encoding]::new($false)
if ($encoding.GetByteCount($json) -gt 3MB) { throw 'Export exceeds 3 MB. Use a shorter time window.' }
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidenceDirectory)
New-Item -ItemType Directory -Path $destination -Force | Out-Null
$output = Join-Path $destination ($Sha256.ToLowerInvariant() + '.sysmon.json')
[System.IO.File]::WriteAllText($output, $json, $encoding)
Write-Output "Exported $($records.Count) Sysmon events to $output"
