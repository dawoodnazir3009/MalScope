import json
from collections import defaultdict, deque

from .flare_observations import RecordingScope


EVENT_ACTIONS = {
    1: ("process", "Image", "Process started", ("Hashes", "CommandLine")),
    5: ("process", "Image", "Process exited", ()),
    7: ("image", "ImageLoaded", "Image loaded", ("Signature", "SignatureStatus")),
    11: ("file", "TargetFilename", "File created or overwritten", ()),
    12: ("registry", "TargetObject", "Registry object changed", ("EventType",)),
    13: ("registry", "TargetObject", "Registry value set", ("Details",)),
    14: ("registry", "TargetObject", "Registry object renamed", ("NewName",)),
    22: ("network", "QueryName", "DNS query", ("QueryStatus", "QueryResults")),
    23: ("file", "TargetFilename", "File deleted", ()),
    26: ("file", "TargetFilename", "File deleted", ()),
}
MAX_EVENTS = 5000
MAX_OBSERVATIONS = 1000
MAX_EVIDENCE_BYTES = 3 * 1024**2


def read_sysmon(content, sha256):
    source = json.loads(content)
    scope = RecordingScope.model_validate(source) if isinstance(source, dict) else None
    events = source.get("events") if isinstance(source, dict) else source
    observations, note = correlate_events(events, sha256)
    return observations, note, scope


def correlate_events(events, sha256):
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise ValueError("Expected a Sysmon event array with at most 5,000 records")
    records = []
    children = defaultdict(set)
    roots = set()
    for event in events:
        if not isinstance(event, dict) or type(event.get("id")) is not int:
            raise ValueError("Invalid Sysmon record")
        fields = event.get("fields")
        timestamp = event.get("timestamp")
        if not isinstance(fields, dict) or not isinstance(timestamp, str):
            raise ValueError("Invalid Sysmon event fields")
        if any(not isinstance(value, str) for value in fields.values()):
            raise ValueError("Expected Sysmon field values to be strings")
        guid = fields.get("ProcessGuid", "").casefold()
        if not guid:
            continue
        event_id = event["id"]
        records.append((timestamp, event_id, guid, fields))
        if event_id == 1:
            children[fields.get("ParentProcessGuid", "").casefold()].add(guid)
            hashes = {value.strip().casefold() for value in fields.get("Hashes", "").split(",")}
            if f"sha256={sha256}" in hashes:
                roots.add(guid)
    if not roots:
        return [], "Sysmon export contained no process creation event matching the sample SHA-256."
    scoped = set(roots)
    pending = deque(roots)
    while pending:
        for child in children[pending.popleft()] - scoped:
            scoped.add(child)
            pending.append(child)

    observations = []
    matched = 0
    for timestamp, event_id, guid, fields in sorted(records, key=lambda record: record[0]):
        if guid not in scoped:
            continue
        if event_id == 3:
            category, action = "network", "Connection"
            target = fields.get("DestinationIp") or fields.get("DestinationHostname", "")
            port = fields.get("DestinationPort")
            if target and port:
                target = f"[{target}]:{port}" if ":" in target else f"{target}:{port}"
            extras = ("Protocol", "DestinationHostname")
        elif event_id in EVENT_ACTIONS:
            category, target_field, action, extras = EVENT_ACTIONS[event_id]
            target = fields.get(target_field, "")
        else:
            continue
        if not target:
            continue
        matched += 1
        if len(observations) < MAX_OBSERVATIONS:
            detail = " | ".join([action, *(fields[key] for key in extras if fields.get(key))])
            process_id = fields.get("ProcessId", "")
            pid = int(process_id) if process_id.isascii() and process_id.isdecimal() and len(process_id) <= 10 else None
            parent_guid = fields.get("ParentProcessGuid", "").casefold()
            initiated = fields.get("Initiated", "").strip().lower() if event_id == 3 else ""
            observations.append({
                "category": category, "timestamp": timestamp[:64], "target": target[:1024],
                "detail": detail[:1024], "source": "sysmon",
                "process_guid": guid[:64],
                "parent_process_guid": parent_guid[:64] if parent_guid in scoped else None,
                "process_id": pid if pid is not None and pid <= 4294967295 else None,
                "event_id": event_id,
                "initiated": initiated == "true" if initiated in {"true", "false"} else None,
            })
    note = f"Matched {matched} Sysmon events across {len(scoped)} processes."
    if matched > MAX_OBSERVATIONS:
        note += " Showing the first 1,000 observations."
    return observations, note
