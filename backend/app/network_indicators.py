import re
from ipaddress import IPv6Address, ip_address


RUN_KEY = re.compile(r"\\software\\microsoft\\windows\\currentversion\\run(?:once)?(?:\\|$)", re.I)
STARTUP_FOLDER = re.compile(r"\\start menu\\programs\\startup\\", re.I)


def destination_ip(target):
    if "%" in target:
        return None
    endpoint = re.fullmatch(r"\[([^\]]+)\]:(\d{1,5})", target)
    if endpoint is None:
        endpoint = re.fullmatch(r"([0-9.]+):(\d{1,5})", target)
    try:
        address = ip_address(endpoint[1] if endpoint else target)
        if endpoint and not 0 <= int(endpoint[2]) <= 65535:
            return None
    except ValueError:
        return None
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if not address.is_global or address.is_multicast or address.is_reserved:
        return None
    return str(address)


def recorded_signals(events):
    public_destinations = {}
    startup = []
    for index, event in enumerate(events, start=1):
        target = event.get("target", "")
        category = event.get("category")
        event_id = event.get("event_id")
        detail = event.get("detail", "")
        if category == "network" and event.get("initiated") is not False and (
            event_id == 3 or (event_id is None and detail.split(" | ", 1)[0] == "Connection")
        ):
            address = destination_ip(target)
            if address:
                public_destinations.setdefault(address, []).append(index)
        if category == "registry" and event_id == 13 and RUN_KEY.search(target):
            startup.append({"evidence": index, "target": target, "kind": "Run or RunOnce value set"})
        if category == "file" and event_id == 11 and STARTUP_FOLDER.search(target):
            startup.append({"evidence": index, "target": target, "kind": "Startup folder file created or overwritten"})
    return {
        "destinations": [{"ip": address, "evidence": refs} for address, refs in public_destinations.items()],
        "startup": startup,
    }


def parse_reputation(payload):
    details = payload["data"]["attributes"]
    stats = details["last_analysis_stats"]
    if not isinstance(stats, dict):
        raise ValueError("Invalid VirusTotal scan statistics")
    counts = {key: max(0, int(stats.get(key, 0))) for key in ("malicious", "suspicious", "harmless", "undetected")}
    engines = details.get("last_analysis_results", {})
    blocklists = [
        name for name, result in engines.items()
        if isinstance(result, dict) and result.get("method") == "blacklist"
        and result.get("category") in {"malicious", "suspicious"}
    ] if isinstance(engines, dict) else []
    return {
        "stats": counts,
        "potential_malware": bool(counts["malicious"] or counts["suspicious"]),
        "last_analysis_date": details.get("last_analysis_date"),
        "blocklist_engines": sorted(blocklists)[:10],
    }
