def parse_file_report(payload: dict) -> dict:
    attributes = payload["data"]["attributes"]
    raw_stats = attributes["last_analysis_stats"]
    if not isinstance(raw_stats, dict):
        raise ValueError("Invalid VirusTotal analysis statistics")
    stats = {label: count for label, count in raw_stats.items() if type(count) is int and count >= 0}
    engines = attributes.get("last_analysis_results") or {}
    classification = attributes.get("popular_threat_classification") or {}
    families = classification.get("popular_threat_name") or []
    date = attributes.get("last_analysis_date")
    return {
        "malicious": stats.get("malicious", 0),
        "total": sum(stats.values()),
        "stats": stats,
        "last_analysis_date": date if type(date) is int and 0 < date <= 253402300799 else None,
        "tags": [tag for tag in (attributes.get("tags") or []) if isinstance(tag, str)][:25],
        "detecting_engines": [name for name, result in engines.items()
                              if isinstance(result, dict) and result.get("category") == "malicious"][:15],
        "family_candidates": [
            {"name": entry["value"], "engines": entry["count"]}
            for entry in families[:5]
            if isinstance(entry, dict) and isinstance(entry.get("value"), str)
            and type(entry.get("count")) is int and entry["count"] > 0
        ],
    }
