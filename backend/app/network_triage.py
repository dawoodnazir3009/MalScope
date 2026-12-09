import csv
import json
import re
from collections import defaultdict
from datetime import datetime
from io import StringIO
from ipaddress import ip_address
from statistics import mean, median, pstdev
from urllib.parse import urlsplit
from uuid import UUID, uuid4, uuid5

from .network_indicators import destination_ip

DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
STIX_NAMESPACE = UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")


def parse_time(value):
    try:
        timestamp = datetime.fromisoformat(value)
    except (ValueError, TypeError):
        return None
    return timestamp if timestamp.tzinfo is not None else None


def periodic_connection(groups):
    patterns = []
    for (process, endpoint), frames in groups.items():
        times = sorted(frames)
        if len(times) < 5:
            continue
        intervals = [(end - start).total_seconds() for start, end in zip(times, times[1:])]
        typical = median(intervals)
        variation = pstdev(intervals) / mean(intervals)
        if typical >= 1 and variation <= .20:
            patterns.append({
                "process_guid": process, "endpoint": endpoint,
                "interval_seconds": round(typical, 2),
                "jitter_percent": round(100 * variation, 2),
                "evidence": [frames[timestamp] for timestamp in times],
            })
    return min(patterns, key=lambda item: (item["jitter_percent"], -len(item["evidence"])), default=None)


def network_triage(events: list[dict], reputation: dict) -> list[dict]:
    refs = defaultdict(list)
    series = defaultdict(lambda: defaultdict(dict))
    for index, event in enumerate(events, 1):
        if event.get("category") != "network":
            continue
        target = event.get("target", "")
        event_id = event.get("event_id")
        action = event.get("detail", "").split(" | ", 1)[0]
        if event_id == 22 or (event_id is None and action == "DNS query"):
            name = target.rstrip(".").lower()
            if DOMAIN.fullmatch(name):
                refs["domain-name", name].append(index)
        elif event.get("initiated") is not False and (event_id == 3 or (event_id is None and action == "Connection")):
            address = destination_ip(target)
            if not address:
                continue
            key = ("ipv4-addr" if ip_address(address).version == 4 else "ipv6-addr", address)
            refs[key].append(index)
            process = event.get("process_guid")
            timestamp = parse_time(event.get("timestamp"))
            if process and timestamp:
                series[key][process, target.casefold()].setdefault(timestamp, index)

    candidates = []
    for (kind, value), evidence in refs.items():
        rhythm = periodic_connection(series[kind, value])
        flagged = kind in {"ipv4-addr", "ipv6-addr"} and bool(reputation.get(value, {}).get("potential_malware"))
        score = (60 if flagged else 0) + (30 if rhythm else 0) + min(10, len(evidence))
        candidates.append({
            "kind": kind, "value": value, "evidence": evidence,
            "score": score, "periodicity": rhythm, "reputation_flagged": flagged, "source": "recorded",
        })
    return sorted(candidates, key=lambda item: (-item["score"], item["kind"], item["value"]))


def report_observables(candidates: list[dict], indicators: dict) -> list[dict]:
    result = list(candidates)
    seen = {(item["kind"], item["value"]) for item in candidates}
    for key, kind in (("domain", "domain-name"), ("ipv4", "ipv4-addr"), ("url", "url")):
        for value in indicators.get(key, []):
            if not isinstance(value, str):
                continue
            if kind == "domain-name":
                value = value.lower().rstrip(".")
                valid = DOMAIN.fullmatch(value)
            elif kind == "ipv4-addr":
                valid = destination_ip(value) == value and ":" not in value
            else:
                try:
                    parts = urlsplit(value)
                    valid = parts.scheme in {"http", "https"} and parts.hostname and parts.username is None
                except ValueError:
                    valid = False
                valid = valid and value.isascii() and all(32 < ord(char) < 127 for char in value)
            if not valid or (kind, value) in seen:
                continue
            seen.add((kind, value))
            result.append({
                "kind": kind, "value": value, "source": "static string",
                "score": "", "evidence": [], "periodicity": None, "reputation_flagged": "",
            })
    return result


def observable_csv(sha256: str, candidates: list[dict]) -> str:
    buffer = StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(["type", "value", "source", "triage_score", "evidence_ids", "interval_seconds", "jitter_percent", "reputation_flagged"])
    writer.writerow(["sha256", sha256, "sample", "", "", "", "", ""])
    for item in candidates:
        rhythm = item["periodicity"] or {}
        writer.writerow([
            item["kind"], item["value"], item["source"], item["score"], " ".join(map(str, item["evidence"])),
            rhythm.get("interval_seconds", ""), rhythm.get("jitter_percent", ""), item["reputation_flagged"],
        ])
    return buffer.getvalue()


def observable_stix(sha256: str, candidates: list[dict]) -> dict:
    def observable(kind, properties):
        canonical = json.dumps(properties, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return {
            "type": kind, "spec_version": "2.1",
            "id": f"{kind}--{uuid5(STIX_NAMESPACE, canonical)}", **properties,
        }

    objects = [observable("file", {"hashes": {"SHA-256": sha256}})]
    objects.extend(observable(item["kind"], {"value": item["value"]}) for item in candidates)
    return {"type": "bundle", "id": f"bundle--{uuid4()}", "objects": objects}
