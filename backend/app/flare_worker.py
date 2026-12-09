import argparse
import hashlib
from ipaddress import IPv4Address, ip_address, ip_network
import json
import os
import ssl
import sys
import tempfile
import time
from pathlib import Path
from threading import Event, Thread
from urllib.parse import urlsplit

import httpx
from pydantic import TypeAdapter

from .analysis import inspect_sample
from .yara_bundle import YaraSync
from .flare_observations import Observation
from .flare_sysmon import read_sysmon


MAX_SAMPLE_BYTES = 50 * 1024**2
MAX_EVIDENCE_BYTES = 3 * 1024**2
LAB_IPV4_NETWORKS = tuple(ip_network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"))
observations_schema = TypeAdapter(list[Observation])


class VerificationError(ValueError):
    pass


def read_observations(directory, sha256):
    sysmon = directory / f"{sha256}.sysmon.json"
    evidence = sysmon if sysmon.is_file() else directory / f"{sha256}.json"
    if not evidence.is_file():
        return [], None, None
    with evidence.open("rb") as stream:
        content = stream.read(MAX_EVIDENCE_BYTES + 1)
    if len(content) > MAX_EVIDENCE_BYTES:
        raise ValueError("Observation file exceeds the size limit")
    if evidence == sysmon:
        events, note, scope = read_sysmon(content, sha256)
        return events, note, scope.model_dump(mode="json") if scope else None
    records = observations_schema.validate_json(content)
    if len(records) > 1000:
        raise ValueError("Observation file contains more than 1,000 entries")
    return [record.model_dump() for record in records], None, None


def analyze_job(client, job, rules, downloads):
    job_id, sha256 = int(job["job_id"]), job["sha256"]
    if len(sha256) != 64 or any(character not in "0123456789abcdef" for character in sha256):
        raise ValueError("Invalid sample digest received")
    if not 0 < job["size"] <= MAX_SAMPLE_BYTES:
        raise ValueError("Sample exceeds the worker's configured limit")
    digest = hashlib.sha256()
    received = 0
    downloads.mkdir(mode=0o700, parents=True, exist_ok=True)
    sample = downloads / sha256
    with tempfile.TemporaryDirectory(prefix=".incoming-", dir=downloads) as temporary:
        incoming = Path(temporary) / "sample"
        with incoming.open("xb") as output, client.stream(
            "GET", f"/worker/jobs/{job_id}/sample", headers={"X-Flare-Lease": job["lease"]},
        ) as response:
            response.raise_for_status()
            for chunk in response.iter_bytes():
                received += len(chunk)
                if received > job["size"]:
                    raise VerificationError("Sample exceeds its advertised size")
                digest.update(chunk)
                output.write(chunk)
        if received != job["size"] or digest.hexdigest() != sha256:
            raise VerificationError("Sample size or SHA-256 mismatch")
        mark_stage(client, job, "verified")
        os.chmod(incoming, 0o600)
        os.replace(incoming, sample)
        filename = job.get("original_filename")
        if isinstance(filename, str) and filename:
            metadata = Path(temporary) / "metadata.json"
            metadata.write_text(json.dumps({
                "original_filename": filename,
                "sha256": sha256,
                "job_id": job_id,
            }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.chmod(metadata, 0o600)
            os.replace(metadata, downloads / f"{sha256}.{job_id}.name.json")
    mark_stage(client, job, "analyzing")
    return inspect_sample(sample, job["kind"], rules)


def mark_stage(client, job, stage):
    client.post(
        f"/worker/jobs/{job['job_id']}/stage", json={"stage": stage}, headers={"X-Flare-Lease": job["lease"]},
    ).raise_for_status()


def poll(client, rules, evidence, downloads, yara_revision=None):
    if yara_revision is None:
        response = client.post("/worker/jobs/next")
    else:
        response = client.post("/worker/jobs/next", headers={"X-Yara-Revision": yara_revision, "X-Yara-Persisted": "1"})
    if response.status_code == 204:
        return False
    response.raise_for_status()
    job = response.json()
    report = {"sha256": job["sha256"], "outcome": "failed", "failure": "inspection"}
    try:
        analysis = analyze_job(client, job, rules, downloads)
        if yara_revision is not None:
            analysis["yara_revision"] = yara_revision
        try:
            observed, note, scope = read_observations(evidence, job["sha256"])
        except (OSError, ValueError):
            observed, note, scope = [], "The recorded telemetry file could not be imported.", None
        report.update(outcome="complete", analysis=analysis, observations=observed, observation_note=note, recording_scope=scope)
    except httpx.TransportError:
        raise
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 409:
            print(f"Job {job['job_id']}: cancelled or lease expired.", flush=True)
            return True
        if exc.response.status_code >= 500 or exc.response.status_code in {401, 403}:
            raise
        report["failure"] = "download"
        print(f"Job {job['job_id']}: sample download failed ({exc.response.status_code}).", file=sys.stderr)
    except VerificationError:
        report["failure"] = "verification"
        print(f"Job {job['job_id']}: sample verification failed.", file=sys.stderr)
    except Exception as exc:
        print(f"Job {job['job_id']}: analysis failed ({type(exc).__name__}).", file=sys.stderr)
    payload = json.dumps(report, ensure_ascii=False).encode("utf-8")
    complete = report["outcome"] == "complete"
    if len(payload) > 16 * 1024**2:
        complete = False
        payload = json.dumps({"sha256": job["sha256"], "outcome": "failed", "failure": "report_size"}).encode("utf-8")
        print(f"Job {job['job_id']}: report exceeds the size limit.", file=sys.stderr)
    try:
        if complete:
            mark_stage(client, job, "saving")
        client.post(f"/worker/jobs/{job['job_id']}/report", content=payload,
                    headers={"Content-Type": "application/json", "X-Flare-Lease": job["lease"]}).raise_for_status()
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code != 409:
            raise
        print(f"Job {job['job_id']}: cancelled or lease expired.", flush=True)
        return True
    print(f"Job {job['job_id']}: report sent.", flush=True)
    return True


def main():
    parser = argparse.ArgumentParser(description="Run the database-free MalScope FLARE worker.")
    parser.add_argument("--host", required=True, help="URL of the PC's FLARE listener")
    parser.add_argument("--ca", type=Path, help="Trusted listener PEM certificate for HTTPS")
    parser.add_argument("--rules", type=Path, default=Path("../infra/yara_rules"))
    parser.add_argument("--evidence", type=Path, default=Path("evidence"), help="Directory of recorded evidence files")
    parser.add_argument("--downloads", type=Path, default=Path.home() / "Downloads" / "MalScope-Quarantine")
    args = parser.parse_args()
    url = urlsplit(args.host)
    if url.scheme not in {"http", "https"} or not url.hostname or url.username is not None or url.query or url.fragment or url.path not in {"", "/"}:
        parser.error("Provide the listener URL, including its port.")
    if url.scheme == "http":
        try:
            address = ip_address(url.hostname)
        except ValueError:
            parser.error("HTTP requires a private IPv4 address.")
        if not isinstance(address, IPv4Address) or not any(address in network for network in LAB_IPV4_NETWORKS):
            parser.error("HTTP requires a private IPv4 address.")
    elif args.ca is None:
        parser.error("HTTPS requires --ca with the listener certificate.")
    token = os.environ.get("FLARE_WORKER_TOKEN", "")
    if len(token) < 32:
        parser.error("Set FLARE_WORKER_TOKEN to the shared worker token.")
    trust = ssl.create_default_context(cafile=str(args.ca)) if url.scheme == "https" else True
    with httpx.Client(
        base_url=args.host, verify=trust, trust_env=False, follow_redirects=False,
        headers={"Authorization": f"Bearer {token}"}, timeout=60,
    ) as client:
        print(f"FLARE worker polling {args.host}. Verified samples go to {args.downloads}.", flush=True)
        stop = Event()
        monitor = None
        try:
            from .flare_monitor import publish_guest
        except ModuleNotFoundError as exc:
            if exc.name != "psutil":
                raise
            print("FLARE monitor needs psutil. Sample analysis remains available.", file=sys.stderr)
        else:
            monitor = Thread(target=publish_guest, args=(client, stop), daemon=True)
            monitor.start()
        sync = YaraSync(args.rules)
        try:
            while True:
                try:
                    sync.refresh(client)
                    if not poll(client, sync.rules, args.evidence, args.downloads, sync.revision):
                        time.sleep(5)
                except httpx.HTTPStatusError as exc:
                    print(f"Host returned HTTP {exc.response.status_code}.", file=sys.stderr)
                    if exc.response.status_code in {401, 403, 422}:
                        return 1
                    if exc.response.status_code == 412:
                        time.sleep(1)
                        continue
                    time.sleep(10)
                except ValueError as exc:
                    print(f"FLARE rule sync failed: {exc}", file=sys.stderr, flush=True)
                    time.sleep(10)
                except httpx.TransportError as exc:
                    print(f"Host connection failed ({type(exc).__name__}). Retrying.", file=sys.stderr)
                    time.sleep(10)
        except KeyboardInterrupt:
            return 0
        finally:
            stop.set()
            if monitor is not None:
                monitor.join(timeout=6)


if __name__ == "__main__":
    raise SystemExit(main())
