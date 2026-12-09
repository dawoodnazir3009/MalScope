import sys

import httpx
import psutil

from .flare_telemetry import MAX_PROCESSES


def capture_guest():
    cpu_count = psutil.cpu_count() or 1
    rows = []
    count = 0
    for process in psutil.process_iter(["pid", "ppid", "name", "memory_info"], ad_value=None):
        count += 1
        if len(rows) >= MAX_PROCESSES:
            continue
        info = process.info
        try:
            cpu = min(100, round(process.cpu_percent() / cpu_count, 2)) if process.pid else None
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            cpu = None
        rows.append({
            "pid": info["pid"],
            "parent_pid": info["ppid"],
            "name": (info["name"] or "Unavailable")[:260],
            "cpu_percent": cpu,
            "memory_bytes": info["memory_info"].rss if info["memory_info"] else None,
        })
    memory = psutil.virtual_memory()
    return {
        "cpu_percent": psutil.cpu_percent(),
        "memory_bytes": memory.total - memory.available,
        "total_memory_bytes": memory.total,
        "process_count": count,
        "processes": rows,
    }


def publish_guest(client, stop):
    psutil.cpu_percent()
    last_error = None
    while not stop.is_set():
        try:
            response = client.post("/worker/telemetry", json=capture_guest(), timeout=5)
            response.raise_for_status()
            if last_error is not None:
                print("FLARE monitor is connected.", flush=True)
            last_error = None
        except (httpx.HTTPError, psutil.Error, OSError) as exc:
            status = f"HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
            if status != last_error:
                print(f"FLARE monitor could not publish ({status}).", file=sys.stderr)
            last_error = status
        if stop.wait(3):
            break
