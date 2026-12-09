from collections import Counter
from math import log2
from os import fstat
from pathlib import Path


def read_hex_window(path: Path, offset: int, length: int) -> dict:
    with path.open("rb") as stream:
        size = fstat(stream.fileno()).st_size
        stream.seek(min(offset, size))
        data = stream.read(length)
    return {"size": size, "offset": min(offset, size), "hex": data.hex()}


def shannon_entropy(counts: Counter, total: int) -> float | None:
    if not total:
        return None
    return round(-sum((count / total) * log2(count / total) for count in counts.values()), 3)


def file_entropy(path: Path) -> dict:
    with path.open("rb") as stream:
        size = fstat(stream.fileno()).st_size
        block_size = max(256, (size + 255) // 256)
        blocks = []
        file_counts = Counter()
        for offset in range(0, size, block_size):
            data = stream.read(block_size)
            if not data:
                break
            counts = Counter(data)
            file_counts.update(counts)
            blocks.append({"offset": offset, "length": len(data), "entropy": shannon_entropy(counts, len(data))})
    return {"size": size, "block_size": block_size, "blocks": blocks,
            "file_entropy": shannon_entropy(file_counts, file_counts.total())}


def packing_assessment(kind: str, analysis: dict | None) -> dict:
    if kind != "pe":
        return {"label": "Not applicable", "reason": "Packing assessment is available for Windows PE files."}
    if not analysis or not analysis.get("sections"):
        return {"label": "Undetermined", "reason": "A saved PE section analysis is required."}

    sections = analysis["sections"]
    names = {section["name"].lower() for section in sections}
    markers = {".aspack", ".themida", ".vmp0", ".mpress1", ".mpress2"} & names
    if {"upx0", "upx1"} <= names:
        markers.update({"upx0", "upx1"})
    if markers:
        return {"label": "Likely packed", "reason": "Packer-associated section names: " + ", ".join(sorted(markers))}

    executable = [section for section in sections if int(section["flags"], 16) & 0x20000000 and section["raw_size"] >= 4096]
    high = [section for section in executable if section["entropy"] >= 7.2]
    entry = analysis.get("pe", {}).get("entry_rva")
    if high:
        section = high[0]
        contains_entry = any(
            entry is not None and candidate["rva"] <= entry < candidate["rva"] + candidate["virtual_size"]
            for candidate in high
        )
        if contains_entry:
            return {"label": "Likely packed", "reason": "The entry point is inside a high-entropy executable section."}
        return {"label": "Undetermined", "reason": f"Executable section {section['name']} has high entropy ({section['entropy']})."}
    if executable and all(section["entropy"] < 7 for section in executable):
        return {"label": "Likely unpacked", "reason": "No known section markers or high entropy in executable sections of at least 4 KiB."}
    return {"label": "Undetermined", "reason": "Executable section evidence is insufficient for a packing assessment."}
