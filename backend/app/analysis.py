import ipaddress
import json
import math
import re
from collections import Counter, deque
from datetime import UTC, datetime
from pathlib import Path

import pefile
import yara
from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_GRP_RET, CS_MODE_32, CS_MODE_64, Cs
from capstone.x86 import X86_INS_CALL, X86_INS_JMP, X86_OP_IMM, X86_OP_MEM, X86_REG_INVALID, X86_REG_RIP


from .yara_bundle import compile_sources, read_sources


API_KNOWLEDGE = json.loads(Path(__file__).with_name("windows_apis.json").read_text(encoding="utf-8"))
ASCII = re.compile(rb"[\x20-\x7e]{5,}")
UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
IOC_PATTERNS = {
    "url": re.compile(r"""https?://[^\s"'<>]+""", re.I),
    "ipv4": re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),
    "email": re.compile(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}", re.I),
    "domain": re.compile(r"\b(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,24}\b", re.I),
    "registry": re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\r\n]+", re.I),
    "path": re.compile(r"""\b[A-Z]:\\[^\r\n"'<>|]+""", re.I),
}


def inspect_strings(data):
    strings = {}
    indicators = {kind: set() for kind in IOC_PATTERNS}
    for label, expression, codec in (
        ("ascii", ASCII, "ascii"),
        ("utf16", UTF16, "utf-16-le"),
    ):
        strings[label] = []
        for index, match in enumerate(expression.finditer(data)):
            if index >= 3000:
                break
            value = match.group()[:1024].decode(codec)
            strings[label].append({"offset": match.start(), "value": value})
            for kind, pattern in IOC_PATTERNS.items():
                for indicator in pattern.findall(value):
                    if len(indicators[kind]) >= 500:
                        break
                    if kind == "ipv4":
                        try:
                            ipaddress.IPv4Address(indicator)
                        except ValueError:
                            continue
                    indicators[kind].add(indicator)
    return strings, {kind: sorted(values) for kind, values in indicators.items()}


def display_name(value):
    return value.decode("utf-8", errors="replace") if value else ""


def match_yara(data, rules_directory):
    if rules_directory is None:
        return []
    rules = rules_directory if isinstance(rules_directory, yara.Rules) else compile_sources(read_sources(rules_directory))
    return [
        {"rule": match.rule, "filename": match.namespace, "tags": match.tags, "description": match.meta.get("description", ""),
         **({"family": match.meta["family"]} if isinstance(match.meta.get("family"), str) else {})}
        for match in rules.match(data=data, timeout=10)
    ]


def inspect_resources(image):
    root = getattr(image, "DIRECTORY_ENTRY_RESOURCE", None)
    resources = []
    for category in getattr(root, "entries", []):
        for name in getattr(getattr(category, "directory", None), "entries", []):
            for language in getattr(getattr(name, "directory", None), "entries", []):
                if not hasattr(language, "data"):
                    continue
                entry = language.data.struct
                content = image.get_data(entry.OffsetToData, entry.Size)
                probabilities = [count / len(content) for count in Counter(content).values()]
                entropy = -sum(probability * math.log2(probability) for probability in probabilities)
                resources.append({
                    "type": str(category.name or category.id),
                    "name": str(name.name or name.id),
                    "language": language.id,
                    "size": entry.Size,
                    "entropy": round(entropy, 3),
                })
    return resources


def inspect_sample(path, kind, rules_directory=None):
    data = path.read_bytes()
    strings, indicators = inspect_strings(data)
    result = {
        "strings": strings, "indicators": indicators, "imports": [], "exports": [],
        "sections": [], "resources": [], "yara": match_yara(data, rules_directory),
    }
    if kind != "pe":
        return result
    image = pefile.PE(data=data)
    try:
        result["pe"] = {
            "machine": hex(image.FILE_HEADER.Machine),
            "timestamp": datetime.fromtimestamp(image.FILE_HEADER.TimeDateStamp, UTC).isoformat(),
            "entry_rva": image.OPTIONAL_HEADER.AddressOfEntryPoint,
            "image_base": image.OPTIONAL_HEADER.ImageBase,
            "subsystem": image.OPTIONAL_HEADER.Subsystem,
            "certificate_present": bool(image.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size)
            if len(image.OPTIONAL_HEADER.DATA_DIRECTORY) > 4 else False,
        }
        for section in image.sections:
            entropy = section.get_entropy()
            result["sections"].append({
                "name": display_name(section.Name.rstrip(b"\x00")),
                "rva": section.VirtualAddress,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "flags": hex(section.Characteristics),
                "entropy": round(entropy, 3),
                "high_entropy": entropy > 7,
            })
        for library in getattr(image, "DIRECTORY_ENTRY_IMPORT", []):
            for item in library.imports:
                name = display_name(item.name) or f"ordinal {item.ordinal}"
                info = API_KNOWLEDGE.get(name)
                if info is None and name.endswith(("A", "W")):
                    info = API_KNOWLEDGE.get(name[:-1])
                category, description = info if info else (None, None)
                result["imports"].append({
                    "dll": display_name(library.dll), "function": name, "address": item.address,
                    "category": category, "description": description, "review": bool(category),
                })
        exports = getattr(image, "DIRECTORY_ENTRY_EXPORT", None)
        if exports:
            result["exports"] = [
                {"name": display_name(item.name), "rva": item.address, "ordinal": item.ordinal}
                for item in exports.symbols
            ]
        result["imphash"] = image.get_imphash() or None
        result["resources"] = inspect_resources(image)
    finally:
        image.close()
    return result


def imported_addresses(image):
    return {
        item.address: f"{display_name(library.dll)}!{display_name(item.name) or item.ordinal}"
        for library in getattr(image, "DIRECTORY_ENTRY_IMPORT", [])
        for item in library.imports
    }


def imported_call(item, imports, mode):
    if not item.operands or item.operands[0].type != X86_OP_MEM:
        return None
    memory = item.operands[0].mem
    if memory.index != X86_REG_INVALID:
        return None
    if memory.base == X86_REG_RIP:
        return imports.get(item.address + item.size + memory.disp)
    if memory.base == X86_REG_INVALID:
        mask = 0xFFFFFFFF if mode == CS_MODE_32 else 0xFFFFFFFFFFFFFFFF
        return imports.get(memory.disp & mask)
    return None


def disassemble(path, address, count):
    image = pefile.PE(data=path.read_bytes(), fast_load=True)
    try:
        modes = {0x14C: CS_MODE_32, 0x8664: CS_MODE_64}
        mode = modes.get(image.FILE_HEADER.Machine)
        if mode is None:
            raise ValueError("Disassembly supports x86 and x64 PE images.")
        if address is None:
            text_section = next((section for section in image.sections if section.Name.rstrip(b"\x00") == b".text"), None)
            address = text_section.VirtualAddress if text_section else image.OPTIONAL_HEADER.AddressOfEntryPoint
        section = image.get_section_by_rva(address)
        if section is None or not section.Characteristics & 0x20000000:
            raise ValueError("Choose an RVA inside an executable section.")
        remaining = section.SizeOfRawData - (address - section.VirtualAddress)
        if remaining <= 0:
            raise ValueError("The selected RVA has no file-backed bytes.")
        content = image.get_data(address, min(count * 15, remaining))
        image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imports = imported_addresses(image)
        base = image.OPTIONAL_HEADER.ImageBase
        decoder = Cs(CS_ARCH_X86, mode)
        decoder.detail = True
        listing = []
        for item in decoder.disasm(content, base + address, count=count):
            api_name = imported_call(item, imports, mode) if item.id == X86_INS_CALL else None
            listing.append({
                "rva": item.address - base, "bytes": item.bytes.hex(" "),
                "mnemonic": item.mnemonic, "operands": item.op_str, "api": api_name,
            })
        return listing
    finally:
        image.close()


def executable_bytes(image, rva, count):
    if rva < 0:
        return b""
    section = image.get_section_by_rva(rva)
    if section is None or not section.Characteristics & 0x20000000:
        return b""
    remaining = section.SizeOfRawData - (rva - section.VirtualAddress)
    return image.get_data(rva, min(count, remaining)) if remaining > 0 else b""


def function_calls(image, decoder, start, known_functions, imports, mode, listing=None):
    base = image.OPTIONAL_HEADER.ImageBase
    pending = deque([start])
    visited = set()
    calls = []
    while pending and len(visited) < 200:
        current = pending.popleft()
        if current in visited:
            continue
        data = executable_bytes(image, current, 15 * (200 - len(visited)))
        for item in decoder.disasm(data, base + current, count=200 - len(visited)):
            site = item.address - base
            if site in visited or (site != start and site in known_functions):
                break
            visited.add(site)
            if listing is not None:
                listing.append({
                    "rva": site, "mnemonic": item.mnemonic, "operands": item.op_str,
                    "api": imported_call(item, imports, mode) if item.id == X86_INS_CALL else None,
                })
            operand = item.operands[0] if item.operands else None
            target = operand.imm - base if operand and operand.type == X86_OP_IMM else None
            if item.id == X86_INS_CALL:
                if target is not None and executable_bytes(image, target, 1):
                    calls.append((site, target, None))
                else:
                    name = imported_call(item, imports, mode)
                    if name:
                        calls.append((site, None, name))
            if item.group(CS_GRP_RET):
                break
            if item.group(CS_GRP_JUMP):
                if target is not None and (target == start or target not in known_functions):
                    pending.append(target)
                if item.id == X86_INS_JMP:
                    break
    return calls, len(visited) >= 200


def trace_function(path, rva):
    image = pefile.PE(data=path.read_bytes(), fast_load=True)
    try:
        mode = {0x14C: CS_MODE_32, 0x8664: CS_MODE_64}.get(image.FILE_HEADER.Machine)
        if mode is None or not executable_bytes(image, rva, 1):
            raise ValueError("Choose an executable RVA in an x86 or x64 PE.")
        image.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ])
        symbols = getattr(getattr(image, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])
        known = {image.OPTIONAL_HEADER.AddressOfEntryPoint, *(item.address for item in symbols[:1024] if not item.forwarder)}
        decoder = Cs(CS_ARCH_X86, mode)
        decoder.detail = True
        listing = []
        function_calls(image, decoder, rva, known, imported_addresses(image), mode, listing)
        return listing
    finally:
        image.close()


def build_call_graph(path, root=None):
    image = pefile.PE(data=path.read_bytes(), fast_load=True)
    try:
        mode = {0x14C: CS_MODE_32, 0x8664: CS_MODE_64}.get(image.FILE_HEADER.Machine)
        if mode is None:
            raise ValueError("Call graphs support x86 and x64 PE images.")
        image.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ])
        entry = image.OPTIONAL_HEADER.AddressOfEntryPoint
        names = {entry: "Entry point"}
        exports = getattr(getattr(image, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])
        for item in exports[:64]:
            if not item.forwarder:
                names.setdefault(item.address, display_name(item.name) or f"Export {item.ordinal}")
        if root is not None:
            if not executable_bytes(image, root, 1):
                raise ValueError("Choose an RVA inside an executable section.")
            names.setdefault(root, f"sub_{root:x}")
        pending = deque([root] if root is not None else (rva for rva in names if executable_bytes(image, rva, 1)))
        decoder = Cs(CS_ARCH_X86, mode)
        decoder.detail = True
        imports = imported_addresses(image)
        nodes = {}
        imported_nodes = set()
        edges = []
        scanned = set()
        truncated = len(exports) > 64
        while pending and len(scanned) < 64:
            rva = pending.popleft()
            if rva in scanned:
                continue
            scanned.add(rva)
            source = f"rva:{rva:x}"
            nodes[source] = {"id": source, "rva": rva, "name": names[rva]}
            calls, capped = function_calls(image, decoder, rva, names, imports, mode)
            truncated |= capped
            for site, target, imported in calls:
                if imported:
                    key = f"import:{imported}"
                    if key not in imported_nodes and len(imported_nodes) >= 96:
                        truncated = True
                        continue
                    imported_nodes.add(key)
                    nodes.setdefault(key, {"id": key, "rva": None, "name": imported})
                else:
                    key = f"rva:{target:x}"
                    if target not in names:
                        names[target] = f"sub_{target:x}"
                    if target not in scanned:
                        pending.append(target)
                edges.append({"source": source, "target": key, "site": site})
        return {
            "nodes": list(nodes.values()),
            "edges": [edge for edge in edges if edge["target"] in nodes],
            "truncated": bool(pending) or truncated,
        }
    finally:
        image.close()
