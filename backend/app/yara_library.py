from functools import lru_cache
import json
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from threading import Lock

import yara

from .core import settings
from .yara_bundle import RULE_FILENAME, compile_sources, read_sources, rules_revision, validate_sources


_edit_lock = Lock()


def rule_directory(scope):
    if scope == "local":
        return settings.yara_rules
    return Path(__file__).resolve().parents[2] / "FLARE-worker" / "infra" / "yara_rules"


@lru_cache(maxsize=128)
def rule_index(source):
    try:
        compiled = compile_sources({"preview.yar": source})
    except yara.Error as error:
        return [], str(error)
    return [{"name": rule.identifier, "tags": list(rule.tags),
             "description": str(rule.meta.get("description", ""))}
            for rule in compiled], None


def library_snapshot():
    groups = {}
    for scope in ("local", "flare"):
        sources = read_sources(rule_directory(scope))
        entries = []
        for filename, source in sources.items():
            rules, error = rule_index(source)
            entries.append({"filename": filename, "source": source, "version": rules_revision({filename: source}),
                            "rules": rules, "error": error})
        groups[scope] = {"revision": rules_revision(sources), "files": entries}
    return groups


def write_rule_file(path, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".yara-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(source.encode("utf-8"))
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def change_rule_file(scope, filename, source, previous_version):
    if not RULE_FILENAME.fullmatch(filename):
        raise ValueError("Use a simple .yar filename with letters, digits, dashes, or underscores.")
    directory = rule_directory(scope)
    path = directory / filename
    with _edit_lock:
        sources = read_sources(directory)
        exists = filename in sources
        if previous_version is None:
            if exists or path.exists() or path.is_symlink():
                raise FileExistsError("A rule file with this name already exists.")
        elif not exists or rules_revision({filename: sources[filename]}) != previous_version:
            raise FileExistsError("This rule file changed. Reload the library before editing it.")
        if source is None:
            path.unlink()
            return
        if not source.strip():
            raise ValueError("A rule file cannot be empty.")
        sources[filename] = source
        validate_sources(sources)
        rules, error = rule_index(source)
        if error or not rules:
            raise ValueError(error or "The file must declare at least one YARA rule.")
        write_rule_file(path, source)


def publish_virustotal_rule(sha256, artifacts):
    if not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise ValueError("Invalid sample SHA-256.")
    artifacts = sorted(set(artifacts))
    if not 1 <= len(artifacts) <= 12 or any(not valid_artifact(value) for value in artifacts):
        raise ValueError("Select between 1 and 12 valid artifacts.")
    rule_id = rules_revision({"sha256": sha256, "artifacts": artifacts})[:32]
    filename = f"vt_artifacts_{rule_id}.yar"
    patterns = "\n".join(f"        $artifact_{index} = {json.dumps(value)} ascii wide"
                         for index, value in enumerate(artifacts, 1))
    source = f'''import "hash"

rule MalScope_VT_Artifacts_{rule_id} : virustotal artifact_match potential_malware
{{
    meta:
        description = "VirusTotal-flagged sample hash or all selected artifact strings"
        sample_sha256 = "{sha256}"
        reference = "https://www.virustotal.com/gui/file/{sha256}"
    strings:
{patterns}
    condition:
        all of ($artifact_*) or hash.sha256(0, filesize) == "{sha256}"
}}
'''
    compile_sources({filename: source})
    with _edit_lock:
        pending = []
        for scope in ("local", "flare"):
            directory = rule_directory(scope)
            path = directory / filename
            sources = read_sources(directory)
            if path.is_symlink():
                raise FileExistsError(f"A different {scope} rule file already uses {filename}.")
            if sources.get(filename) == source:
                continue
            if path.exists():
                raise FileExistsError(f"A different {scope} rule file already uses {filename}.")
            validate_sources(sources | {filename: source})
            pending.append((scope, path))
        created = []
        try:
            for scope, path in pending:
                write_rule_file(path, source)
                created.append((scope, path))
        except OSError:
            for _, path in reversed(created):
                path.unlink(missing_ok=True)
            raise
    return {"filename": filename, "created": [scope for scope, _ in created]}


def valid_artifact(value):
    return isinstance(value, str) and 4 <= len(value) <= 256 and all(" " <= char <= "~" for char in value)


def artifact_choices(*results):
    seen = {}
    for result in results:
        indicators = (result or {}).get("indicators", {})
        for kind in ("url", "domain", "ipv4", "registry", "path"):
            for value in indicators.get(kind, []):
                if valid_artifact(value):
                    seen.setdefault(value, kind)
    return [{"kind": kind, "value": value} for value, kind in seen.items()]
