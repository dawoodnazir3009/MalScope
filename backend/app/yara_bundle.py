import hashlib
import json
import re
from pathlib import Path
from tempfile import NamedTemporaryFile

import yara


RULE_FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,59}\.yar")
MAX_RULE_FILES = 64
MAX_RULE_BYTES = 64 * 1024
MAX_BUNDLE_BYTES = 1024 * 1024


def read_sources(directory):
    sources = {}
    for path in sorted(directory.glob("*.yar")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            with path.open("rb") as stream:
                content = stream.read(MAX_RULE_BYTES + 1)
        except FileNotFoundError:
            continue
        if len(content) > MAX_RULE_BYTES:
            raise ValueError(f"{path.name} exceeds the 64 KiB file limit.")
        sources[path.name] = content.decode("utf-8-sig")
    return sources


def validate_sources(sources):
    if not isinstance(sources, dict) or len(sources) > MAX_RULE_FILES:
        raise ValueError(f"A rule set can contain at most {MAX_RULE_FILES} files.")
    names = set()
    size = 0
    for name, source in sources.items():
        if not isinstance(name, str) or not RULE_FILENAME.fullmatch(name) or not isinstance(source, str):
            raise ValueError("Rule files must use simple .yar names and UTF-8 text.")
        stem = name[:-4].lower()
        if stem in names or re.fullmatch(r"con|prn|aux|nul|(?:com|lpt)[0-9]", stem):
            raise ValueError("The rule filename is reserved or conflicts with an existing filename.")
        names.add(stem)
        length = len(source.encode("utf-8"))
        if length > MAX_RULE_BYTES:
            raise ValueError("Each rule file must be 64 KiB or smaller.")
        size += length
    if size > MAX_BUNDLE_BYTES:
        raise ValueError("The combined rule set must be 1 MiB or smaller.")


def rules_revision(sources):
    content = json.dumps(sources, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(content).hexdigest()


def compile_sources(sources):
    validate_sources(sources)
    if sources:
        return yara.compile(sources=sources, includes=False)
    return yara.compile(source="private rule MalScope_empty_ruleset { condition: false }", includes=False)


class YaraSync:
    def __init__(self, bundled_directory):
        self.bundled_directory = bundled_directory
        self.synced_directory = bundled_directory / "synced"
        self.sources = None
        self.revision = None
        self.rules = bundled_directory

    def refresh(self, client):
        headers = {"If-None-Match": f'"{self.revision}"'} if self.revision else {}
        response = client.get("/worker/yara", headers=headers)
        if response.status_code == 304 and self.revision is not None:
            self.persist(self.sources, self.revision)
            return
        if response.status_code == 404 and self.revision is None:
            # A listener from an earlier release has no managed rule endpoint.
            self.rules = self.bundled_directory
            return
        response.raise_for_status()
        try:
            payload = response.json()
            sources = payload["files"]
            validate_sources(sources)
            revision = rules_revision(sources)
            if payload["revision"] != revision:
                raise ValueError("FLARE rule revision could not be verified.")
            compiled = compile_sources(sources)
        except (KeyError, TypeError, yara.Error) as error:
            raise ValueError("The listener supplied an invalid FLARE rule set.") from error
        self.persist(sources, revision)
        self.sources = sources
        self.revision = revision
        self.rules = compiled

    def persist(self, sources, revision):
        directory = self.synced_directory
        try:
            if directory.is_symlink():
                raise ValueError("The guest YARA sync directory cannot be a symbolic link.")
            directory.mkdir(parents=True, exist_ok=True)
            present = read_sources(directory)
            if rules_revision(present) == revision:
                return
            for name, source in sources.items():
                if present.get(name) == source:
                    continue
                path = directory / name
                if path.is_symlink():
                    raise ValueError("The guest YARA sync directory contains a symbolic link.")
                temporary = None
                try:
                    with NamedTemporaryFile(dir=directory, prefix=".yara-", delete=False) as stream:
                        temporary = Path(stream.name)
                        stream.write(source.encode("utf-8"))
                    temporary.replace(path)
                finally:
                    if temporary is not None:
                        temporary.unlink(missing_ok=True)
            for name in present.keys() - sources.keys():
                (directory / name).unlink(missing_ok=True)
            if rules_revision(read_sources(directory)) != revision:
                raise ValueError("The guest YARA files do not match the server revision.")
        except OSError as error:
            raise ValueError(f"Could not write synchronized rules to {directory}.") from error
