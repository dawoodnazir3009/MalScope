import hashlib
import os
import tempfile
from pathlib import Path

import pefile
from fastapi import HTTPException

from .core import settings


def detect_kind(name, prefix, path):
    suffix = Path(name).suffix.lower()
    if suffix in {".exe", ".dll", ".sys"} and prefix.startswith(b"MZ"):
        try:
            image = pefile.PE(data=path.read_bytes(), fast_load=True)
            image.close()
        except pefile.PEFormatError as exc:
            raise HTTPException(415, "Invalid PE structure") from exc
        return "pe"
    archive_signatures = {
        ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
        ".7z": (b"7z\xbc\xaf\x27\x1c",),
        ".rar": (b"Rar!\x1a\x07",),
    }
    if suffix in archive_signatures and prefix.startswith(archive_signatures[suffix]):
        return "archive"
    if suffix in {".vbs", ".js", ".ps1", ".bat", ".cmd", ".py"}:
        codec = "utf-16" if prefix.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        try:
            with path.open(encoding=codec) as stream:
                while chunk := stream.read(65536):
                    if any(ord(char) < 32 and char not in "\t\r\n" for char in chunk):
                        raise ValueError("Binary control character")
        except ValueError as exc:
            raise HTTPException(415, "Invalid script text") from exc
        return suffix[1:]
    raise HTTPException(415, "Unsupported sample type or file signature")


def store_sample(source, original_name):
    directory = settings.quarantine
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = original_name.replace("\\", "/").rsplit("/", 1)[-1][:255]
    hashes = {key: hashlib.new(key) for key in ("md5", "sha1", "sha256")}
    size = 0
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            prefix = source.read(65536)
            chunk = prefix
            while chunk:
                size += len(chunk)
                if size > settings.max_upload_bytes:
                    raise HTTPException(413, "Sample exceeds the configured size limit")
                stream.write(chunk)
                for digest in hashes.values():
                    digest.update(chunk)
                chunk = source.read(65536)
            stream.close()
            if not size:
                raise HTTPException(400, "Sample is empty")
            kind = detect_kind(name, prefix, temporary)
            values = {key: value.hexdigest() for key, value in hashes.items()}
            os.chmod(temporary, 0o600)
            destination = directory / values["sha256"]
            if not destination.exists():
                os.replace(temporary, destination)
            return dict(**values, size=size, name=name, kind=kind)
        finally:
            stream.close()
            temporary.unlink(missing_ok=True)
