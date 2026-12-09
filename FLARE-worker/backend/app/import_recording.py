import argparse
from collections import Counter
from pathlib import Path
import re
import tempfile

from pydantic import TypeAdapter

from .flare_observations import Observation
from .flare_sysmon import MAX_EVIDENCE_BYTES, read_sysmon


def import_recording(recording: Path, sha256: str, destination: Path | None) -> str:
    sha256 = sha256.lower()
    if not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise ValueError("Enter a 64-character sample SHA-256.")
    with recording.open("rb") as stream:
        content = stream.read(MAX_EVIDENCE_BYTES + 1)
    if len(content) > MAX_EVIDENCE_BYTES:
        raise ValueError("Recording exceeds 3 MiB. Export a shorter time window.")
    events, note, scope = read_sysmon(content, sha256)
    if not events:
        raise ValueError(note)
    observations = TypeAdapter(list[Observation]).validate_python(events)
    counts = Counter(item.category for item in observations)
    lines = [note, "Observations: " + ", ".join(f"{kind} {count}" for kind, count in sorted(counts.items()))]
    if scope:
        lines.append(f"Recording window: {scope.window_start.isoformat()} to {scope.window_end.isoformat()}")
    if destination is not None:
        destination.mkdir(parents=True, exist_ok=True)
        output = destination / f"{sha256}.sysmon.json"
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=destination, prefix=".recording-", delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(content)
            try:
                output.hardlink_to(temporary)
            except FileExistsError:
                with output.open("rb") as stream:
                    if stream.read(MAX_EVIDENCE_BYTES + 1) != content:
                        raise ValueError(f"A different recording already exists at {output}.")
            lines.append(f"Ready for FLARE: {output}")
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Validate and stage an existing Sysmon export for MalScope.")
    parser.add_argument("recording", type=Path, help="Path to an existing Sysmon JSON export")
    parser.add_argument("--sha256", required=True, help="SHA-256 from the sample in MalScope")
    parser.add_argument("--stage", action="store_true", help="Place the verified recording in the worker evidence directory")
    parser.add_argument("--evidence-directory", type=Path, default=Path(__file__).resolve().parents[1] / "evidence")
    arguments = parser.parse_args()
    try:
        print(import_recording(arguments.recording, arguments.sha256, arguments.evidence_directory if arguments.stage else None))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Recording import failed: {error}\n")


if __name__ == "__main__":
    main()
