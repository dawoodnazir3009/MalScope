from pathlib import Path

from app.analysis import inspect_sample, inspect_strings


def test_extracts_ascii_and_utf16_indicators():
    payload = b"https://example.test/ok 192.0.2.4 999.1.1.1\x00\xff"
    payload += "analyst@example.test".encode("utf-16-le")
    strings, indicators = inspect_strings(payload)
    assert strings["utf16"][0]["value"] == "analyst@example.test"
    assert indicators["url"] == ["https://example.test/ok"]
    assert indicators["ipv4"] == ["192.0.2.4"]
    assert indicators["email"] == ["analyst@example.test"]


def test_demo_rule_matches_harmless_fixture():
    root = Path(__file__).resolve().parents[2]
    report = inspect_sample(root / "docs/fixtures/harmless.js", "js", root / "infra/yara_rules")
    assert [match["rule"] for match in report["yara"]] == ["MalScope_Harmless_Demo"]
