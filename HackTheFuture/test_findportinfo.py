"""
Tests for FindExploit core library (findportinfo.py).

Run with: python3 -m pytest test_findportinfo.py
"""

import os
import tempfile

import findportinfo


def test_resolve_binary_path_known_tool():
    """Should resolve nmap or searchsploit if present, or fall back to name."""
    result = findportinfo.resolve_binary_path("python3")
    assert result == "/opt/homebrew/bin/python3"


def test_get_fallback_service_name_known_port():
    """Well-known ports should resolve via socket DB."""
    assert "http" in findportinfo.get_fallback_service_name(80)


def test_get_fallback_service_name_unknown_port():
    """Unknown/unmapped port should return the fallback string."""
    assert findportinfo.get_fallback_service_name(999999) == "Unknown service"


def test_parse_nmap_xml_missing_file():
    """Non-existent XML file should return empty list without crashing."""
    assert findportinfo.parse_nmap_xml("/nonexistent/file.xml") == []


def test_parse_nmap_xml_truncated_file():
    """Malformed XML should be handled gracefully."""
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
        f.write("<root><broken")
        name = f.name
    try:
        assert findportinfo.parse_nmap_xml(name) == []
    finally:
        os.unlink(name)


def test_parse_nmap_xml_valid_service():
    """A valid XML with an open HTTP service should produce a search term."""
    xml_content = """<?xml version="1.0"?>
<nmaprun>
<host>
<status state="up"/>
<ports><port protocol="tcp" portid="80">
<state state="open"/>
<service name="http" product="Apache" version="2.4.49"/>
</port></ports>
</host>
</nmaprun>"""
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
        f.write(xml_content)
        name = f.name
    try:
        terms = findportinfo.parse_nmap_xml(name)
        assert "Apache 2.4" in terms
    finally:
        os.unlink(name)


def test_query_searchsploit_advanced_missing_binary():
    """searchsploit absent should return a helpful message, not crash."""
    result = findportinfo.query_searchsploit_advanced("apache", searchsploit_path="/no/such/binary")
    assert result is not None
    assert "searchsploit" in result.lower()


if __name__ == "__main__":
    # Simple runner if pytest isn't available.
    tests = [
        test_resolve_binary_path_known_tool,
        test_get_fallback_service_name_known_port,
        test_get_fallback_service_name_unknown_port,
        test_parse_nmap_xml_missing_file,
        test_parse_nmap_xml_truncated_file,
        test_parse_nmap_xml_valid_service,
        test_query_searchsploit_advanced_missing_binary,
    ]
    passed = 0
    for t in tests:
        try:
            t()
            print(f"PASS: {t.__name__}")
            passed += 1
        except Exception as e:
            print(f"FAIL: {t.__name__}: {e}")
    print(f"\n{passed}/{len(tests)} passed")
