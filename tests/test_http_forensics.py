from __future__ import annotations

from pcapper.http import _normalize_host, analyze_http


def test_host_normalization_preserves_ipv6_literals() -> None:
    assert _normalize_host("[2001:db8::1]:8080") == "2001:db8::1"
    assert _normalize_host("EXAMPLE.COM:8080") == "example.com"


def test_file_discovery_errors_are_reported(tmp_path, monkeypatch) -> None:
    import pcapper.files

    def fail_file_discovery(*_args, **_kwargs):
        raise RuntimeError("fixture failure")

    monkeypatch.setattr(pcapper.files, "analyze_files", fail_file_discovery)

    result = analyze_http(tmp_path / "empty.pcap", packets=[], show_status=False)

    assert any(
        "HTTP file discovery failed: RuntimeError: fixture failure" in error
        for error in result.errors
    )
