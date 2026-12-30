from __future__ import annotations

from pathlib import Path


import pcapper.tls as tls
from pcapper import tls_wire
from pcapper.utils import clear_analysis_memo


def test_sessions_beyond_the_limit_are_told(monkeypatch) -> None:
    source = Path(__file__).parent / "data" / "tls.pcap"
    whole = tls.analyze_tls(source, show_status=False)
    monkeypatch.setattr(tls_wire, "MAX_SESSIONS", 1)
    clear_analysis_memo()
    result = tls.analyze_tls(source, show_status=False)
    clear_analysis_memo()
    assert result.session_count < whole.session_count
    assert any("PCAPPER_TLS_MAX_SESSIONS" in text for text in result.errors)
