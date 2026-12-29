"""--self-check: which parts are there, and what is lost without the others."""

from __future__ import annotations

import pytest

from pcapper import decryption, self_check, suricata
from pcapper.reporting.self_check import render_self_check
from pcapper.self_check import Part


def test_the_parts_of_this_installation() -> None:
    found = {part.name: part for part in self_check.parts()}
    assert not found["scapy"].fault and found["scapy"].version and found["scapy"].needed
    assert not found["data files"].fault and not found["cryptography"].fault


def test_a_program_that_is_not_there(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(decryption, "_tshark_path", lambda: None)
    monkeypatch.setattr(suricata, "_binary", lambda: "/no/such/program")
    found = {part.name: part.fault for part in self_check.parts()}
    assert found["tshark"] == "not found" and found["suricata"].startswith("does not run")
    assert self_check._package("no_such_package", "x").fault == "not installed"


def test_what_the_report_says() -> None:
    well = [Part("scapy", "reading captures", "2.6", needed=True)]
    assert "all parts are there" in render_self_check(well, "1.0", "", [], [])
    text = render_self_check([*well, Part("tshark", "--decrypt", fault="not found")], "1.0", "", ["--mine  My own"], ["made: broken"])
    assert "1 part missing: --decrypt won't work" in text and "--mine  My own" in text and "Plugin left out: made: broken" in text
    assert "pcapper can't work here" in render_self_check([Part("scapy", "x", fault="not installed", needed=True)], "1.0", "", [], [])
