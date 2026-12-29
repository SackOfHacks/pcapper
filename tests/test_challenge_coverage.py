"""Defects found by running the ICS-PCAP-Challenges walkthroughs (2.9.0 review)."""

from __future__ import annotations

from pcapper.mitre import tactic_names
from pcapper.modbus import _register_text
from pcapper.utils import format_ts


def test_garbage_timestamps_render() -> None:
    # ICSC 2021 FINS/S7 captures carry pcapng timestamps in year 31969.
    assert format_ts(946_684_800.0).startswith("2000-01-01")
    assert "out-of-range" in format_ts(1_0000_000_000_000.0)


def test_ics_techniques_get_their_own_tactic() -> None:
    assert tactic_names("T0858") == ("Execution", "Evasion")
    assert tactic_names("T0804") == tactic_names("T1691.002") == ("Inhibit Response Function",)


def test_register_values_spell_text() -> None:
    assert _register_text({0: ord("f"), 1: ord("l"), 2: ord("a"), 3: ord("g"), 4: ord("{"), 5: ord("}")}) == "flag{}"
    assert _register_text({0: 0x6865, 1: 0x6C6C, 2: 0x6F21}) == "hello!"
