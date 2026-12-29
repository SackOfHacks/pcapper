"""Crimson V3, how Red Lion's operator panels and gateways are asked who they
are, and loaded (TCP 789).

The maker doesn't publish it. Known are the frame, the registers with maker
and model, and which types carry blocks of data: from a Wireshark script
(automayt/ICS-pcap, cr3.lua) and one for nmap (internetofallthethings/cr3-nmap).
How a device says no is not among it, so no answer is called an acceptance."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import Act, Exchanges, Identities, Lookers, Talk
from .utils import memoize_analysis

CRIMSON_PORT = 789
_TEXTS = {0x012B: "maker", 0x012A: "model"}  # registers
_DATA, _READ_MODEL, _READ, _BLOCKS = 0x0300, 0x1A00, 0x1B00, (0x1200, 0x1202, 0x1500)  # types
_LAST_TYPE = 0x3000
_LOADED = Act("MEDIUM", "Blocks of data sent over Crimson V3", "Data sent", "T0843")


def _word(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 2], "big")


class _Reader(Exchanges):
    home = frozenset({CRIMSON_PORT})
    protocol = "Crimson V3"

    def __init__(self) -> None:
        super().__init__()
        self.acts.word = "answered"
        self.known = Identities()
        self.looked = Lookers()

    def size(self, data: bytes) -> Optional[int]:
        """Length, register and type, two bytes each; the length counts itself
        out."""
        if len(data) < 6:
            return None
        length, kind = _word(data, 0), _word(data, 4)
        return length + 2 if length >= 4 and kind & 0xFD == 0 and 0x0100 <= kind < _LAST_TYPE else 0

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        register, kind = _word(raw, 2), _word(raw, 4)
        if not asks:
            waiting = self.open_numbers(talk)
            number = next((number for number in waiting if number[0] == register), waiting[0] if waiting else None)
            request = self.answered(talk, number) if number is not None else None
            if kind == _DATA and register in _TEXTS:
                text = raw[6:].split(b"\0", 1)[0]
                self.known.learn(talk.server, _TEXTS[register], text.decode("ascii") if text.isascii() and text.decode("ascii").isprintable() else "",
                                 talk.client, origin)
            return [f"{request.name} (answer)" if request is not None else "Answer"]
        act, detail = None, ""
        if register in _TEXTS and kind in (_READ, _READ_MODEL):
            name, what = f"Read {_TEXTS[register]}", "read"
            self.looked.ask(talk, origin)
        else:
            self.looked.busy.add(talk.client)
            name, what = ("Read block", "read") if kind == _READ else (f"Message of type 0x{kind:04X}", "other")
            if kind in _BLOCKS:
                name, what, act, detail = "Send block", "write", _LOADED, f"register 0x{register:04X}"
        self.asked(talk, (register, origin[0], len(self.open_numbers(talk))), name, what, origin, act, detail)
        return [name]

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        self.looked.tell(self.acts, "Crimson V3 devices identified")


@memoize_analysis
def analyze_crimson(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(port_key="crimson", path=path, protocol_name="Crimson V3", tcp_ports={CRIMSON_PORT}, reader=_Reader(),
                                 show_status=show_status)
