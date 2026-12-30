"""PC WORX, how Phoenix Contact's controllers are read and switched: TCP 1962
(ILC and AXC, the layout of Redpoint's pcworx-info) and, for the CPU of the
ILC 15x and 17x, calls to ADE Remoting on TCP 41100 (Metasploit's
phoenix_command). More of it is not public, nor how an answer says no."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import STARTED, STOPPED, Exchanges, Identities, Lookers, Talk
from .utils import memoize_analysis

PCWORX_PORT, ADE_PORT = 1962, 41100
_LONGEST = 1 << 16
_FUNCTIONS = {0x01: ("Open session", "setup"), 0x05: ("Set up communication", "setup"), 0x06: ("Read controller information", "read")}
_CALLS = {(1, 6): ("Start CPU (cold)", "control", STARTED), (1, 7): ("Stop CPU", "control", STOPPED),
          (3, 3): ("Read", "read", None)}  # by service and command
_INFORMATION = ((30, "type"), (152, "model"), (66, "firmware"), (79, "of"))  # where the texts stand in the answer


def _text(data: bytes, at: int) -> str:
    word = data[at:].split(b"\0", 1)[0][:64]
    return word.decode("ascii").strip() if word and all(0x20 <= byte < 0x7F for byte in word) else ""


class _Reader(Exchanges):
    shared = frozenset({PCWORX_PORT, ADE_PORT})
    by_port = True
    protocol = "PCWorx"

    def __init__(self) -> None:
        super().__init__()
        self.acts.word = "answered"
        self.known = Identities()
        self.looked = Lookers()

    def size(self, data: bytes) -> Optional[int]:
        if data[:1] not in (b"\1", b"\x81"):
            return 0
        if data[0] == 1 and data[1:2] in (b"", b"\0"):  # ADE Remoting
            if len(data) < 16:
                return None if data[2:6] in (b"", b"\0", b"\2", b"\0\0", b"\2\0", b"\0\0\0", b"\2\0\0", b"\0\0\0\0", b"\2\0\0\0") else 0
            return 16 + int.from_bytes(data[6:8], "little") if data[2:6] in (b"\0\0\0\0", b"\2\0\0\0") else 0
        if len(data) < 6:
            return None
        size = int.from_bytes(data[2:4], "big")
        return size if 6 <= size <= _LONGEST else 0

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        ade = raw[:2] == b"\1\0"
        if not asks:
            waiting = next((number for number in self.open_numbers(talk) if number[0] == ("ade" if ade else raw[1])), None)
            request = self.answered(talk, waiting) if waiting is not None else None
            if not ade and raw[1] == 0x06:
                facts = [_text(raw, at) for at, _what in _INFORMATION]
                self.known.learn(talk.server, "controller", ", ".join(filter(None, (*facts[:2], " of ".join(filter(None, facts[2:]))))), talk.client,
                                 origin)
            return [f"{request.name} (answer)" if request is not None else "Answer"]
        if ade:
            if raw[2] == 0:
                name, kind, act = "Bind service", "setup", None
            else:
                call = int.from_bytes(raw[8:10], "little"), int.from_bytes(raw[10:12], "little")
                name, kind, act = _CALLS.get(call, (f"Call {call[0]}/{call[1]}", "other", None))
            self.looked.busy.add(talk.client)
            self.asked(talk, ("ade", origin[0], len(self.open_numbers(talk))), name, kind, origin, act)
            return [name]
        name, kind = _FUNCTIONS.get(raw[1], (f"Function 0x{raw[1]:02X}", "other"))
        if raw[1] in _FUNCTIONS:
            self.looked.ask(talk, origin)
        else:
            self.looked.busy.add(talk.client)
        self.asked(talk, (raw[1], raw[4:6]), name, kind, origin)
        return [name]

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        self.looked.tell(self.acts, "PCWorx controllers identified")


@memoize_analysis
def analyze_pcworx(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(port_key="pcworx", path=path, protocol_name="PCWorx", tcp_ports={PCWORX_PORT, ADE_PORT}, reader=_Reader(),
                                 show_status=show_status)
