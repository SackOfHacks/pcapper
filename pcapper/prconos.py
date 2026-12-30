"""ProConOS, the runtime of KW-Software in Phoenix Contact's ILC 39x and other
makers' controllers (TCP 20547). Public are the question who a controller is
(Redpoint's proconos-info) and how its CPU is started and stopped
(Metasploit's phoenix_command), not how long a message is, nor how an answer
says no: each segment counts as one message."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import STARTED, STOPPED, Act, Exchanges, Identities, Lookers, Talk
from .utils import memoize_analysis

PRCONOS_PORT = 20547
_WHO, _STATE, _MODE = 0x4002, 0x4007, 0x400E
_NAMES = {_WHO: ("Read project information", "read"), _STATE: ("Read CPU state", "read"), _MODE: ("Set CPU mode", "control")}
_CHANGED = Act("HIGH", "Controller mode changed over ProConOS", "Mode changed", "T0858")


class _Reader(Exchanges):
    home = frozenset({PRCONOS_PORT})
    by_port = True
    protocol = "ProConOS"

    def __init__(self) -> None:
        super().__init__()
        self.acts.word = "answered"
        self.known = Identities()
        self.looked = Lookers()

    def size(self, data: bytes) -> Optional[int]:
        return len(data) if data[:1] == b"\xcc" and len(data) >= 6 else 0

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        service = int.from_bytes(raw[4:6], "big")
        name, kind = _NAMES.get(service, (f"Service 0x{service:04X}", "other"))
        if not asks:
            numbers = self.open_numbers(talk)
            request = self.answered(talk, numbers[0]) if numbers else None
            if request is not None and request.about == _WHO:
                texts = [raw[at:].split(b"\0", 1)[0].decode("latin-1").strip() for at in (12, 44)] + [text.decode("latin-1").strip()
                    for text in raw[77:].split(b"\0")[:2]]
                facts = [text for text in texts if text.isprintable() and text]
                self.known.learn(talk.server, "controller", ", ".join(facts), talk.client, origin)
            return [f"{request.name} (answer)" if request is not None else "Answer"]
        act, number = None, int.from_bytes(raw[2:4], "big")
        if service == _MODE:
            act = {4: STARTED, 1: STOPPED}.get(number, _CHANGED)
        if service == _WHO:
            self.looked.ask(talk, origin)
        else:
            self.looked.busy.add(talk.client)
        self.asked(talk, (origin[0], len(self.open_numbers(talk))), name, kind, origin, act, about=service)
        return [name]

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        self.looked.tell(self.acts, "ProConOS controllers identified")


@memoize_analysis
def analyze_prconos(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(port_key="prconos", path=path, protocol_name="ProConOS", tcp_ports={PRCONOS_PORT}, reader=_Reader(),
                                 show_status=show_status)
