"""OT protocols that nobody has described in public. A report can say what
their ports carried, and that it doesn't read it; a port alone proves nothing."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import OtReader, Talk
from .tls_wire import spoken_by
from .utils import plural

_SHOWN = 5


class _Unread(OtReader):
    def __init__(self, ports: Iterable[int], why: str) -> None:
        super().__init__()
        self.shared, self.why = frozenset(ports), why
        self.openings: dict[tuple[str, str, int], bytes] = {}
        self.notes: list[str] = []

    def size(self, data: bytes) -> Optional[int]:
        return 0

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        return []

    def misread(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> None:
        super().misread(raw, talk, asks, origin)
        self.openings.setdefault((talk.client, talk.server, talk.port), raw[:64])

    def disown(self, analysis: IndustrialAnalysis) -> None:
        unknown = [flow for flow in analysis.flows if spoken_by(self.openings.get((flow.client, flow.server, flow.port), b"")) == "unknown"]
        self.notes = [f"{plural(flow.packets, 'packet')} on {flow.transport} port {flow.port} between {flow.client} and {flow.server} not read: "
                      f"{self.why}." for flow in unknown[:_SHOWN]]
        if len(unknown) > _SHOWN:
            self.notes.append(f"The same for {plural(len(unknown) - _SHOWN, 'other conversation')}.")
        super().disown(analysis)

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        analysis.errors += self.notes


def analyze_unread(path: Path, step: str, protocol: str, why: str, *, tcp_ports: Iterable[int] = (), udp_ports: Iterable[int] = (),
                   show_status: bool = True) -> IndustrialAnalysis:
    """``why`` ends the sentence "12 packets on TCP port 2222 between A and B
    not read: …"."""
    tcp, udp = set(tcp_ports), set(udp_ports)
    return analyze_port_protocol(port_key=step, path=path, protocol_name=protocol, tcp_ports=tcp, udp_ports=udp, reader=_Unread(tcp | udp, why),
                                 show_status=show_status)
