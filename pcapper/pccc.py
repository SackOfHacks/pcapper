"""PCCC, the commands of Allen-Bradley's PLC-5, SLC 500 and MicroLogix
controllers: values written, modes changed, programs loaded, and what the
controller says to it. They come in CIP, whose report raises the findings, or
in DF1 frames (:mod:`.df1`)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path
from typing import Any, Optional

from . import cip_wire, pccc_wire
from .industrial_helpers import IndustrialAnalysis, absorb, analyze_port_protocol
from .ot_acts import STARTED, STOPPED, Act, Exchanges, Talk
from .utils import memoize_analysis

PCCC_PORT = 44818
_OBJECT, _EXECUTE = 0x67, 0x4B  # CIP's PCCC object and its one service


class Commands(Exchanges):
    """PCCC commands with their answers, whatever carries them."""

    def __init__(self, protocol: str) -> None:
        super().__init__()
        self.protocol = protocol
        over = f"over {protocol}"
        self.written = Act("MEDIUM", f"Values written {over}", "Values written", "T0836")
        self.forced = Act("HIGH", f"Inputs or outputs forced {over}", "I/O forced", "T0835")
        self.commanded = Act("HIGH", f"Controller command sent {over}", "Controller command sent", "T0858")
        loaded, restarted = Act("HIGH", f"Program downloaded {over}", "Program downloaded", "T0843"), Act(
            "HIGH", f"Controller restarted {over}", "Controller restarted", "T0816")
        self.acts_of = {
            **dict.fromkeys(pccc_wire.DOWNLOADS, loaded), **dict.fromkeys(pccc_wire.UPLOADS, Act("MEDIUM", f"Program uploaded {over}", "", "T0845")),
            (0x0F, 0x07): restarted, (0x0F, 0x0A): restarted, (0x0F, 0x41): Act("", "", "Forces disabled"),
            (0x0F, 0x57): Act("HIGH", f"Controller memory cleared {over}", "Controller memory cleared", "T0809"),
        }

    def order(self, said: pccc_wire.Message, node: str = "") -> tuple[Optional[Act], str]:
        """What a command does to a controller, and to which part of it."""
        code = said.command, said.function
        place, force = said.target()
        if code == (0x0F, 0x80) and said.data:
            mode = pccc_wire.MODES.get(said.data[0], f"mode {said.data[0]}")
            act = {"program": STOPPED, "run": STARTED}.get(mode, self.commanded)
            return act, node + f"set to {mode}" if act is self.commanded else node.strip()
        if said.kind == "write":
            value = said.written()
            shown = node + (f"{force} {place}" if force else place or said.name.lower())
            return self.forced if force else self.written, f"{shown}: {value}" if value else shown
        act = self.acts_of.get(code)
        if act is None and said.kind == "control":
            return self.commanded, node + said.name.lower()
        return act, node.strip()


class _InCip(Commands):
    """Those that CIP carries. Its own reader puts requests and answers together."""

    def __init__(self) -> None:
        super().__init__("PCCC")
        self.cip = cip_wire.CipReader()

    def size(self, data: bytes) -> Optional[int]:
        if len(data) < cip_wire.HEADER:
            return None if data and data[1:2] in (b"", b"\0") else 0
        return cip_wire.HEADER + int.from_bytes(data[2:4], "little") if cip_wire.is_message(data) else 0

    def ours(self, data: bytes) -> bool:
        return False  # what counts is what message() names

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        ends = (talk.client, talk.client_port, talk.server, talk.port) if asks else (talk.server, talk.port, talk.client, talk.client_port)
        self.cip.feed(ends, None, raw, 0, origin)
        asked = [said.name for said in map(self._inside, cip_wire.requests_in(raw)) if said is not None] if asks else []
        return asked + self._settled(self.cip.exchanges())

    @staticmethod
    def _inside(exchange: cip_wire.Exchange) -> Optional[pccc_wire.Message]:
        return pccc_wire.in_cip(exchange.data) if exchange.path.cls == _OBJECT and exchange.service == _EXECUTE else None

    def _settled(self, exchanges: Iterable[cip_wire.Exchange]) -> list[str]:
        names = []
        for exchange in exchanges:
            said = self._inside(exchange)
            if said is None:
                continue
            refusal: Optional[str] = None
            if exchange.status is not None:
                reply = pccc_wire.in_cip(exchange.answer)
                refusal = f"CIP status 0x{exchange.status:02X}" if exchange.status else reply.refusal if reply is not None else ""
                names.append(f"{said.name} (answer)")
            act, detail = self.order(said)
            self.done(Talk(exchange.client, exchange.client_port, exchange.server, exchange.server_port), said.name, said.kind, exchange.origin, act,
                      detail,
                      refusal)
        return names

    def tell(self) -> None:
        self._settled(self.cip.finish())
        super().tell()


@memoize_analysis
def analyze_pccc(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    from .df1 import analyze_df1

    analysis = analyze_port_protocol(port_key="pccc", path=path, protocol_name="PCCC", tcp_ports={PCCC_PORT}, within="CIP", reader=_InCip(),
                                     show_status=show_status)
    # All of it stands in the report of what carries it, too.
    _repeats(analysis, "CIP")
    serial = analyze_df1(path, show_status=False)
    absorb(analysis, _repeats(replace(serial, **{name: [replace(row) for row in getattr(serial, name)] for name in _ROWS}), "DF1"))
    analysis.targets = Counter()
    return analysis


_ROWS = ("anomalies", "operations", "actions")


def _repeats(analysis: IndustrialAnalysis, carrier: str) -> IndustrialAnalysis:
    for name in _ROWS:
        for row in getattr(analysis, name):
            row.told_by = carrier
    return analysis
