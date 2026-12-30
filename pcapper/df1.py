"""DF1, the serial frames of Allen-Bradley controllers, as a gateway sends them
over TCP or UDP: DLE STX, the message with each DLE doubled, DLE ETX and a
checksum of one byte (BCC) or two (CRC-16). The message names two nodes, then
follows the command (:mod:`.pccc_wire`)."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple, Optional

from . import pccc_wire
from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import Talk
from .pccc import Commands
from .rocplus import crc16_modbus
from .utils import memoize_analysis

_SIGNS = {b"\x10\x05": "Enquiry", b"\x10\x06": "Frame received (ACK)", b"\x10\x15": "Frame refused (NAK)"}
_COMMANDS = frozenset({0x00, 0x01, 0x02, 0x05, 0x06, 0x07, 0x08, 0x0F})
_LONGEST = 2_048  # bytes of a frame


class Frame(NamedTuple):
    size: int
    to: int
    by: int
    said: pccc_wire.Message


def _cut(data: bytes) -> tuple[Optional[int], bytes]:
    """The size of the frame that ``data`` opens with, and its message: 0 for
    what is none, None for one whose end has not come."""
    if data[:2] in _SIGNS:
        return 2, b""
    if data[:2] != b"\x10\x02":
        return (None if data == b"\x10" else 0), b""
    at = 2
    while True:
        at = data.find(b"\x10", at)
        if at < 0 or at + 1 >= len(data):
            return (None if len(data) < _LONGEST else 0), b""
        if data[at + 1] == 0x03:
            break
        if data[at + 1] != 0x10:
            return 0, b""
        at += 2
    body, check = data[2:at].replace(b"\x10\x10", b"\x10"), data[at + 2 : at + 4]
    if len(check) == 2 and int.from_bytes(check, "little") == crc16_modbus(body + b"\x03", 0):
        return at + 4, body
    if check[:1] == bytes((-sum(body) & 0xFF,)):
        return at + 3, body
    return (None if len(check) < 2 else 0), b""


def frame(data: bytes) -> Optional[Frame]:
    """The first whole frame with a command, behind acknowledgements."""
    at = 0
    while data[at : at + 2] in _SIGNS:
        at += 2
    size, body = _cut(data[at:])
    if not size or len(body) < 6 or body[2] & 0xB0 or body[2] & 0x0F not in _COMMANDS or not body[2] & 0x40 and body[3]:
        return None
    return Frame(size, body[0], body[1], pccc_wire.Message(body[2:]))


class _Reader(Commands):
    def __init__(self) -> None:
        super().__init__("DF1")

    def size(self, data: bytes) -> Optional[int]:
        return _cut(bytes(data))[0]

    def role(self, payload: bytes) -> Optional[bool]:
        found = frame(payload)
        return not found.said.reply if found is not None else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        if raw in _SIGNS:
            return [_SIGNS[raw]]
        found = frame(raw)
        if found is None:
            return ["Damaged message"]
        said = found.said
        if said.reply:
            request = self.answered(talk, (found.by, said.transaction), said.refusal)
            return [f"{request.name} (answer)" if request is not None else "Answer"]
        act, detail = self.order(said, f"node {found.to} " if found.to else "")
        self.asked(talk, (found.to, said.transaction), said.name, said.kind, origin, act, detail)
        return [said.name]


@memoize_analysis
def analyze_df1(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    """A frame proves itself by its checksum, on whatever port a gateway sends it."""
    return analyze_port_protocol(port_key="df1", path=path, protocol_name="DF1", signature_matcher=lambda payload: frame(payload) is not None,
                                 reader=_Reader(),
                                 show_status=show_status)
