"""ISO transport on TCP (RFC 1006), on which S7, MMS and ICCP share port 102:
the TPKT frames, the COTP units in them (ISO 8073), and the messages that the
data units carry whole or in parts."""

from __future__ import annotations

from typing import Any, Iterable, NamedTuple, Optional

from .ot_acts import Exchanges, Talk, Tally

ISO_PORT = 102
_CONNECT, _CONFIRM, _DISCONNECT, _DATA = 0xE0, 0xD0, 0x80, 0xF0
_UNITS = {
    _CONNECT: "Connection request", _CONFIRM: "Connection confirm", _DISCONNECT: "Disconnect request", 0xC0: "Disconnect confirm",
    0x70: "Transport error", 0x60: "Data acknowledgement", 0x50: "Reject", 0x20: "Expedited acknowledgement", 0x10: "Expedited data",
}
_LONGEST = 1 << 20  # of a message that comes in parts


class Selectors(NamedTuple):
    """The two ends a connection names, as each side writes them."""

    calling: bytes
    called: bytes


def frame_size(data: bytes) -> Optional[int]:
    """How long the TPKT frame is that ``data`` opens with (see
    :class:`.tcp_order.Messages`)."""
    if data[:2] != b"\x03\0"[:len(data)]:
        return 0
    if len(data) < 6:
        return None
    size, unit = int.from_bytes(data[2:4], "big"), data[5] & 0xF0
    return size if 2 <= data[4] <= size - 5 and (unit == _DATA or unit in _UNITS) else 0


def selectors(frame: bytes) -> Selectors:
    """The transport selectors in a connection request or its confirmation."""
    found: dict[int, bytes] = {}
    at, end = 11, min(5 + frame[4], len(frame))
    while at + 2 <= end:
        found.setdefault(frame[at], frame[at + 2:min(at + 2 + frame[at + 1], end)])
        at += 2 + frame[at + 1]
    return Selectors(found.get(0xC1, b""), found.get(0xC2, b""))


class IsoExchanges(Exchanges):
    """A protocol of requests and answers on ISO transport. Its :meth:`unit`
    gets whole messages; ``calls`` counts the connections by what they name."""

    home = frozenset({ISO_PORT})
    size = staticmethod(frame_size)

    def __init__(self) -> None:
        super().__init__()
        self.calls: dict[tuple[str, str, Selectors], Tally] = {}
        self._calling: dict[Talk, tuple[Selectors, Any]] = {}
        self._parts: dict[tuple[Talk, bool], tuple[bytearray, Any]] = {}

    def unit(self, data: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        """A message of the protocol, as :meth:`message` gets it elsewhere."""
        raise NotImplementedError

    def gap(self, talk: Talk, asks: bool) -> None:
        self._parts.pop((talk, asks), None)

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        kind, header = raw[5] & 0xF0, raw[4]
        if kind != _DATA:
            self._connection(kind, raw, talk, asks, origin)
            return [_UNITS[kind]]
        # The end mark stands behind the type, in classes with numbers behind
        # the reference, too.
        data, last = raw[5 + header:], raw[6 if header < 4 else 8] & 0x80
        begun = self._parts.pop((talk, asks), None)
        if begun is not None:
            begun[0].extend(data)
            data, origin = bytes(begun[0]), begun[1]
        if last:
            return self.unit(data, talk, asks, origin) if data else []
        if data and len(data) < _LONGEST:
            self._parts[talk, asks] = begun if begun is not None else (bytearray(data), origin)
        return []

    def _connection(self, kind: int, raw: bytes, talk: Talk, asks: bool, origin: Any) -> None:
        if kind == _CONNECT:
            if not asks:  # the device calls the client
                talk = talk.turned()
            self._called(talk, None)
            self._calling[talk] = selectors(raw), origin
            self.asked(talk, "connection", _UNITS[_CONNECT], "setup", origin)
        elif kind in (_CONFIRM, _DISCONNECT):
            back = talk.turned()
            for one in (talk, back):
                if one in self._calling:
                    refusal = "" if kind == _CONFIRM else "disconnected"
                    self._called(one, refusal)
                    self.answered(one, "connection", refusal)

    def _called(self, talk: Talk, refusal: Optional[str]) -> None:
        call = self._calling.pop(talk, None)
        if call is not None:
            self.calls.setdefault((*talk.pair, call[0]), Tally()).add(call[1], refusal)

    def tell(self) -> None:
        for talk in list(self._calling):
            self._called(talk, None)
        super().tell()
