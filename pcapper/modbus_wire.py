"""Modbus/TCP messages as they cross the wire, each request with its answer.

A segment can hold several messages and a message can span several segments,
so each direction is read in order. An answer names neither the register nor
the coil it is about, only its request does. The names and rules are those of
the Modbus Application Protocol Specification V1.1b.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any, Iterable, NamedTuple, Optional, Union

from .tcp_order import Directions, Messages, Piece

HEADER = 7  # transaction, protocol (0), length, unit
_LONGEST = 4096  # the specification allows 254 behind the length; Schneider's UMAS sends more
FUNCTIONS = {
    1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers", 4: "Read Input Registers",
    5: "Write Single Coil", 6: "Write Single Register", 7: "Read Exception Status", 8: "Diagnostics",
    11: "Get Comm Event Counter", 12: "Get Comm Event Log", 15: "Write Multiple Coils", 16: "Write Multiple Registers",
    17: "Report Server ID", 20: "Read File Record", 21: "Write File Record", 22: "Mask Write Register",
    23: "Read/Write Multiple Registers", 24: "Read FIFO Queue", 43: "Encapsulated Interface Transport",
    90: "Schneider UMAS",
}
WRITES = frozenset({5, 6, 15, 16, 21, 22, 23})
UMAS = 90
_USER_DEFINED = frozenset([*range(65, 73), *range(100, 111)])
_RESERVED = frozenset({9, 10, 13, 14, 41, 42, 90, 91, 125, 126, 127})  # for older products
RESTART, LISTEN_ONLY, CLEAR_COUNTERS = 1, 4, 10  # of function 8
DIAGNOSTICS = {
    0: "Return Query Data", 1: "Restart Communications Option", 2: "Return Diagnostic Register", 3: "Change ASCII Input Delimiter",
    4: "Force Listen Only Mode", 10: "Clear Counters and Diagnostic Register", 11: "Return Bus Message Count",
    12: "Return Bus Communication Error Count", 13: "Return Bus Exception Error Count", 14: "Return Server Message Count",
    15: "Return Server No Response Count", 16: "Return Server NAK Count", 17: "Return Server Busy Count",
    18: "Return Bus Character Overrun Count", 20: "Clear Overrun Counter and Flag",
}
_INTERFACES = {13: "CANopen General Reference", 14: "Read Device Identification"}  # of function 43
NO_REASON = -1  # an exception that ends before its code
_ACCEPTED = 5  # "accepted the request and is processing it", sent as an exception
EXCEPTIONS = {
    1: "illegal function", 2: "illegal data address", 3: "illegal data value", 4: "device failure", 5: "acknowledge", 6: "device busy",
    8: "memory parity error", 10: "gateway path unavailable", 11: "no answer behind the gateway",
    NO_REASON: "no reason given",
}
_IDENTITY = {0: "vendor", 1: "product code", 2: "revision", 3: "vendor URL", 4: "product", 5: "model", 6: "application"}


class Message:
    """One message; ``function`` without the bit that marks an exception."""

    __slots__ = ("transaction", "unit", "function", "refused", "data", "origin")

    def __init__(self, raw: bytes, origin: Any) -> None:
        self.transaction = int.from_bytes(raw[:2], "big")
        self.unit = raw[6]
        self.function = raw[7] & 0x7F
        self.refused = raw[7] >= 0x80
        self.data = raw[8:]
        self.origin = origin

    @property
    def error(self) -> Optional[int]:
        """The exception code of a refusal, None of any other message."""
        return (self.data[0] if self.data else NO_REASON) if self.refused else None


def frame_size(data: bytes) -> Optional[int]:
    """The length of the message that bytes open with, 0 for none, None when
    more of them are needed."""
    if len(data) < 6:
        return None
    if len(data) < 8:
        return None if data[2:4] == b"\x00\x00" and 2 <= int.from_bytes(data[4:6], "big") <= _LONGEST else 0
    size = int.from_bytes(data[4:6], "big")
    return 6 + size if data[2:4] == b"\x00\x00" and 2 <= size <= _LONGEST and data[7] & 0x7F else 0


class Exchange:
    """A request and what came back. ``answer`` is None when none was
    captured, ``error`` the exception code of a refusal."""

    __slots__ = ("client", "client_port", "server", "port", "unit", "function", "data", "origin", "answer", "error", "answer_origin")

    def __init__(self, ends: "Ends", message: Message) -> None:
        self.client, self.client_port, self.server, self.port = ends
        self.unit, self.function, self.data, self.origin = message.unit, message.function, message.data, message.origin
        self.answer: Optional[bytes] = None
        self.error: Optional[int] = None
        self.answer_origin: Any = None

    @property
    def refusal(self) -> Optional[str]:
        """Why the device refused, "" when it did not, None without an answer."""
        if self.answer is None:
            return None
        return "" if self.error in (None, _ACCEPTED) else EXCEPTIONS.get(self.error or 0, f"exception {self.error}")


    @property
    def confirms_other(self) -> bool:
        """Whether the answer to a write names another place, number or value
        than the request did: it has to repeat them."""
        size = _REPEATED.get(self.function)
        return size is not None and self.refusal == "" and self.error is None and len(self.data) >= size and self.answer[:size] != self.data[:size]  # type: ignore[index]

    @property
    def oversized(self) -> bool:
        """Whether the request is longer than the specification allows."""
        return self.function != UMAS and len(self.data) > _MOST_DATA


_REPEATED = {5: 4, 6: 4, 15: 4, 16: 4, 22: 6}  # bytes of a write that its answer repeats
_MOST_DATA = 252  # behind the function code
Ends = tuple[str, int, str, int]  # a client with its port and a device with its port


class Said(NamedTuple):
    """What a packet brought to light on a connection, sent by the client when
    ``asks``: a message, bytes that belong to none, or None for a gap in the
    capture."""

    ends: Ends
    asks: bool
    what: Union[Message, bytes, None]
    origin: Any


class ModbusReader:
    """Feed the packets of a capture in order; what each brings to light comes
    back. ``exchanges`` returns the requests settled since it was last asked;
    ``lone`` holds the answers whose request was not captured."""

    def __init__(self, most: int = 50_000) -> None:
        self._streams = Directions(lambda: Messages(frame_size))
        self._waiting: OrderedDict[tuple, list[Exchange]] = OrderedDict()
        self._most = most
        self._settled: list[Exchange] = []
        self.lone: list[tuple[Ends, Message]] = []
        self.again: set[int] = set()  # those of them, by their place, that answer a request once more
        self._answered: dict[Ends, tuple[int, int]] = {}  # the request that a connection's last answer was for

    def opened(self, client: Ends, asks: bool, seq: int) -> list[Said]:
        """A SYN: another connection on these ports, unless it was only sent
        or captured twice. ``asks`` when the client sent the packet."""
        return self._read(self._streams.renews((client, asks), seq) or [])

    @property
    def waiting(self) -> bool:
        """Whether a segment is held back for one that has not come."""
        return bool(self._streams.waiting)

    def acknowledged(self, client: Ends, asks: bool, ack: int) -> list[Said]:
        """The sender of a packet has all that the other side sent before ``ack``."""
        return self._read(self._streams.acknowledged((client, not asks), ack))

    def feed(self, client: Ends, asks: bool, seq: int, payload: bytes, lost: int, origin: Any) -> list[Said]:
        return self._read(self._streams.feed((client, asks), seq, payload, lost, origin))

    def rest(self) -> list[Said]:
        """What waited for a missing segment until the end of the capture."""
        return self._read(sorted(self._streams.finish(), key=lambda piece: piece.origin[0]))

    def _read(self, pieces: Iterable[Piece]) -> list[Said]:
        heard = []
        for data, whole, (client, asks), origin in pieces:
            if not whole:
                heard.append(Said(client, asks, data, origin))
                continue
            message = Message(data or b"", origin)
            if asks and message.refused:  # only a device refuses
                heard.append(Said(client, asks, data, origin))
                continue
            heard.append(Said(client, asks, message, origin))
            if not asks:
                self._answer(client, message)
                continue
            self._waiting.setdefault((client, message.transaction), []).append(Exchange(client, message))
            if len(self._waiting) > self._most:
                self._settled += self._waiting.popitem(last=False)[1]
        return heard

    def _answer(self, client: Ends, message: Message) -> None:
        queue = self._waiting.get((client, message.transaction), [])
        number = next((n for n, one in enumerate(queue) if one.function == message.function), None)
        asked = (message.transaction, message.function)
        if number is None:
            if self._answered.get(client) == asked:
                self.again.add(len(self.lone))
            self.lone.append((client, message))
            return
        self._answered[client] = asked
        self._settled += queue[:number]
        exchange = queue[number]
        exchange.answer, exchange.answer_origin = message.data, message.origin
        exchange.error = message.error
        self._settled.append(exchange)
        del queue[:number + 1]
        if not queue:
            del self._waiting[(client, message.transaction)]

    def exchanges(self) -> list[Exchange]:
        out, self._settled = self._settled, []
        return out

    def finish(self) -> list[Exchange]:
        """The requests that no answer was captured for."""
        for queue in self._waiting.values():
            self._settled += queue
        self._waiting.clear()
        return self.exchanges()


# -- what a message means ----------------------------------------------------
def function_name(code: int, data: bytes = b"") -> str:
    """ "Read Coils"; with the request's data the diagnostic that it asks for."""
    if code == 8 and len(data) >= 2:
        number = int.from_bytes(data[:2], "big")
        return DIAGNOSTICS.get(number, f"Diagnostics, sub-function {number}")
    if code == 43 and data:
        return _INTERFACES.get(data[0], f"Encapsulated Interface Transport {data[0]}")
    name = FUNCTIONS.get(code)
    if name is not None:
        return name
    return f"{'User-defined' if code in _USER_DEFINED else 'Reserved' if code in _RESERVED else 'Undefined'} function {code}"


# The requests that change something in a device, by name.
CHANGES = frozenset({FUNCTIONS[code] for code in WRITES} | {DIAGNOSTICS[code] for code in (RESTART, LISTEN_ONLY, CLEAR_COUNTERS, 20)})


def is_undefined(code: int) -> bool:
    """A code that the specification neither defines nor leaves to makers."""
    return code not in FUNCTIONS and code not in _USER_DEFINED and code not in _RESERVED


def kind_of(code: int, name: str) -> str:
    """What a request does, as :class:`.ot_acts.OtOperation` calls it."""
    if code in WRITES:
        return "write"
    return "control" if name in CHANGES else "read" if code in FUNCTIONS and code != UMAS else "other"


class Span(NamedTuple):
    """The coils, inputs or registers that a request is about, numbered from 0
    as in the message (the first holding register is "40001" to many makers)."""

    kind: str
    start: int
    count: int

    def __str__(self) -> str:
        last = self.start + self.count - 1
        return f"{self.kind} {self.start}" if self.count <= 1 else f"{self.kind}s {self.start}-{last}"


_KINDS = {1: "coil", 2: "discrete input", 3: "holding register", 4: "input register", 5: "coil", 6: "holding register", 15: "coil",
          16: "holding register", 22: "holding register", 23: "holding register"}


def span_of(code: int, data: bytes) -> Optional[Span]:
    """What a request reads or writes (the written part of function 23)."""
    at = 4 if code == 23 else 0
    if code not in _KINDS or len(data) < at + 4:
        return None
    count = 1 if code in (5, 6, 22) else int.from_bytes(data[at + 2:at + 4], "big")
    return Span(_KINDS[code], int.from_bytes(data[at:at + 2], "big"), count)


def _words(data: bytes) -> list[int]:
    return [int.from_bytes(data[at:at + 2], "big") for at in range(0, len(data) - 1, 2)]


def _bits(data: bytes, count: int) -> list[int]:
    return [data[n // 8] >> n % 8 & 1 for n in range(min(count, 8 * len(data)))]


def values_written(code: int, data: bytes) -> list[int]:
    """The values that a request writes, one for each coil or register."""
    if code == 5 and len(data) >= 4:
        return [int(data[2:4] == b"\xff\x00")]
    if code == 6 and len(data) >= 4:
        return _words(data[2:4])
    if code == 15 and len(data) >= 6:
        return _bits(data[5:5 + data[4]], int.from_bytes(data[2:4], "big"))
    if code == 16 and len(data) >= 6:
        return _words(data[5:5 + data[4]])
    if code == 23 and len(data) >= 10:
        return _words(data[9:9 + data[8]])
    return []


def values_read(code: int, asked: bytes, answer: bytes) -> tuple[Optional[Span], list[int]]:
    """The coils or registers of a read request with the values that its
    answer gives (the part of function 23 that is read)."""
    if len(asked) < 4 or not answer:
        return None, []
    count = int.from_bytes(asked[2:4], "big")
    data = answer[1:1 + answer[0]]
    if code in (1, 2):
        values = _bits(data, count)
    elif code in (3, 4, 23):
        values = _words(data)[:count]
    else:
        return None, []
    return Span(_KINDS[code], int.from_bytes(asked[:2], "big"), count), values


def written_text(code: int, data: bytes) -> str:
    """The written values for a reader: "on", "11", "3 0 7"."""
    if code == 22 and len(data) >= 6:
        return f"and 0x{data[2]:02x}{data[3]:02x}, or 0x{data[4]:02x}{data[5]:02x}"
    if code == 21:
        return f"{len(data) - 1:,} bytes"
    values = values_written(code, data)
    words = ["on" if value else "off" for value in values] if code in (5, 15) else [str(value) for value in values]
    if code == 15 and len(words) > 1 and len(set(words)) == 1:
        return f"all {words[0]}"
    return " ".join(words[:6]) + (" …" if len(words) > 6 else "")


def identity_of(answer: bytes) -> dict[str, str]:
    """What a device says about itself in answer to Read Device
    Identification (function 43, interface 14)."""
    found: dict[str, str] = {}
    if len(answer) < 6 or answer[0] != 14:
        return found
    at = 6
    for _ in range(answer[5]):
        if at + 2 > len(answer) or at + 2 + answer[at + 1] > len(answer):
            return found
        text = answer[at + 2:at + 2 + answer[at + 1]].decode("utf-8", "replace").strip("\x00 ")
        if answer[at] in _IDENTITY and text and text.isprintable():
            found[_IDENTITY[answer[at]]] = text
        at += 2 + answer[at + 1]
    return found


def server_id_of(answer: bytes) -> str:
    """The text in an answer to Report Server ID (function 17): the layout is
    the maker's, so only readable text counts."""
    data = answer[1:1 + answer[0]] if answer else b""
    best = run = ""
    for byte in data + b"\x00":
        run = run + chr(byte) if 32 <= byte < 127 else ""
        best = run if len(run) > len(best) else best
    return best.strip() if len(best.strip()) >= 4 else ""
