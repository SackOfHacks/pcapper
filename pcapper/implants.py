"""Programs by which somebody controls a host from afar, known by the messages
they begin with:

* Two implants of Sliver that join as a pivot greet each other with their keys:
  a protobuf message with an age key, the number of the peer and a signature
  of minisign over the key, behind its length in four bytes (PivotHello in
  sliver.proto, and pivots.go of the implant). From then on all is encrypted.
* BPFDoor listens to every packet that reaches its host, on any port or none,
  for one with its number in front, and then calls the address that this names
  (Trend Micro, "BPFDoor's Hidden Controller", 2025).
* The shell that it runs over ICMP: orders begin with "X:" and are in clear,
  what they print is under RC4 with a key of its own, and every message has the
  sequence number 1234 (Rapid7, "Unmasking the New Stealthy BPFDoor Variants",
  2026). :mod:`pcapper.icmp` reads that.

Meterpreter has a module of its own."""

from __future__ import annotations

import re
import socket
from collections import defaultdict
from collections.abc import Iterable, Iterator
from functools import lru_cache
from typing import TYPE_CHECKING, Optional

from .utils import format_bytes_as_mb as size_of
from .utils import plural

if TYPE_CHECKING:
    from .data_flows import DataTalk

SLIVER, BPFDOOR = "Sliver", "BPFDoor"
PIVOT, WAKES = "Sliver pivot between two implants", "Magic packet for BPFDoor"

# Field 1: 62 letters of an age key; field 2: the peer's number, left out by the one that has none; field 3: the
# signature, whose first line is a comment.
_HELLO = re.compile(rb"\n>age1[02-9ac-hj-np-z]{58}(?:\x10[\x80-\xff]{0,9}[\x00-\x7f])?\x1a[\x80-\xff]?[\x00-\x7f]untrusted comment: ")
_MAGIC = {True: b"\x52\x93\x00\x00", False: b"\x72\x55\x00\x00"}  # over TCP; over UDP and ICMP
_PASSWORD = re.compile(rb"[\x21-\x7e]{1,14}\x00*")
_LONGEST_KNOCK = 64  # bytes; 24 of them are its own, 28 in its newer form


def greets(data: bytes) -> bool:
    """Whether a segment is the greeting of an implant of Sliver, with its
    length in front or, as it is sent on its own, without."""
    return data[:6] == b"\n>age1" and _HELLO.match(data) is not None or data[4:10] == b"\n>age1" and _HELLO.match(data, 4) is not None


def knocks(data: bytes, over_tcp: bool) -> str:
    """The address and port that a magic packet for BPFDoor names, "" for any
    other data. Behind its number stand an address, a port and a password."""
    if data[:4] != _MAGIC[over_tcp] or not 24 <= len(data) <= _LONGEST_KNOCK or _PASSWORD.fullmatch(data[10:24]) is None:
        return ""
    return f"{socket.inet_ntoa(data[4:8])}:{int.from_bytes(data[8:10], 'big')}"


def knock_finding(client: str, server: str, way: str, called: str, ts: Optional[float], packet: int) -> dict[str, object]:
    """That somebody tried to wake the backdoor: a scanner that looks for it does so, too."""
    back = "the sender" if called.startswith("255.255.255.255:") else called
    return {
        "severity": "warning", "summary": WAKES, "src": client, "dst": server, "ts": ts, "packet": packet, "attack": "T1205.002",
        "details": f"{way}: the number that wakes the backdoor, a password, and the order to call {back}; whether one listens there, it doesn't tell"}


def findings(talks: Iterable[DataTalk]) -> Iterator[dict[str, object]]:
    pivots: dict[tuple[str, str, int], list[DataTalk]] = defaultdict(list)
    for talk in talks:
        if talk.says == SLIVER:
            pivots[(talk.client, talk.server, talk.port)].append(talk)
        elif talk.knock:
            yield knock_finding(talk.client, talk.server, f"{'TCP' if talk.tcp else 'UDP'} port {talk.port}", talk.knock, talk.first, talk.packet)
    for (client, server, port), seen in pivots.items():
        both = any(talk.greeted == 3 for talk in seen)
        sent, received = sum(talk.sent for talk in seen), sum(talk.received for talk in seen)
        yield {
            "severity": "critical" if both else "high", "summary": PIVOT, "src": client, "dst": server, "attack": "T1090.001",
            "ts": min((talk.first for talk in seen if talk.first is not None), default=None), "packet": min(talk.packet for talk in seen),
            "details": f"{client} joined {server} on TCP/{port}: "
                       + ("each sent the other its age key, signed with minisign" if both else "it sent its age key, signed with minisign")
                       + f", and encrypted the rest; {size_of(sent)} out, {size_of(received)} in",
            "evidence": [f"packet {talk.packet:,}: the greeting has the form of Sliver's PivotHello" for talk in seen[:8]]
                        + ([f"{plural(len(seen), 'connection')} in all"] if len(seen) > 1 else [])}


# ---- the shell over ICMP
SHELL = "BPFDoor shell over ICMP"
SEQUENCE = 1234
_ORDER = b"X:"
_HELLO_THERE, _HELLO_BACK = b"3458", b"8543"
_KEY = b"icmp"
_LONGEST_ANSWER = 2048


def _rc4(key: bytes, data: bytes) -> bytes:
    state, j = list(range(256)), 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 255
        state[i], state[j] = state[j], state[i]
    out, i, j = bytearray(), 0, 0
    for byte in data:
        i = (i + 1) & 255
        j = (j + state[i]) & 255
        state[i], state[j] = state[j], state[i]
        out.append(byte ^ state[(state[i] + state[j]) & 255])
    return bytes(out)


@lru_cache(maxsize=1)
def _key_stream() -> bytes:
    """What the cipher adds to a text: always the same, so it is made once."""
    return _rc4(_KEY, bytes(2 * _LONGEST_ANSWER))


def _opened(sealed: bytes, at: int = 0) -> bytes:
    """What was under the cipher, which had sealed ``at`` bytes before."""
    pad = _key_stream()[at : at + len(sealed)]
    return (int.from_bytes(sealed, "big") ^ int.from_bytes(pad, "big")).to_bytes(len(pad), "big") if len(pad) == len(sealed) else b""


def _is_text(data: bytes) -> bool:
    return len(data) > 3 and all(32 <= byte < 127 or byte in (9, 10, 13) for byte in data)


class Shell:
    """What went between a host with BPFDoor and the one that gives the orders."""

    __slots__ = ("orders", "answers", "beats", "greeted", "obeys", "commands", "ts", "packet", "_printed")
    _MOST = 1000

    def __init__(self) -> None:
        self.orders: list[tuple[int, str]] = []  # (packet, command)
        self.answers: dict[int, str] = {}  # by the order's place: what it printed
        self.beats = 0
        self.greeted = False
        self.obeys = self.commands = ""
        self.ts: Optional[float] = None
        self.packet = 0
        self._printed = 0  # bytes of all answers: the cipher may go on from one message to the next

    def hears(self, src: str, dst: str, asks: bool, code: int, data: bytes, packet: int, ts: Optional[float]) -> None:
        """An echo message with the number 1234."""
        rest = data[2:] if data[:2] == _ORDER else b""
        if asks and code == 1:  # a code that doesn't exist: the host tells every half a second that it is there
            self.beats += 1
            self._begins(src, dst, ts, packet)
        elif rest == _HELLO_THERE or data == _HELLO_BACK:
            self.greeted = True
            self.ts, self.packet = (self.ts, self.packet) if self.packet else (ts, packet)
        elif rest and all(32 <= byte < 127 for byte in rest) and src != self.obeys:
            self._begins(dst, src, ts, packet)
            if len(self.orders) < self._MOST:
                self.orders.append((packet, rest.decode("ascii")))
        elif data and (src == self.obeys or not self.obeys) and len(self.answers) < self._MOST and len(data) <= _LONGEST_ANSWER:
            before, sealed = self._printed, rest or data
            self._printed += len(sealed)
            text = next((plain for plain in (_opened(sealed), _opened(sealed, before)) if _is_text(plain)), b"")
            if text:
                self._begins(src, dst, ts, packet)
                self.answers.setdefault(len(self.orders) - 1, text.decode("ascii"))

    def _begins(self, obeys: str, commands: str, ts: Optional[float], packet: int) -> None:
        if not self.obeys:
            self.obeys, self.commands = obeys, commands
        if not self.packet:
            self.ts, self.packet = ts, packet

    @property
    def is_proven(self) -> bool:
        return bool(self.answers) or len(self.orders) > 1 or bool(self.orders) and (self.greeted or self.beats > 0) or self.beats > 2

    def finding(self) -> dict[str, object]:
        def line(text: str) -> str:
            first = next((part.strip() for part in text.splitlines() if part.strip()), "")
            return first if len(first) <= 60 else first[:59] + "…"

        shown = [f'"{line(command)}"' for _packet, command in self.orders[:3]]
        more = f" +{len(self.orders) - 3:,}" if len(self.orders) > 3 else ""
        told = f"{plural(len(self.orders), 'order')} in clear: {', '.join(shown)}{more}" if self.orders else ""
        printed = next((line(text) for at, text in sorted(self.answers.items()) if at >= 0), "") or next(map(line, self.answers.values()), "")
        beats = f"{plural(self.beats, 'sign')} of life, by an echo request of code 1" if self.beats else ""
        return {
            "severity": "critical" if self.answers else "high", "summary": SHELL, "src": self.obeys, "dst": self.commands, "ts": self.ts,
            "packet": self.packet, "attack": "T1095",
            "details": "; ".join(part for part in (told, f'under its own key it printed "{printed}"' if printed else "", beats) if part),
            "evidence": [f'packet {packet:,}: "{line(command)}"' + (f' printed "{line(self.answers[at])}"' if at in self.answers else "")
                         for at, (packet, command) in enumerate(self.orders[:50])]}
