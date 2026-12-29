"""CoAP (RFC 7252), the HTTP of small devices: which resources were read,
written or deleted, by whom, and what the device answered."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import Act, Exchanges, Lookers, Talk
from .utils import env_int, memoize_analysis, plural

COAP_PORT, COAPS_PORT = 5683, 5684
_MOST = env_int("PCAPPER_MAX_COAP_RESOURCES", 20_000, minimum=1)
_SAID, _SHOWN = 20, 60  # different values of a resource; characters of one
_METHODS = {1: "GET", 2: "POST", 3: "PUT", 4: "DELETE", 5: "FETCH", 6: "PATCH", 7: "iPATCH"}  # RFC 7252, 8132
_KINDS = {"GET": "read", "FETCH": "read", "POST": "other", "DELETE": "control"}  # the others write
_ANSWERS = {
    (4, 0): "bad request", (4, 1): "unauthorized", (4, 2): "bad option", (4, 3): "forbidden", (4, 4): "not found", (4, 5): "method not allowed",
    (4, 6): "not acceptable", (4, 8): "request incomplete", (4, 9): "conflict", (4, 12): "precondition failed", (4, 13): "request too large",
    (4, 15): "unsupported format", (4, 22): "not processable", (4, 29): "too many requests", (5, 0): "internal error", (5, 1): "not implemented",
    (5, 2): "bad gateway", (5, 3): "service unavailable", (5, 4): "gateway timeout", (5, 5): "proxying not supported",
}
_OBSERVE, _HOST, _PATH, _FORMAT, _QUERY, _PROXY = 6, 3, 11, 12, 15, 35  # options
_FORMATS = {0: "text", 40: "links", 41: "XML", 42: "bytes", 47: "EXI", 50: "JSON", 60: "CBOR", 110: "SenML", 112: "SenML CBOR", 11542: "LwM2M TLV",
            11543: "LwM2M JSON"}
_DIRECTORY = "/.well-known/core"  # what a device offers
_WRITTEN = Act("MEDIUM", "Resources written over CoAP", "Resource written", "T0836")
_DELETED = Act("MEDIUM", "Resources deleted over CoAP", "Resource deleted", "T0809")


class Message(NamedTuple):
    kind: int  # 0 confirmable, 1 not, 2 acknowledgement, 3 reset
    code: tuple[int, int]
    number: int
    token: bytes
    options: dict[int, list[bytes]]
    payload: bytes

    @property
    def place(self) -> str:
        """The resource, as a URI writes it."""
        texts = {number: [value.decode("utf-8", errors="replace") for value in self.options.get(number, ())]
                 for number in (_HOST, _PATH, _QUERY, _PROXY)}
        if texts[_PROXY]:
            return texts[_PROXY][0]
        return "".join(texts[_HOST][:1]) + "/" + "/".join(texts[_PATH]) + ("?" + "&".join(texts[_QUERY]) if texts[_QUERY] else "")

    def option(self, number: int) -> Optional[int]:
        values = self.options.get(number)
        return int.from_bytes(values[0][:4], "big") if values else None

    def content(self) -> str:
        """The text of a payload, or its format and size."""
        if not self.payload:
            return ""
        shape = self.option(_FORMAT)
        text = self.payload.decode("ascii", errors="replace")
        if shape in (None, 0, 50) and text.isprintable() and "\ufffd" not in text:
            return text if len(text) <= _SHOWN else text[:_SHOWN] + "…"
        return f"{_FORMATS.get(shape, f'format {shape}')}, {plural(len(self.payload), 'byte')}" if shape is not None else plural(len(self.payload),
            "byte")


def parse(data: bytes) -> Optional[Message]:
    """A message, None when the bytes are none."""
    if len(data) < 4 or data[0] >> 6 != 1:
        return None
    size, code = data[0] & 0x0F, (data[1] >> 5, data[1] & 0x1F)
    if size > 8 or len(data) < 4 + size or not (code[0] == 0 and (code[1] in _METHODS or data[1] == 0 and len(data) == 4) or code[0] == 2
                                                and code[1] in (1, 2, 3, 4, 5, 31)
                                                or code in _ANSWERS):
        return None
    options: dict[int, list[bytes]] = {}
    at, number = 4 + size, 0
    try:
        while at < len(data) and data[at] != 0xFF:
            step, length = data[at] >> 4, data[at] & 0x0F
            at += 1
            step, at = _extended(data, at, step)
            length, at = _extended(data, at, length)
            if at + length > len(data):
                return None
            number += step
            options.setdefault(number, []).append(data[at : at + length])
            at += length
    except IndexError:
        return None
    return Message(data[0] >> 4 & 3, code, int.from_bytes(data[2:4], "big"), data[4 : 4 + size], options, data[at + 1 :])


def _extended(data: bytes, at: int, value: int) -> tuple[int, int]:
    if value == 13:
        return 13 + data[at], at + 1
    if value == 14:
        return 269 + (data[at] << 8 | data[at + 1]), at + 2
    if value == 15:
        raise IndexError("reserved")
    return value, at


@dataclass
class CoapResource:
    """A resource of a device, and what was asked of it."""

    device: str
    resource: str
    methods: Counter[str] = field(default_factory=Counter)
    clients: Counter[str] = field(default_factory=Counter)
    refused_count: int = 0
    report_count: int = 0  # sent by the device because somebody observes it
    said: Counter[str] = field(default_factory=Counter)  # what it stood at, or was set to


@dataclass
class CoapAnalysis(IndustrialAnalysis):
    resources: list[CoapResource] = field(default_factory=list)


class _Reader(Exchanges):
    home, shared = frozenset({COAP_PORT}), frozenset({COAPS_PORT})
    protocol = "CoAP"
    unknown = frozenset({"not implemented"})
    absent = frozenset({"not found"})

    def __init__(self) -> None:
        super().__init__()
        self.rows: dict[tuple[str, str], CoapResource] = {}
        self.full = False
        self.seen: dict[tuple[Talk, bool, int], float] = {}  # message numbers: one that comes again is sent again
        self.watched: dict[tuple[Talk, bytes], str] = {}
        self.looked = Lookers()
        self.sealed: Counter[tuple[str, str]] = Counter()

    def size(self, data: bytes) -> Optional[int]:
        return len(data) if parse(data) is not None else 0

    def role(self, payload: bytes) -> Optional[bool]:
        said = parse(payload)
        return None if said is None or said.code == (0, 0) else said.code[0] == 0

    def misread(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> None:
        super().misread(raw, talk, asks, origin)
        if 20 <= raw[0] <= 26 and raw[1:2] == b"\xfe":
            self.sealed[talk.pair] += 1

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        said = parse(raw)
        if said is None:
            return []
        key, ts = (talk, asks, said.number), origin[1] or 0.0
        again = said.kind < 2 and key in self.seen and ts - self.seen[key] < 247  # EXCHANGE_LIFETIME
        self.seen[key] = ts
        if said.code == (0, 0):
            return ["Reset" if said.kind == 3 else "Acknowledged" if said.kind == 2 else "Ping"]
        if again:
            return ["Sent again"]
        if said.code[0] == 0:
            return [self._request(said, talk, origin)]
        return [self._answer(said, talk, origin)]

    def _request(self, said: Message, talk: Talk, origin: Any) -> str:
        method, place = _METHODS[said.code[1]], said.place
        act = _DELETED if method == "DELETE" else None if method in _KINDS else _WRITTEN
        content = said.content() if method != "GET" else ""
        self.asked(talk, said.token, method, _KINDS.get(method, "write"), origin, act, f"{place}: {content}" if act is _WRITTEN and content
                   else place,
                   (place, method, content))
        if place == _DIRECTORY:
            self.looked.ask(talk, origin)
        else:
            self.looked.busy.add(talk.client)
        if said.option(_OBSERVE) == 0 and len(self.watched) < _MOST:
            self.watched[talk, said.token] = place
        elif said.option(_OBSERVE) == 1:
            self.watched.pop((talk, said.token), None)
        row = self._row(talk.server, place)
        if row is not None:
            row.methods[method] += 1
            row.clients[talk.client] += 1
        return method

    def _answer(self, said: Message, talk: Talk, origin: Any) -> str:
        refusal = _ANSWERS.get(said.code, "") if said.code[0] > 2 else ""
        waiting = self.waits(talk, said.token)
        if waiting is None:
            place = self.watched.get((talk, said.token))
            row = self._row(talk.server, place) if place is not None else None
            if row is None:
                return "Answer"
            row.report_count += 1
            self._said(row, said.content())
            return "Report"
        place, method, content = waiting.about
        self.answered(talk, said.token, refusal)
        row = self._row(talk.server, place)
        if row is not None:
            row.refused_count += bool(refusal)
            if not refusal and place != _DIRECTORY:
                self._said(row, said.content() if method in ("GET", "FETCH") else content)
        return f"{method} (answer)"

    def _row(self, device: str, place: str) -> Optional[CoapResource]:
        row = self.rows.get((device, place))
        if row is None:
            if len(self.rows) >= _MOST:
                self.full = True
                return None
            row = self.rows[device, place] = CoapResource(device, place)
        return row

    @staticmethod
    def _said(row: CoapResource, text: str) -> None:
        if text and (text in row.said or len(row.said) < _SAID):
            row.said[text] += 1

    def tell(self) -> None:
        super().tell()
        self.looked.tell(self.acts, "CoAP devices identified", "for what they offer")

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        analysis.errors += [f"{plural(count, 'packet')} between {client} and {device} not read: CoAP over DTLS is encrypted."
                            for (client, device), count in self.sealed.items()]
        if self.full:
            analysis.errors.append(f"More than {_MOST:,} resources: the others are not listed (PCAPPER_MAX_COAP_RESOURCES).")


@memoize_analysis
def analyze_coap(path: Path, show_status: bool = True) -> CoapAnalysis:
    reader = _Reader()
    seen = analyze_port_protocol(port_key="coap", path=path, protocol_name="CoAP", udp_ports={COAP_PORT, COAPS_PORT}, reader=reader,
                                 show_status=show_status)
    return CoapAnalysis(**{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)},
                        resources=sorted(reader.rows.values(), key=lambda row: (-sum(row.methods.values()) - row.report_count, row.device,
                            row.resource)))
