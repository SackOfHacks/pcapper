"""Messages as HTTP and SIP write them -- a first line, header lines, a body --
read from one direction of a TCP connection in the order it was sent.

winrm.py reads the SOAP messages of WinRM with it, voip.py SIP over TCP; each
says by which bytes one of its messages begins. The analyzers of web traffic
have readers of their own, which also keep files and follow sessions."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .tcp_order import InOrder
from .utils import text_of

_MOST_HEAD, _MOST_LINE = 65536, 4096
_MOST_BODY = 1 << 20  # kept of it
_HEAD_END_RE = re.compile(rb"\r?\n\r?\n")
_CHUNK_RE = re.compile(rb"(?:\r\n)?([0-9A-Fa-f]{1,8})[^\r\n]{0,200}\r\n")
_CHUNKED = -1


@dataclass
class HeadedMessage:
    first_line: str
    headers: list[tuple[str, str]] = field(default_factory=list)  # names in small letters
    body: bytes = b""
    whole: bool = True  # the capture has all of the body
    origin: Any = None  # of its first byte

    def get(self, *names: str) -> str:
        """The first header of one of these names."""
        return next((value for name, value in self.headers if name in names), "")

    def all(self, *names: str) -> list[str]:
        return [value for name, value in self.headers if name in names]


def read_message(data: bytes, origin: Any = None) -> HeadedMessage:
    """The message that a datagram carries."""
    data = data.lstrip(b"\r\n")
    end = _HEAD_END_RE.search(data)
    message = _head(data[: end.start()] if end else data, origin)
    message.body = data[end.end() :] if end else b""
    return message


def _head(head: bytes, origin: Any) -> HeadedMessage:
    first, *rest = text_of(head).replace("\r\n", "\n").split("\n")
    headers: list[tuple[str, str]] = []
    for line in rest:
        if line[:1] in (" ", "\t") and headers:  # goes on with the line before
            headers[-1] = (headers[-1][0], f"{headers[-1][1]} {line.strip()}")
            continue
        name, colon, value = line.partition(":")
        if colon:
            headers.append((name.strip().lower(), value.strip()))
    return HeadedMessage(first.strip(), headers, origin=origin)


_NO_BODY_RE = re.compile(r"HTTP/1\.\d (?:1\d\d|204|304)\b")  # RFC 9112 6.3; SIP's 1xx have one


def _size_of_body(message: HeadedMessage) -> int:
    if _NO_BODY_RE.match(message.first_line):
        return 0
    if "chunked" in message.get("transfer-encoding").lower():
        return _CHUNKED
    size = message.get("content-length", "l")
    return int(size) if size.isascii() and size.isdigit() and len(size) < 12 else 0


class HeadedMessages(InOrder):
    """``opens`` tells whether bytes begin with a first line of the protocol;
    ``bodiless`` whether a message has no body whatever its headers say, as
    the answer to a HEAD: only who reads both directions knows that. What does
    not belong to a message is left out."""

    def __init__(self, opens: Callable[[bytes], object], bodiless: Optional[Callable[[HeadedMessage], bool]] = None) -> None:
        super().__init__()
        self.opens, self.bodiless = opens, bodiless
        self.buffer = bytearray()  # a head that is not whole yet, or a body in chunks
        self.origin: Any = None
        self.begun = False  # the buffer holds the beginning of a message
        self.message: Optional[HeadedMessage] = None  # whose body is being read
        self.body = bytearray()
        self.left = 0  # bytes of that body still to come

    def take(self, data: bytes, origin: Any) -> list[HeadedMessage]:
        out: list[HeadedMessage] = []
        while data:
            if self.message is not None:
                data = self._chunks(data) if self.left == _CHUNKED else self._part(data)
            else:
                if not self.buffer:
                    data = data.lstrip(b"\r\n")  # SIP keeps connections open with empty lines
                    self.origin, self.begun = origin, False
                read = len(self.buffer)
                self.buffer += data
                if not self.begun:
                    if b"\n" not in self.buffer and len(self.buffer) < _MOST_LINE:
                        break  # the first line goes on in the next segment
                    if not self.opens(bytes(self.buffer)):
                        self.buffer.clear()
                        if not self.opens(data):
                            break
                        self.buffer += data
                        self.origin, read = origin, 0
                    self.begun = True
                end = _HEAD_END_RE.search(self.buffer, max(0, read - 3))  # not in what was searched with the last segment
                if end is None:
                    if len(self.buffer) > _MOST_HEAD:
                        self.buffer.clear()
                    break
                self.message, data = _head(bytes(self.buffer[: end.start()]), self.origin), bytes(self.buffer[end.end() :])
                self.buffer.clear()
                self.left = 0 if self.bodiless and self.bodiless(self.message) else _size_of_body(self.message)
            if self.message is not None and not self.left:
                out += self.flush()
        return out

    def skip(self, missing: int, origin: Any) -> list[HeadedMessage]:
        if self.message is not None and 0 < missing <= self.left:
            self.message.whole = False
            self.left -= missing
            if self.left:
                return []
        return self.flush()

    def flush(self) -> list[HeadedMessage]:
        message, self.message = self.message, None
        if message is not None:
            message.body, message.whole = bytes(self.body), message.whole and not self.left
        self.body.clear()
        self.buffer.clear()
        self.left = 0
        return [message] if message is not None else []

    def _part(self, data: bytes) -> bytes:
        part = data[: self.left]
        self.left -= len(part)
        self.body += part[: max(0, _MOST_BODY - len(self.body))]
        return data[len(part) :]

    def _chunks(self, data: bytes) -> bytes:
        self.buffer += data
        while found := _CHUNK_RE.match(self.buffer):
            size, end = int(found[1], 16), found.end()
            if not size:
                rest = bytes(self.buffer[end:])
                self.left = 0
                return rest[2:] if rest.startswith(b"\r\n") else rest
            if len(self.buffer) < end + size:
                return b""
            self.body += self.buffer[end : end + size][: max(0, _MOST_BODY - len(self.body))]
            del self.buffer[: end + size]
        if len(self.buffer) > 300:  # no line of a chunk
            self.left = 0
        return b""
