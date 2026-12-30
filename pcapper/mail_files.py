"""The messages that SMTP, POP3 and IMAP carried and the files attached to
them, for ``--files``."""

from __future__ import annotations

import re
from dataclasses import dataclass
from email import message_from_bytes
from email.header import decode_header, make_header
from email.message import Message as MimeMessage
from email.parser import BytesHeaderParser
from typing import Iterator, List, Optional, Tuple

from .file_types import extension_for

_DATA = re.compile(rb"(?im)^(?:DATA[ \t]*\r?\n|BDAT[ \t]+(\d{1,12})([ \t]+LAST)?[ \t]*\r?\n)")
_HEADER = rb"[!-9;-~]{1,64}:"  # how every message begins
_RETRIEVED = re.compile(rb"(?m)^\+OK[^\r\n]*\r?\n(?=" + _HEADER + rb")")
_LITERAL = re.compile(rb"(?:<(\d{1,12})> )?\{(\d{1,12})\+?\}\r\n")
_DEEPEST = 100  # parts inside parts; mail programs don't go that far
_LONGEST_HEADER = 32_768  # that is decoded, in characters
_ENCODED = ("base64", "quoted-printable", "x-uuencode", "uuencode", "x-uue", "uue")


@dataclass
class Message:
    """A mail as it was written, taken out of the protocol around it."""

    start: int  # its place in the stream
    end: int
    content: bytes
    whole: bool  # its end is in the capture


@dataclass
class Attachment:
    name: str
    content: bytes
    content_type: str
    whole: bool


def messages(protocol: str, stream: bytes, from_client: bool) -> Iterator[Message]:
    """The mails that one direction of a connection carried."""
    if protocol == "SMTP" and from_client:
        return _submitted(stream)
    if protocol == "POP3" and not from_client:
        return _retrieved(stream)
    return _literals(stream) if protocol == "IMAP" else iter(())


def _submitted(stream: bytes) -> Iterator[Message]:
    """What an SMTP client sent after DATA, or in the chunks of BDAT (RFC 3030)."""
    at = first = 0
    chunks: List[bytes] = []
    while found := _DATA.search(stream, at):
        start = found.end()
        if found[1] is None:
            end, at, whole = _dotted(stream, start)
            yield Message(start, end, _unstuffed(stream[start:end]), whole)
            continue
        size = int(found[1])
        first = first if chunks else start
        chunks.append(stream[start : start + size])
        at = min(start + size, len(stream))
        cut = len(chunks[-1]) < size
        if found[2] or cut:
            yield Message(first, at, b"".join(chunks), not cut)
            chunks = []
    if chunks:
        yield Message(first, at, b"".join(chunks), False)


def _retrieved(stream: bytes) -> Iterator[Message]:
    """What a POP3 server sent for RETR and TOP."""
    at = 0
    while found := _RETRIEVED.search(stream, at):
        start = found.end()
        end, at, whole = _dotted(stream, start)
        yield Message(start, end, _unstuffed(stream[start:end]), whole)


def _literals(stream: bytes) -> Iterator[Message]:
    """The mails among the literals of an IMAP stream: fetched ones from the
    server, appended ones from the client. Large ones are fetched in parts,
    each with its offset."""
    at = 0
    mail: Optional[Message] = None
    while found := _LITERAL.search(stream, at):
        start, offset, size = found.end(), int(found[1] or 0), int(found[2])
        content = stream[start : start + size]
        at = start + len(content)
        if offset:
            if mail and offset == len(mail.content):
                mail.content += content
                mail.end, mail.whole = at, len(content) == size
        elif re.match(_HEADER, content):
            if mail:
                yield mail
            mail = Message(start, at, content, len(content) == size)
    if mail:
        yield mail


def _dotted(stream: bytes, start: int) -> Tuple[int, int, bool]:
    """Where a message that a lone dot ends does so, where the stream goes on,
    and whether that dot is there."""
    if stream.startswith(b".\r\n", start):
        return start, start + 3, True
    at = stream.find(b"\r\n.\r\n", start)
    return (len(stream), len(stream), False) if at < 0 else (at + 2, at + 5, True)


def _unstuffed(message: bytes) -> bytes:
    return re.sub(rb"(?m)^\.", b"", message)


def parsed(content: bytes) -> MimeMessage:
    """A mail with its parts. One whose parts are nested without end, which
    ends the parser too, keeps its headers, and all the rest as one text."""
    try:
        mail = message_from_bytes(content)
        level, depth = [mail], 0
        while level and depth <= _DEEPEST:
            level = [part for one in level if one.is_multipart() for part in one.get_payload()]  # type: ignore[misc, union-attr]
            depth += 1
        if not level:
            return mail
    except RecursionError:
        pass
    return BytesHeaderParser().parsebytes(content)


def attachments(mail: Message, damaged: bool = False) -> List[Attachment]:
    """The files in a mail, those in attached mails too. ``damaged``: some of
    its bytes are not in the capture, with zeros in their place."""
    parts = [part for part in parsed(mail.content).walk() if not part.is_multipart()]
    found = []
    for part in parts:
        name = decoded_words(part.get_filename() or "")
        if not name:
            if not str(part.get("content-disposition", "")).strip().lower().startswith("attachment"):
                continue
            name = f"attachment.{extension_for(part.get_content_type()) or 'bin'}"
        content = part.get_payload(decode=True)
        if not content:
            continue
        encoded = str(part.get("content-transfer-encoding", "")).strip().lower() in _ENCODED
        lost = damaged and (not encoded or "\0" in str(part.get_payload()))
        cut = not mail.whole and part is parts[-1]
        found.append(Attachment(name, bytes(content), part.get_content_type(), not lost and not cut))
    return found


def decoded_words(name: str) -> str:
    """A name or a header written in encoded words (RFC 2047)."""
    if "=?" not in name:
        return name
    if len(name) > _LONGEST_HEADER:  # the time it takes grows with the square of the length
        return decoded_words(name[:_LONGEST_HEADER]) + name[_LONGEST_HEADER:]
    try:
        return str(make_header(decode_header(name)))
    except (LookupError, ValueError, UnicodeError):
        return name
