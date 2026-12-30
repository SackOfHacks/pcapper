from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


OPENVPN_OPCODES = {
    1: "OpenVPN P_CONTROL_HARD_RESET_CLIENT_V1",
    2: "OpenVPN P_CONTROL_HARD_RESET_SERVER_V1",
    3: "OpenVPN P_CONTROL_SOFT_RESET_V1",
    4: "OpenVPN P_CONTROL_V1",
    5: "OpenVPN P_ACK_V1",
    6: "OpenVPN P_DATA_V1",
    7: "OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2",
    8: "OpenVPN P_CONTROL_HARD_RESET_SERVER_V2",
    9: "OpenVPN P_DATA_V2",
    10: "OpenVPN P_CONTROL_HARD_RESET_CLIENT_V3",
}

OPENVPN_CONTROL_OPCODES = {1, 2, 3, 4, 5, 7, 8, 10}
OPENVPN_CLIENT_RESET_OPCODES = {1, 7, 10}
OPENVPN_SERVER_RESET_OPCODES = {2, 8}

# Upper bound on a plausible OpenVPN-over-TCP *control* frame. Control packets
# are sized by --tls-mtu (default 1250), so real ones sit far below this. The
# bound is what stops text protocols from parsing as OpenVPN: two printable
# ASCII bytes read as a u16 length are always >= 0x2020 (8224), and e.g. an
# HTTP response ("HT" = 18516, then "T" = opcode 10) otherwise decoded as a
# P_CONTROL_HARD_RESET_CLIENT_V3 frame once the stream exceeded ~18.5 KB.
OPENVPN_MAX_TCP_CONTROL_FRAME = 4096


@dataclass(frozen=True)
class OpenVpnFrame:
    opcode: int
    key_id: int
    name: str
    frame_len: int


@dataclass(frozen=True)
class OpenVpnControlPayload:
    opcode: int
    key_id: int
    packet_id: int | None
    data: bytes
    frame_len: int


def openvpn_opcode_name(opcode: int) -> str:
    return OPENVPN_OPCODES.get(opcode, f"OpenVPN opcode {opcode}")


def _parse_opcode_byte(value: int) -> tuple[int, int] | None:
    opcode = (int(value) >> 3) & 0x1F
    key_id = int(value) & 0x07
    if opcode not in OPENVPN_OPCODES:
        return None
    return opcode, key_id


def iter_openvpn_tcp_frames(payload: bytes) -> Iterable[OpenVpnFrame]:
    """Yield OpenVPN-over-TCP frames from a payload.

    OpenVPN TCP packets are length-prefixed: u16 big-endian length followed by
    opcode/key-id in the high/low bits of the first framed byte. Captures may
    contain one frame, a partial frame, or several coalesced frames; accept the
    complete leading frame(s) and ignore trailing partial bytes.
    """
    offset = 0
    total = len(payload or b"")
    while offset + 3 <= total:
        declared_len = int.from_bytes(payload[offset : offset + 2], "big")
        if declared_len <= 0:
            return
        frame_start = offset + 2
        frame_end = frame_start + declared_len
        if frame_end > total:
            return
        parsed = _parse_opcode_byte(payload[frame_start])
        if parsed is None:
            return
        opcode, key_id = parsed
        if (
            opcode in OPENVPN_CONTROL_OPCODES
            and declared_len > OPENVPN_MAX_TCP_CONTROL_FRAME
        ):
            return
        yield OpenVpnFrame(opcode, key_id, openvpn_opcode_name(opcode), declared_len)
        offset = frame_end


def iter_openvpn_tcp_frame_payloads(payload: bytes) -> Iterable[bytes]:
    """Yield OpenVPN TCP frame bodies, without the two-byte length prefix.

    The returned bytes still include OpenVPN's opcode/key-id byte and any
    control-channel metadata. Consumers that need embedded TLS records should
    scan inside the frame body rather than assuming TLS starts at offset zero.
    """
    offset = 0
    total = len(payload or b"")
    while offset + 3 <= total:
        declared_len = int.from_bytes(payload[offset : offset + 2], "big")
        if declared_len <= 0:
            return
        frame_start = offset + 2
        frame_end = frame_start + declared_len
        if frame_end > total:
            return
        parsed = _parse_opcode_byte(payload[frame_start])
        if parsed is None:
            return
        yield bytes(payload[frame_start:frame_end])
        offset = frame_end


def _parse_openvpn_control_payload(frame_payload: bytes) -> OpenVpnControlPayload | None:
    parsed = _parse_opcode_byte(frame_payload[0]) if frame_payload else None
    if parsed is None:
        return None
    opcode, key_id = parsed
    if opcode not in OPENVPN_CONTROL_OPCODES:
        return None

    pos = 1 + 8  # opcode/key-id + local session_id
    if pos >= len(frame_payload):
        return None
    ack_count = frame_payload[pos]
    pos += 1
    ack_bytes = ack_count * 4
    if pos + ack_bytes > len(frame_payload):
        return None
    pos += ack_bytes
    if ack_count:
        if pos + 8 > len(frame_payload):
            return None
        pos += 8  # remote_session_id

    packet_id: int | None = None
    if opcode != 5:  # P_ACK_V1 has no message packet-id or payload.
        if pos + 4 > len(frame_payload):
            return None
        packet_id = int.from_bytes(frame_payload[pos : pos + 4], "big")
        pos += 4

    return OpenVpnControlPayload(
        opcode=opcode,
        key_id=key_id,
        packet_id=packet_id,
        data=bytes(frame_payload[pos:]),
        frame_len=len(frame_payload),
    )


def iter_openvpn_tcp_control_payloads(payload: bytes) -> Iterable[OpenVpnControlPayload]:
    """Yield OpenVPN control-channel data after stripping protocol headers."""
    for frame_payload in iter_openvpn_tcp_frame_payloads(payload):
        parsed = _parse_openvpn_control_payload(frame_payload)
        if parsed is not None:
            yield parsed


class ControlChannel:
    """One direction of a control channel: the TLS bytes it carries, in the
    order of its message numbers. With ``--tls-auth`` a digest, a counter and
    a time stand in front of them; ``--tls-crypt`` leaves nothing to read."""

    _DIGESTS = (0, 20, 32, 64, 16, 28, 48)  # none, SHA-1, SHA-256, SHA-512, MD5, SHA-224, SHA-384
    _MOST_WAITING = 64

    def __init__(self) -> None:
        self._digests: tuple[int, ...] = ()  # those that fit so far
        self._next = 0
        self._waiting: dict[int, bytes] = {}

    @staticmethod
    def carries(frame: bytes) -> bool:
        """Whether a frame may hold part of a TLS message."""
        return len(frame) > 14 and frame[0] >> 3 in (3, 4)

    def reads(self, frame: bytes) -> bool:
        """Whether a frame holds the start of a TLS message."""
        return self.carries(frame) and bool(self._starts(frame))

    def take(self, frame: bytes) -> bytes:
        """What has become readable with this frame."""
        if not self._digests:
            starts = self._starts(frame)
            if not starts:
                return b""
            self._digests, self._next = tuple(starts), min(number for number, _data in starts.values())
        found = {digest: message for digest in self._digests if (message := self._message(frame, digest)) is not None
                 and abs(message[0] - self._next) <= self._MOST_WAITING}
        if not found:
            return b""
        self._digests = tuple(found)
        number, data = found[self._digests[0]]
        if number >= self._next:
            self._waiting[number] = data
        ready = b""
        while self._next in self._waiting:
            ready += self._waiting.pop(self._next)
            self._next += 1
        return ready

    def _starts(self, frame: bytes) -> dict[int, tuple[int, bytes]]:
        messages = {digest: self._message(frame, digest) for digest in self._DIGESTS}
        return {digest: found for digest, found in messages.items() if found is not None and found[1][:2] == b"\x16\x03"}

    @staticmethod
    def _message(frame: bytes, digest: int) -> tuple[int, bytes] | None:
        at = 9 + (digest + 8 if digest else 0)
        if len(frame) <= at or frame[at] > 8:
            return None
        acknowledged = frame[at]
        at += 1 + (4 * acknowledged + 8 if acknowledged else 0)
        number = int.from_bytes(frame[at : at + 4], "big")
        return (number, bytes(frame[at + 4 :])) if len(frame) > at + 4 and number < 1 << 16 else None


def _stamped(data: bytes) -> bool:
    """A packet counter near its start and the time: what ``--tls-auth`` and
    ``--tls-crypt`` put into every control message against replay. From 2.6
    on the counter may start at 0x0f000001 (a build before it: 0x0a010001)."""
    number, when = int.from_bytes(data[:4], "big"), int.from_bytes(data[4:8], "big")
    return len(data) >= 8 and 1 <= number & 0xFFFF <= 64 and number >> 16 in (0, 0x0F00, 0x0A01) and 946_684_800 <= when < 4_102_444_800


def _sealed_reset(frame: bytes) -> bool:
    """A reset under ``--tls-crypt``: counter and time, a 32-byte tag, and at
    least five sealed bytes; the third version adds the client's wrapped key.
    A DNS query whose number starts with 0x38 or 0x50 reads the same, but for
    its counts where a random session number belongs."""
    least = 340 if frame[0] >> 3 == 10 else 54
    return len(frame) >= least and _stamped(frame[9:17]) and frame[4:9] != b"\0\x01\0\0\0"


def client_reset(frame: bytes, size: int) -> bool:
    """Whether a message is the reset that opens a connection: its layout
    leaves no room for chance (no acknowledgement, message number 0)."""
    if len(frame) != size or size < 14 or frame[0] & 7 or frame[0] >> 3 not in OPENVPN_CLIENT_RESET_OPCODES or not any(frame[1:9]):
        return False
    if any(frame[9 + (digest + 8 if digest else 0) :] == bytes(5) and (not digest or _stamped(frame[9 + digest :]))
           for digest in ControlChannel._DIGESTS):
        return True
    return _sealed_reset(frame)


def server_reset(frame: bytes, size: int, client: bytes) -> bool:
    """Whether a message is the server's answer to the reset of the client
    with this session number: it repeats the number, unless it is sealed."""
    if len(frame) != size or size < 14 or frame[0] & 7 or frame[0] >> 3 not in OPENVPN_SERVER_RESET_OPCODES:
        return False
    return client in frame[9:] or _sealed_reset(frame)


def openvpn_tcp_control_opcodes(payload: bytes) -> list[int]:
    return [
        frame.opcode
        for frame in iter_openvpn_tcp_frames(payload)
        if frame.opcode in OPENVPN_CONTROL_OPCODES
    ]


def openvpn_tcp_session_start(payload: bytes) -> bool:
    """True when ``payload`` opens an OpenVPN-over-TCP session: its first
    frame is a HARD_RESET (client or server). Any binary segment can parse as
    a length-prefixed "control frame" by chance (e.g. ``00 10 38``), so only a
    direction's first payload starting with a reset identifies OpenVPN."""
    # A reset is tens to a few hundred bytes (tls-crypt-v2 keys included): a
    # Kerberos-authenticated DCE-RPC bind (05 00 0b ...) reads as a 1,280-byte
    # frame with opcode 1, CLIENT_HARD_RESET_V1, and the DC's dynamic RPC port
    # was "OpenVPN".
    if len(payload) >= 2 and int.from_bytes(payload[:2], "big") > 1024:
        return False
    for frame in iter_openvpn_tcp_frames(payload):
        return frame.opcode in OPENVPN_CLIENT_RESET_OPCODES | OPENVPN_SERVER_RESET_OPCODES
    return False


def is_openvpn_tcp_control(payload: bytes) -> bool:
    """True when whole OpenVPN frames fill the payload and one is a control
    frame. About one in a hundred segments of a binary download starts with
    bytes that read as a control frame; none of them also ends with one."""
    frames = list(iter_openvpn_tcp_frames(payload))
    if sum(frame.frame_len + 2 for frame in frames) != len(payload or b""):
        return False
    return any(frame.opcode in OPENVPN_CONTROL_OPCODES for frame in frames)
