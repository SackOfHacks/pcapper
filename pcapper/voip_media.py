"""What carries the sound of a call: RTP and RTCP; and STUN/TURN, by which a
phone learns its public address.

G.711 is the one codec that is turned back into sound, since it is a table
lookup for each byte (``audioop``, which had it, left Python with 3.13);
G.729, G.722, iLBC and Opus need a codec of their own and are only named."""

from __future__ import annotations

import struct
import wave
from collections import Counter
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path
from typing import Optional

from .utils import open_private

# RFC 3551 static payload types.
CODECS = {
    0: "PCMU/8000", 3: "GSM/8000", 4: "G723/8000", 5: "DVI4/8000",
    6: "DVI4/16000", 7: "LPC/8000", 8: "PCMA/8000", 9: "G722/8000",
    10: "L16/44100/2", 11: "L16/44100", 12: "QCELP/8000", 13: "CN/8000",
    14: "MPA/90000", 15: "G728/8000", 16: "DVI4/11025", 17: "DVI4/22050",
    18: "G729/8000", 25: "CelB/90000", 26: "JPEG/90000", 28: "nv/90000",
    31: "H261/90000", 32: "MPV/90000", 33: "MP2T/90000", 34: "H263/90000",
}

# RFC 3550 reserves 72-76 so an RTCP packet is never read as RTP.
RTCP_SHADOW_PAYLOAD_TYPES = frozenset(range(72, 77))

RTCP_PACKET_TYPES = {
    200: "Sender Report", 201: "Receiver Report", 202: "Source Description",
    203: "Goodbye", 204: "Application-Defined", 205: "Transport Feedback",
    206: "Payload-Specific Feedback", 207: "Extended Report",
}

RTCP_SDES_ITEMS = {
    1: "CNAME", 2: "NAME", 3: "EMAIL", 4: "PHONE", 5: "LOC",
    6: "TOOL", 7: "NOTE", 8: "PRIV",
}

# RFC 4733 telephone-event codes.
DTMF_EVENTS = {
    **{n: str(n) for n in range(10)},
    10: "*", 11: "#", 12: "A", 13: "B", 14: "C", 15: "D", 16: "!",
}

# Ports whose traffic must never be promoted to RTP no matter how the first two
# bytes fall. Every one of these carries binary that can satisfy a two-bit
# version field by accident.
NON_RTP_UDP_PORTS = frozenset(
    {53, 67, 68, 69, 88, 123, 137, 138, 161, 162, 389, 500, 514, 520, 546, 547,
     623, 1194, 1701, 1812, 1813, 1900, 2427, 2727, 4500, 4569, 5353, 5355,
     47808}
)

STUN_MAGIC_COOKIE = b"\x21\x12\xa4\x42"
STUN_METHODS = {
    0x0001: "Binding", 0x0003: "Allocate", 0x0004: "Refresh",
    0x0006: "Send", 0x0007: "Data", 0x0008: "CreatePermission",
    0x0009: "ChannelBind",
}
STUN_ATTRS = {
    0x0001: "MAPPED-ADDRESS", 0x0006: "USERNAME", 0x0008: "MESSAGE-INTEGRITY",
    0x0009: "ERROR-CODE", 0x0014: "REALM", 0x0015: "NONCE",
    0x0020: "XOR-MAPPED-ADDRESS", 0x000C: "CHANNEL-NUMBER",
    0x000D: "LIFETIME", 0x0012: "XOR-PEER-ADDRESS",
    0x0016: "XOR-RELAYED-ADDRESS", 0x0019: "REQUESTED-TRANSPORT",
    0x8022: "SOFTWARE", 0x0024: "PRIORITY", 0x0025: "USE-CANDIDATE",
}


# --- G.711 ------------------------------------------------------------------
def _build_ulaw_table() -> tuple[int, ...]:
    """ITU-T G.711 mu-law -> 16-bit signed PCM, precomputed for all 256 bytes."""
    exp_lut = (0, 132, 396, 924, 1980, 4092, 8316, 16764)
    table = []
    for byte in range(256):
        value = ~byte & 0xFF
        sign = value & 0x80
        exponent = (value >> 4) & 0x07
        mantissa = value & 0x0F
        sample = exp_lut[exponent] + (mantissa << (exponent + 3))
        table.append(-sample if sign else sample)
    return tuple(table)


def _build_alaw_table() -> tuple[int, ...]:
    """ITU-T G.711 A-law -> 16-bit signed PCM, precomputed for all 256 bytes."""
    table = []
    for byte in range(256):
        value = byte ^ 0x55
        sign = value & 0x80
        exponent = (value & 0x70) >> 4
        mantissa = value & 0x0F
        if exponent == 0:
            sample = (mantissa << 4) + 8
        else:
            sample = ((mantissa << 4) + 0x108) << (exponent - 1)
        table.append(-sample if sign else sample)
    return tuple(table)


ULAW_TABLE = _build_ulaw_table()
ALAW_TABLE = _build_alaw_table()

# Payload types this module can turn back into audio.


def decode_g711(payload: bytes, payload_type: int) -> bytes:
    """Decode G.711 to little-endian 16-bit PCM. Empty for any other codec."""
    if payload_type == 0:
        table = ULAW_TABLE
    elif payload_type == 8:
        table = ALAW_TABLE
    else:
        return b""
    return struct.pack(f"<{len(payload)}h", *(table[b] for b in payload))


def write_wav(path: Path, pcm: bytes, sample_rate: int = 8000) -> None:
    """Write 16-bit mono PCM to a RIFF/WAVE file."""
    with open_private(path, "wb") as raw_handle:
        with wave.open(raw_handle, "wb") as handle:
            handle.setnchannels(1)
            handle.setsampwidth(2)
            handle.setframerate(sample_rate)
            handle.writeframes(pcm)


# --- RTP --------------------------------------------------------------------
@dataclass
class RtpState:
    """What is known of the sound that one port sends another under one SSRC."""

    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    ssrc: int
    payload_type: int
    clock_rate: int = 8000
    packets: int = 0
    duplicates: int = 0
    expected: int = 0  # by the numbers of the packets
    restarts: int = 0
    highest_seq: Optional[int] = None
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    jitter: float = 0.0  # in units of the clock
    transit: Optional[float] = None
    seen_seqs: bytearray = field(default_factory=lambda: bytearray(8192))  # one bit a number
    dtmf: list[str] = field(default_factory=list)
    last_dtmf_event: Optional[tuple] = None  # the key, and when it was pressed
    payload_types: Counter[int] = field(default_factory=Counter)
    audio: bytearray = field(default_factory=bytearray)

    @property
    def lost(self) -> int:
        return max(0, self.expected - (self.packets - self.duplicates))


# A stream goes on when its number is less than so many ahead of the highest or
# behind it; else it counts anew (RFC 3550 A.1 has 3,000 and 100).
_AHEAD, _BEHIND = 3_000, 1_000


def _forget(seen: bytearray, first: int, count: int) -> None:
    """Clear the bits of ``count`` numbers from ``first`` on."""
    while count:
        at = (first & 0xFFFF) >> 3
        if first & 7 or count < 8:
            seen[at] &= ~(1 << (first & 7)) & 0xFF
            first, count = first + 1, count - 1
        else:
            whole = min(count >> 3, 8192 - at)
            seen[at : at + whole] = bytes(whole)
            first, count = first + 8 * whole, count - 8 * whole


def is_rtp_candidate(payload: bytes, sport: int, dport: int) -> bool:
    """Structural test for an RTP header, before SSRC agreement confirms it.

    Intentionally conservative. Any UDP payload can satisfy a two-bit version
    field, so this rejects everything with a cheaper explanation first; the
    caller then requires several packets to agree on a 32-bit SSRC, which does
    not happen by chance.
    """
    if len(payload) < 12:
        return False
    if sport in NON_RTP_UDP_PORTS or dport in NON_RTP_UDP_PORTS:
        return False
    if payload[0] >> 6 != 2:
        return False
    payload_type = payload[1] & 0x7F
    if payload_type in RTCP_SHADOW_PAYLOAD_TYPES:
        return False
    # STUN shares the media port during ICE and its cookie is unmistakable.
    if len(payload) >= 8 and payload[4:8] == STUN_MAGIC_COOKIE:
        return False
    # DTLS record types 20-23 with a plausible version — DTLS-SRTP setup.
    if payload[0] in (0x14, 0x15, 0x16, 0x17) and payload[1] == 0xFE:
        return False
    csrc_count = payload[0] & 0x0F
    header_len = 12 + 4 * csrc_count
    return len(payload) >= header_len


def parse_rtp(payload: bytes) -> Optional[dict]:
    """Split an RTP packet into header fields plus its payload."""
    if len(payload) < 12:
        return None
    byte0, byte1 = payload[0], payload[1]
    csrc_count = byte0 & 0x0F
    extension = bool(byte0 & 0x10)
    padding = bool(byte0 & 0x20)
    offset = 12 + 4 * csrc_count
    if extension:
        if len(payload) < offset + 4:
            return None
        ext_words = int.from_bytes(payload[offset + 2 : offset + 4], "big")
        offset += 4 + 4 * ext_words
    if offset > len(payload):
        return None
    body = payload[offset:]
    if padding and body:
        pad = body[-1]
        if 0 < pad <= len(body):
            body = body[:-pad]
    return {
        "payload_type": byte1 & 0x7F,
        "marker": bool(byte1 & 0x80),
        "sequence": int.from_bytes(payload[2:4], "big"),
        "timestamp": int.from_bytes(payload[4:8], "big"),
        "ssrc": int.from_bytes(payload[8:12], "big"),
        "csrc_count": csrc_count,
        "payload": body,
    }


def update_rtp_state(state: RtpState, parsed: dict, ts: Optional[float], keep_audio: bool = False, max_audio_bytes: int = 0) -> None:
    """Count one packet of a stream."""
    seq = int(parsed["sequence"])
    state.packets += 1
    state.payload_types[int(parsed["payload_type"])] += 1
    ahead = _AHEAD if state.highest_seq is None else (seq - state.highest_seq) & 0xFFFF
    if _AHEAD <= ahead < 0x10000 - _BEHIND:
        state.restarts += state.highest_seq is not None
        state.expected += 1
        state.seen_seqs[:] = bytes(8192)
        state.highest_seq = seq
    elif 0 < ahead < _AHEAD:
        state.expected += ahead
        _forget(state.seen_seqs, seq - ahead + 1 & 0xFFFF, ahead)
        state.highest_seq = seq
    repeated = bool(state.seen_seqs[seq >> 3] & 1 << (seq & 7))
    state.duplicates += repeated
    state.seen_seqs[seq >> 3] |= 1 << (seq & 7)
    if ts is not None:
        state.first_seen = ts if state.first_seen is None else min(state.first_seen, ts)
        state.last_seen = ts if state.last_seen is None else max(state.last_seen, ts)
        transit = ts * state.clock_rate - int(parsed["timestamp"])
        if state.transit is not None:  # RFC 3550 A.8
            state.jitter += (abs(transit - state.transit) - state.jitter) / 16.0
        state.transit = transit
    if keep_audio and not repeated and len(state.audio) < max_audio_bytes and (sound := decode_g711(parsed["payload"], int(parsed["payload_type"]))):
        state.audio.extend(sound[: max_audio_bytes - len(state.audio)])


def decode_dtmf_event(payload: bytes) -> Optional[tuple[str, int, bool]]:
    """Decode an RFC 4733 telephone-event payload.

    Returns ``(digit, duration, end_flag)``.
    """
    if len(payload) < 4:
        return None
    digit = DTMF_EVENTS.get(payload[0])
    if digit is None:
        return None
    end = bool(payload[1] & 0x80)
    duration = int.from_bytes(payload[2:4], "big")
    return digit, duration, end


# --- RTCP -------------------------------------------------------------------
def is_rtcp(payload: bytes) -> bool:
    """RTCP messages from end to end, by the length that each has; some
    programs leave a byte or two behind the last."""
    at = 0
    while at + 4 <= len(payload):
        if payload[at] >> 6 != 2 or payload[at + 1] not in RTCP_PACKET_TYPES:
            break
        at += 4 * (int.from_bytes(payload[at + 2 : at + 4], "big") + 1)
    return at >= 8 and 0 <= len(payload) - at < 4


def parse_rtcp(payload: bytes) -> dict:
    """Walk a compound RTCP packet, pulling reports and SDES items out of it.

    The CNAME is the reason this matters: it identifies an endpoint across SSRC
    changes, which is the one durable attribution handle the media plane offers.
    """
    result: dict = {
        "types": [],
        "sdes": [],
        "reports": [],
        "bye_ssrcs": [],
    }
    offset = 0
    while offset + 4 <= len(payload):
        packet_type = payload[offset + 1]
        length = (int.from_bytes(payload[offset + 2 : offset + 4], "big") + 1) * 4
        if length <= 0 or offset + length > len(payload):
            break
        name = RTCP_PACKET_TYPES.get(packet_type)
        if name:
            result["types"].append(name)
        count = payload[offset] & 0x1F

        if packet_type in (200, 201):  # SR / RR
            base = offset + 8 if packet_type == 200 else offset + 8
            if packet_type == 200:
                base = offset + 28  # skip sender info
            for index in range(count):
                block = base + index * 24
                if block + 24 > offset + length:
                    break
                result["reports"].append(
                    {
                        "ssrc": int.from_bytes(payload[block : block + 4], "big"),
                        "fraction_lost": payload[block + 4],
                        "cumulative_lost": int.from_bytes(
                            payload[block + 5 : block + 8], "big"
                        ),
                        "jitter": int.from_bytes(
                            payload[block + 12 : block + 16], "big"
                        ),
                    }
                )
        elif packet_type == 202:  # SDES
            cursor = offset + 4
            end = offset + length
            for _ in range(count):
                if cursor + 4 > end:
                    break
                cursor += 4  # SSRC/CSRC
                while cursor + 2 <= end:
                    item_type = payload[cursor]
                    if item_type == 0:
                        cursor += 1
                        cursor += (-(cursor - offset)) % 4
                        break
                    item_len = payload[cursor + 1]
                    if cursor + 2 + item_len > end:
                        cursor = end
                        break
                    # Strip NULs as well as whitespace: an endpoint that counts
                    # its own terminator in the item length would otherwise put
                    # a NUL into a reported identity string.
                    text = (
                        payload[cursor + 2 : cursor + 2 + item_len]
                        .decode("utf-8", errors="replace")
                        .strip("\x00")
                        .strip()
                    )
                    result["sdes"].append(
                        (RTCP_SDES_ITEMS.get(item_type, f"item{item_type}"), text)
                    )
                    cursor += 2 + item_len
        elif packet_type == 203:  # BYE
            for index in range(count):
                block = offset + 4 + index * 4
                if block + 4 > offset + length:
                    break
                result["bye_ssrcs"].append(
                    int.from_bytes(payload[block : block + 4], "big")
                )
        offset += length
    return result


# --- STUN / TURN ------------------------------------------------------------
def is_stun(payload: bytes) -> bool:
    return (
        len(payload) >= 20
        and payload[0] >> 6 == 0
        and payload[4:8] == STUN_MAGIC_COOKIE
    )


def parse_stun(payload: bytes) -> dict:
    """Parse a STUN/TURN message.

    Worth doing for two reasons: ``XOR-MAPPED-ADDRESS`` is the endpoint's own
    view of its public address (useful for placing a host behind NAT), and a
    TURN ``USERNAME``/``REALM`` pair with ``MESSAGE-INTEGRITY`` is a long-term
    credential that can be attacked offline.
    """
    result: dict = {"method": "", "class": "", "attributes": {}}
    if not is_stun(payload):
        return result
    message_type = int.from_bytes(payload[0:2], "big")
    method = (
        (message_type & 0x000F)
        | ((message_type & 0x00E0) >> 1)
        | ((message_type & 0x3E00) >> 2)
    )
    klass = ((message_type & 0x0100) >> 7) | ((message_type & 0x0010) >> 4)
    result["method"] = STUN_METHODS.get(method, f"0x{method:04x}")
    result["class"] = {0: "request", 1: "indication", 2: "success", 3: "error"}.get(
        klass, "?"
    )

    length = int.from_bytes(payload[2:4], "big")
    offset = 20
    end = min(len(payload), 20 + length)
    while offset + 4 <= end:
        attr_type = int.from_bytes(payload[offset : offset + 2], "big")
        attr_len = int.from_bytes(payload[offset + 2 : offset + 4], "big")
        value = payload[offset + 4 : offset + 4 + attr_len]
        name = STUN_ATTRS.get(attr_type, f"0x{attr_type:04x}")
        if name in ("USERNAME", "REALM", "NONCE", "SOFTWARE"):
            result["attributes"][name] = value.decode("utf-8", errors="replace")
        elif name in ("XOR-MAPPED-ADDRESS", "XOR-PEER-ADDRESS", "XOR-RELAYED-ADDRESS"):
            decoded = _xor_address(value, payload[8:20])
            if decoded:
                result["attributes"][name] = decoded
        elif name == "MESSAGE-INTEGRITY":
            result["attributes"][name] = value.hex()
        offset += 4 + attr_len + ((-attr_len) % 4)
    return result


def _xor_address(value: bytes, transaction: bytes) -> str:
    """An address that is hidden from routers which would rewrite it: XORed
    with the cookie and, if it is of IPv6, the number of the transaction."""
    size = {1: 4, 2: 16}.get(value[1] if len(value) > 1 else 0, 0)
    if not size or len(value) < 4 + size:
        return ""
    port = int.from_bytes(value[2:4], "big") ^ 0x2112
    address = ip_address(bytes(a ^ b for a, b in zip(value[4 : 4 + size], STUN_MAGIC_COOKIE + transaction)))
    return f"{address}:{port}" if size == 4 else f"[{address}]:{port}"
