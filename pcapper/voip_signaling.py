"""How telephones talk besides SIP: Cisco's Skinny (SCCP), MGCP and
MEGACO/H.248 to gateways, IAX2 between Asterisk servers, H.323.

Each reader takes what an investigation asks for -- who registered, who
dialled what, which keys were pressed, the logons -- and leaves the rest. H.323
is ASN.1 in packed encoding: its messages are named, and names and numbers
picked out as printable text."""

from __future__ import annotations

import re
from typing import Optional

# --- Cisco SCCP / Skinny ----------------------------------------------------
SCCP_PORTS = frozenset({2000, 2443})

# Only the messages worth recovering. Skinny has hundreds; these carry the
# identity, the dialled digits and the call state.
SCCP_MESSAGE_IDS = {
    0x0000: "KeepAlive",
    0x0001: "Register",
    0x0002: "IpPort",
    0x0003: "KeypadButton",
    0x0004: "EnblocCall",
    0x0005: "StimulusMessage",
    0x0006: "OffHook",
    0x0007: "OnHook",
    0x0008: "HookFlash",
    0x0009: "ForwardStatReq",
    0x000A: "SpeedDialStatReq",
    0x000B: "LineStatReq",
    0x000C: "ConfigStatReq",
    0x000D: "TimeDateReq",
    0x000E: "ButtonTemplateReq",
    0x000F: "VersionReq",
    0x0010: "CapabilitiesRes",
    0x0011: "MediaPortList",
    0x0012: "ServerReq",
    0x0020: "Alarm",
    0x0021: "MulticastMediaReceptionAck",
    0x0022: "OpenReceiveChannelAck",
    0x0024: "SoftKeySetReq",
    0x0026: "SoftKeyEvent",
    0x0027: "UnregisterMessage",
    0x0081: "RegisterAck",
    0x0082: "StartTone",
    0x0083: "StopTone",
    0x0085: "SetRinger",
    0x0086: "SetLamp",
    0x0088: "SetSpeakerMode",
    0x008A: "StartMediaTransmission",
    0x008B: "StopMediaTransmission",
    0x009D: "RegisterReject",
    0x009E: "ResetMessage",
    0x0090: "ForwardStatMessage",
    0x0091: "SpeedDialStatMessage",
    0x0092: "LineStatMessage",
    0x0093: "ConfigStatMessage",
    0x0094: "DefineTimeDate",
    0x0097: "ButtonTemplateMessage",
    0x0098: "VersionMessage",
    0x0099: "DisplayTextMessage",
    0x009F: "KeepAliveAck",
    0x0105: "OpenReceiveChannel",
    0x0106: "CloseReceiveChannel",
    0x0110: "SelectSoftKeys",
    0x0111: "CallStateMessage",
    0x0112: "DisplayPromptStatus",
    0x0114: "DisplayNotify",
    0x0116: "ActivateCallPlane",
    0x011D: "DialedNumberMessage",
    0x011F: "CallInfoMessage",
}

# The keypad codes a Skinny handset reports for a physical button press.
SCCP_KEYPAD = {
    **{n: str(n) for n in range(10)},
    0x0A: "*", 0x0B: "#", 0x0E: "A", 0x0F: "B", 0x10: "C", 0x11: "D",
}


def parse_sccp(payload: bytes) -> list[dict]:
    """Decode the Skinny messages in one TCP segment.

    Framing is ``[length:4 LE][reserved:4 LE][message id:4 LE][body]`` — all
    little-endian, which is the usual reason a hand-rolled parser reads Skinny
    as garbage.
    """
    messages: list[dict] = []
    offset = 0
    while offset + 12 <= len(payload):
        length = int.from_bytes(payload[offset : offset + 4], "little")
        if length < 4 or length > 4096:
            break
        end = offset + 8 + length
        if end > len(payload):
            break
        message_id = int.from_bytes(payload[offset + 8 : offset + 12], "little")
        body = payload[offset + 12 : end]
        entry: dict = {
            "id": message_id,
            "name": SCCP_MESSAGE_IDS.get(message_id, f"Unknown-0x{message_id:04x}"),
        }
        if message_id == 0x0001 and len(body) >= 16:  # Register
            entry["device"] = _c_string(body[:16])
            entry["device_ip"] = ".".join(str(b) for b in body[20:24][::-1]) if len(body) >= 24 else ""
        elif message_id == 0x0003 and len(body) >= 4:  # KeypadButton
            code = int.from_bytes(body[0:4], "little")
            digit = SCCP_KEYPAD.get(code)
            if digit:
                entry["digit"] = digit
        elif message_id == 0x0004:  # EnblocCall — the whole dialled string
            entry["called"] = _c_string(body[:24])
        elif message_id == 0x011D:  # DialedNumber
            entry["called"] = _c_string(body[:24])
        elif message_id == 0x011F:  # CallInfo
            parts = [p for p in _c_strings(body, limit=6) if p]
            if parts:
                entry["calling"] = parts[0]
                if len(parts) > 1:
                    entry["called"] = parts[1]
                entry["names"] = parts[:4]
        elif message_id == 0x0099 and body:  # DisplayText
            entry["text"] = _c_string(body[:64])
        elif message_id == 0x0020 and len(body) > 4:  # Alarm
            entry["text"] = _c_string(body[4:84])
        messages.append(entry)
        offset = end
    return messages


def _c_string(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()


def _c_strings(raw: bytes, limit: int = 4) -> list[str]:
    out: list[str] = []
    for chunk in raw.split(b"\x00"):
        if len(out) >= limit:
            break
        text = chunk.decode("utf-8", errors="replace").strip()
        if text and all(32 <= ord(c) < 127 for c in text):
            out.append(text)
    return out


def looks_like_sccp(payload: bytes) -> bool:
    if len(payload) < 12:
        return False
    length = int.from_bytes(payload[0:4], "little")
    reserved = int.from_bytes(payload[4:8], "little")
    message_id = int.from_bytes(payload[8:12], "little")
    if not (4 <= length <= 4096) or reserved not in (0, 0x11):
        return False
    return message_id in SCCP_MESSAGE_IDS


# --- MGCP -------------------------------------------------------------------
MGCP_PORTS = frozenset({2427, 2727})
_MGCP_START = re.compile(
    r"^(?:(?P<verb>[A-Z]{4})\s+(?P<txn>\d+)\s+(?P<endpoint>\S+)\s+MGCP\s+"
    r"|(?P<code>\d{3})\s+(?P<rtxn>\d+))"
)
# The observed-events parameter is where a gateway reports pressed digits.
_MGCP_OBSERVED = re.compile(r"^O:\s*(.+)$", re.M | re.I)
_MGCP_DTMF = re.compile(r"[dD]/([0-9*#A-D])")


def parse_mgcp(text: str) -> Optional[dict]:
    """Parse an MGCP command or response.

    ``NTFY`` with an ``O:`` (ObservedEvents) parameter is the forensic prize:
    that is where the media gateway reports the digits the caller pressed.
    """
    match = _MGCP_START.match(text.strip())
    if not match:
        return None
    result: dict = {
        "verb": match.group("verb") or "",
        "code": int(match.group("code")) if match.group("code") else None,
        "transaction": match.group("txn") or match.group("rtxn") or "",
        "endpoint": match.group("endpoint") or "",
        "digits": "",
        "events": "",
    }
    observed = _MGCP_OBSERVED.search(text)
    if observed:
        result["events"] = observed.group(1).strip()[:200]
        digits = _MGCP_DTMF.findall(observed.group(1))
        if digits:
            result["digits"] = "".join(digits)
    return result


# --- MEGACO / H.248 ---------------------------------------------------------
MEGACO_PORTS = frozenset({2944, 2945})
_MEGACO_START = re.compile(r"^\s*(?:MEGACO/\d|!/\d)", re.I)
_MEGACO_COMMAND = re.compile(
    r"\b(Add|Modify|Subtract|Move|AuditValue|AuditCapability|Notify|"
    r"ServiceChange)\b",
    re.I,
)
_MEGACO_DIGITS = re.compile(r"\bdd/(?:ce|std)\b.*?\bds=\"?([0-9*#A-D]+)", re.I | re.S)


def parse_megaco(text: str) -> Optional[dict]:
    """Parse the text encoding of MEGACO/H.248.

    Only the text form is handled. The binary (ASN.1) encoding on port 2945 is
    detected by the caller and counted, not decoded.
    """
    if not _MEGACO_START.match(text):
        return None
    commands = sorted({m.group(1).title() for m in _MEGACO_COMMAND.finditer(text)})
    digits_match = _MEGACO_DIGITS.search(text)
    context = ""
    context_match = re.search(r"C\s*=\s*(\S+)", text)
    if context_match:
        context = context_match.group(1)[:32]
    return {
        "commands": commands,
        "context": context,
        "digits": digits_match.group(1) if digits_match else "",
    }


# --- IAX2 -------------------------------------------------------------------
IAX2_PORT = 4569

IAX2_FRAME_CONTROL, IAX2_FRAME_IAX = 0x04, 0x06
IAX2_CONTROL_SUBCLASSES = {0x01: "HANGUP", 0x03: "RINGING", 0x04: "ANSWER", 0x05: "BUSY"}  # RFC 5456 8.3

IAX2_IAX_SUBCLASSES = {
    0x01: "NEW", 0x02: "PING", 0x03: "PONG", 0x04: "ACK", 0x05: "HANGUP", 0x06: "REJECT", 0x07: "ACCEPT", 0x08: "AUTHREQ", 0x09: "AUTHREP",
    0x0A: "INVAL", 0x0B: "LAGRQ", 0x0C: "LAGRP", 0x0D: "REGREQ", 0x0E: "REGAUTH", 0x0F: "REGACK", 0x10: "REGREJ", 0x11: "REGREL", 0x12: "VNAK",
    0x13: "DPREQ", 0x14: "DPREP", 0x15: "DIAL", 0x16: "TXREQ", 0x17: "TXCNT", 0x18: "TXACC", 0x19: "TXREADY", 0x1A: "TXREL", 0x1B: "TXREJ",
    0x1C: "QUELCH", 0x1D: "UNQUELCH", 0x1E: "POKE", 0x1F: "PAGE", 0x20: "MWI", 0x21: "UNSUPPORTED", 0x22: "TRANSFER", 0x26: "TXMEDIA",
    0x28: "CALLTOKEN",
}

# The information elements that name somebody or belong to a logon (RFC 5456
# 8.6; the numbers as Wireshark has them, too).
IAX2_IES = {
    0x01: "CALLED_NUMBER", 0x02: "CALLING_NUMBER", 0x03: "CALLING_ANI", 0x04: "CALLING_NAME", 0x05: "CALLED_CONTEXT", 0x06: "USERNAME",
    0x07: "PASSWORD", 0x08: "CAPABILITY", 0x09: "FORMAT", 0x0A: "LANGUAGE", 0x0B: "VERSION", 0x0D: "DNID", 0x0E: "AUTHMETHODS", 0x0F: "CHALLENGE",
    0x10: "MD5_RESULT", 0x11: "RSA_RESULT", 0x12: "APPARENT_ADDR", 0x13: "REFRESH", 0x16: "CAUSE", 0x1C: "RDNIS", 0x20: "DEVICETYPE",
    0x21: "SERVICEIDENT", 0x22: "FIRMWAREVER",
}


def parse_iax2(payload: bytes) -> Optional[dict]:
    """Parse an IAX2 full frame.

    Only full frames (high bit of the first byte set) carry the control
    messages. Mini frames are media and are counted by the caller.

    IAX2 authentication is worth the effort: ``AUTHREQ`` carries the challenge
    and ``AUTHREP`` the MD5 of challenge+password, so the pair is an offline
    cracking candidate, and plaintext ``PASSWORD`` IEs still occur in the wild.
    """
    if len(payload) < 4 or payload[0] & 0x80 and len(payload) < 12:
        return None
    if not payload[0] & 0x80:
        return {"kind": "mini"}
    frame_type = payload[10]
    subclass = payload[11]
    if not 1 <= frame_type <= 12:  # RFC 5456 8.2
        return None
    result: dict = {
        "kind": "full",
        "source_call": int.from_bytes(payload[0:2], "big") & 0x7FFF,
        "dest_call": int.from_bytes(payload[2:4], "big") & 0x7FFF,
        "frame_type": frame_type,
        "subclass": subclass,
        "name": (
            IAX2_IAX_SUBCLASSES.get(subclass, f"0x{subclass:02x}") if frame_type == IAX2_FRAME_IAX
            else IAX2_CONTROL_SUBCLASSES.get(subclass, "CONTROL") if frame_type == IAX2_FRAME_CONTROL else f"frametype{frame_type}"
        ),
        "ies": {},
    }
    if frame_type != IAX2_FRAME_IAX:
        return result
    offset = 12
    while offset + 2 <= len(payload):
        ie_id = payload[offset]
        ie_len = payload[offset + 1]
        if offset + 2 + ie_len > len(payload):
            break
        raw = payload[offset + 2 : offset + 2 + ie_len]
        name = IAX2_IES.get(ie_id, f"IE{ie_id}")
        if name in ("CHALLENGE", "MD5_RESULT", "RSA_RESULT"):
            result["ies"][name] = raw.decode("utf-8", errors="replace")
        elif name in ("CAPABILITY", "FORMAT", "AUTHMETHODS", "REFRESH"):
            result["ies"][name] = int.from_bytes(raw, "big") if raw else 0
        else:
            text = raw.decode("utf-8", errors="replace").strip("\x00")
            if text:
                result["ies"][name] = text
        offset += 2 + ie_len
    return result


# --- H.323 ------------------------------------------------------------------
H225_PORT = 1720
H225_RAS_PORTS = frozenset({1718, 1719})

# Q.931 message types carried inside H.225 call signalling.
Q931_MESSAGE_TYPES = {
    0x01: "ALERTING", 0x02: "CALL PROCEEDING", 0x03: "PROGRESS",
    0x05: "SETUP", 0x07: "CONNECT", 0x0D: "SETUP ACKNOWLEDGE",
    0x0F: "CONNECT ACKNOWLEDGE", 0x26: "RESTART", 0x45: "DISCONNECT",
    0x46: "RESTART ACKNOWLEDGE", 0x4D: "RELEASE", 0x5A: "RELEASE COMPLETE",
    0x60: "SEGMENT", 0x62: "FACILITY", 0x68: "NOTIFY", 0x6E: "STATUS ENQUIRY",
    0x7B: "INFORMATION", 0x7D: "STATUS",
}

# RAS messages by their number (H.225.0 RasMessage); those from 25 on came with
# later versions and are encoded another way.
_RAS_FIRST = 25
RAS_MESSAGES = [
    "gatekeeperRequest", "gatekeeperConfirm", "gatekeeperReject", "registrationRequest", "registrationConfirm", "registrationReject",
    "unregistrationRequest", "unregistrationConfirm", "unregistrationReject", "admissionRequest", "admissionConfirm", "admissionReject",
    "bandwidthRequest", "bandwidthConfirm", "bandwidthReject", "disengageRequest", "disengageConfirm", "disengageReject",
    "locationRequest", "locationConfirm", "locationReject", "infoRequest", "infoRequestResponse", "nonStandardMessage", "unknownMessageResponse",
    "requestInProgress", "resourcesAvailableIndicate", "resourcesAvailableConfirm", "infoRequestAck", "infoRequestNak",
    "serviceControlIndication", "serviceControlResponse",
]

_NUMBER_RE = re.compile(rb"[0-9*#+]{1,32}")
# An H.323 name in the PER of H.225.0: its kind (h323-ID), its length less one,
# itself in UTF-16. The identifiers that a gatekeeper deals out look like names,
# but have another octet before their length.
_NAME_RE = re.compile(rb"\x40([\x00-\x7f])((?:\x00[\x20-\x7e]){1,128})")


def _names_in(data: bytes) -> list[str]:
    return list(dict.fromkeys(
        name[1 : 2 * size[0] + 2 : 2].decode("ascii").strip() for size, name in _NAME_RE.findall(data) if len(name) >= 2 * size[0] + 2))[:6]


def _product_in(data: bytes) -> str:
    """The program and its version: the first two texts with their length, less
    one, before them."""
    texts: list[str] = []
    at = 1
    while at < len(data) and len(texts) < 2:
        size = data[at - 1] + 1
        text = data[at : at + size]
        if 4 <= size <= 64 and len(text) == size and all(32 <= octet < 127 or octet >= 0xA0 for octet in text) and text[:1].isalnum():
            texts.append(text.decode("latin-1"))
            at += size
        at += 1
    return " ".join(texts)


def _elements(body: bytes) -> dict[int, bytes]:
    """The information elements of a Q.931 message, the first of each kind."""
    found: dict[int, bytes] = {}
    at = 0
    while at < len(body):
        kind = body[at]
        if kind & 0x80:  # one octet, with its value
            at += 1
            continue
        wide = kind == 0x7E  # user to user: H.225.0 gives it two octets of length
        start = at + (3 if wide else 2)
        size = int.from_bytes(body[at + 1 : start], "big")
        found.setdefault(kind, body[start : start + size])
        at = start + size
    return found


def _party_number(value: bytes) -> str:
    """The digits of a party number, behind one or two octets on its kind."""
    match = _NUMBER_RE.match(value, 1 if value[:1] >= b"\x80" else 2)
    return match[0].decode("ascii") if match else ""


def parse_q931(payload: bytes) -> Optional[dict]:
    """A call control message of H.323: Q.931 in a TPKT. The numbers are plain
    elements; the names stand in the H.225.0 part, whose PER this doesn't
    decode."""
    if len(payload) >= 4 and payload[0] == 0x03 and payload[1] == 0x00:
        payload = payload[4:]
    if len(payload) < 5 or payload[0] != 0x08:  # Q.931's protocol discriminator
        return None
    at = 2 + (payload[1] & 0x0F)
    name = Q931_MESSAGE_TYPES.get(payload[at]) if at < len(payload) else None
    if name is None:
        return None
    elements = _elements(payload[at + 1 :])
    return {
        "message": name, "calling": _party_number(elements.get(0x6C, b"")), "called": _party_number(elements.get(0x70, b"")),
        "display": elements.get(0x28, b"").decode("latin-1").strip("\x00 "), "names": _names_in(elements.get(0x7E, b"")),
    }


# H.225.0's own object identifier (itu-t recommendation h 2250 0), which every
# request that begins an exchange names.
_H225_OID = b"\x00\x08\x91\x4a\x00"


def parse_ras(payload: bytes, known: bool = False) -> Optional[dict]:
    """An H.225.0 RAS message by the number it begins with. That alone proves
    nothing: the protocol names itself in it, or is ``known`` between the two
    hosts."""
    if not payload or not known and _H225_OID not in payload[:16]:
        return None
    first = payload[0]
    index = _RAS_FIRST + (first & 0x3F) if first & 0x80 else first >> 2 & 0x1F
    if index >= len(RAS_MESSAGES) or not first & 0x80 and index >= _RAS_FIRST:
        return None
    return {"message": RAS_MESSAGES[index], "names": _names_in(payload[1:]), "product": _product_in(payload[16:])}


# --- provisioning -----------------------------------------------------------
# Phones fetch their settings, the SIP password among them, when they start.
PROVISIONING_PATTERNS = [
    (re.compile(r"SEP[0-9A-F]{12}\.cnf(\.xml)?", re.I), "Cisco phone config"),
    (re.compile(r"SIP[0-9A-F]{12}\.cnf(\.xml)?", re.I), "Cisco SIP phone config"),
    (re.compile(r"XMLDefault\.cnf\.xml", re.I), "Cisco default config"),
    (re.compile(r"\b[0-9a-f]{12}\.cfg\b", re.I), "Yealink/Grandstream MAC config"),
    (re.compile(r"y0{9,12}\d*\.cfg", re.I), "Yealink common config"),
    (re.compile(r"cfg[0-9a-f]{12}(\.xml)?", re.I), "Grandstream config"),
    (re.compile(r"spa\$?[0-9A-F]{12}\.xml", re.I), "Linksys/Sipura config"),
    (re.compile(r"\b[0-9A-F]{12}\.(?:cfg|xml|tuz|boot)\b", re.I), "MAC-named config"),
    (re.compile(r"snom\d+[-_].{0,256}\.(?:xml|htm)", re.I), "Snom config"),
    (re.compile(r"polycom.{0,256}\.cfg|\b\d{12}-directory\.xml", re.I), "Polycom config"),
]

TFTP_PORT = 69
TFTP_OPCODES = {1: "RRQ", 2: "WRQ", 3: "DATA", 4: "ACK", 5: "ERROR", 6: "OACK"}


def parse_tftp_request(payload: bytes) -> Optional[dict]:
    """Pull the filename out of a TFTP read/write request."""
    if len(payload) < 4:
        return None
    opcode = int.from_bytes(payload[0:2], "big")
    if opcode not in (1, 2):
        return None
    parts = payload[2:].split(b"\x00")
    if not parts or not parts[0]:
        return None
    return {
        "opcode": TFTP_OPCODES[opcode],
        "filename": parts[0].decode("utf-8", errors="replace")[:200],
        "mode": parts[1].decode("utf-8", errors="replace")[:20] if len(parts) > 1 else "",
    }


def classify_provisioning(name: str) -> str:
    for pattern, label in PROVISIONING_PATTERNS:
        if pattern.search(name):
            return label
    return ""
