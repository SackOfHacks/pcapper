"""The telecontrol messages of IEC 60870-5: the data units that -101 and -104
share -- what was commanded, at which point of which station, and what the
station said to it -- and those of -103, spoken by protection relays.

The codes are those of Wireshark's tables, the sizes those of the companion
standards' information elements.
"""

from __future__ import annotations

import struct
from typing import NamedTuple, Optional

_WORDS = {
    1: ("M_SP_NA_1", "Single point"), 2: ("M_SP_TA_1", "Single point, time tag"), 3: ("M_DP_NA_1", "Double point"),
    4: ("M_DP_TA_1", "Double point, time tag"), 5: ("M_ST_NA_1", "Step position"), 6: ("M_ST_TA_1", "Step position, time tag"),
    7: ("M_BO_NA_1", "Bitstring"), 8: ("M_BO_TA_1", "Bitstring, time tag"), 9: ("M_ME_NA_1", "Measured value, normalized"),
    10: ("M_ME_TA_1", "Measured value, normalized, time tag"), 11: ("M_ME_NB_1", "Measured value, scaled"),
    12: ("M_ME_TB_1", "Measured value, scaled, time tag"), 13: ("M_ME_NC_1", "Measured value, float"),
    14: ("M_ME_TC_1", "Measured value, float, time tag"), 15: ("M_IT_NA_1", "Counter value"), 16: ("M_IT_TA_1", "Counter value, time tag"),
    17: ("M_EP_TA_1", "Protection event"), 18: ("M_EP_TB_1", "Protection start events"), 19: ("M_EP_TC_1", "Protection output circuits"),
    20: ("M_PS_NA_1", "Packed single points"), 21: ("M_ME_ND_1", "Measured value, no quality"),
    30: ("M_SP_TB_1", "Single point, time tag"), 31: ("M_DP_TB_1", "Double point, time tag"), 32: ("M_ST_TB_1", "Step position, time tag"),
    33: ("M_BO_TB_1", "Bitstring, time tag"), 34: ("M_ME_TD_1", "Measured value, normalized, time tag"),
    35: ("M_ME_TE_1", "Measured value, scaled, time tag"), 36: ("M_ME_TF_1", "Measured value, float, time tag"),
    37: ("M_IT_TB_1", "Counter value, time tag"), 38: ("M_EP_TD_1", "Protection event, time tag"),
    39: ("M_EP_TE_1", "Protection start events, time tag"), 40: ("M_EP_TF_1", "Protection output circuits, time tag"),
    41: ("S_IT_TC_1", "Security statistics"),
    45: ("C_SC_NA_1", "Single command"), 46: ("C_DC_NA_1", "Double command"), 47: ("C_RC_NA_1", "Step command"),
    48: ("C_SE_NA_1", "Setpoint, normalized"), 49: ("C_SE_NB_1", "Setpoint, scaled"), 50: ("C_SE_NC_1", "Setpoint, float"),
    51: ("C_BO_NA_1", "Bitstring command"), 58: ("C_SC_TA_1", "Single command, time tag"), 59: ("C_DC_TA_1", "Double command, time tag"),
    60: ("C_RC_TA_1", "Step command, time tag"), 61: ("C_SE_TA_1", "Setpoint, normalized, time tag"),
    62: ("C_SE_TB_1", "Setpoint, scaled, time tag"), 63: ("C_SE_TC_1", "Setpoint, float, time tag"),
    64: ("C_BO_TA_1", "Bitstring command, time tag"), 70: ("M_EI_NA_1", "Station initialized"),
    81: ("S_CH_NA_1", "Authentication challenge"), 82: ("S_RP_NA_1", "Authentication reply"), 83: ("S_AR_NA_1", "Aggressive mode authentication"),
    84: ("S_KR_NA_1", "Session key status request"), 85: ("S_KS_NA_1", "Session key status"), 86: ("S_KC_NA_1", "Session key change"),
    87: ("S_ER_NA_1", "Authentication error"), 90: ("S_US_NA_1", "User status change"), 91: ("S_UQ_NA_1", "Update key change request"),
    92: ("S_UR_NA_1", "Update key change reply"), 93: ("S_UK_NA_1", "Update key change, symmetric"),
    94: ("S_UA_NA_1", "Update key change, asymmetric"), 95: ("S_UC_NA_1", "Update key change confirmation"),
    100: ("C_IC_NA_1", "Interrogation"), 101: ("C_CI_NA_1", "Counter interrogation"), 102: ("C_RD_NA_1", "Read"),
    103: ("C_CS_NA_1", "Clock synchronization"), 104: ("C_TS_NA_1", "Test"), 105: ("C_RP_NA_1", "Process reset"),
    106: ("C_CD_NA_1", "Delay acquisition"), 107: ("C_TS_TA_1", "Test, time tag"),
    110: ("P_ME_NA_1", "Parameter, normalized"), 111: ("P_ME_NB_1", "Parameter, scaled"), 112: ("P_ME_NC_1", "Parameter, float"),
    113: ("P_AC_NA_1", "Parameter activation"),
    120: ("F_FR_NA_1", "File ready"), 121: ("F_SR_NA_1", "File section ready"), 122: ("F_SC_NA_1", "File selection or call"),
    123: ("F_LS_NA_1", "File section end"), 124: ("F_AF_NA_1", "File acknowledgement"), 125: ("F_SG_NA_1", "File segment"),
    126: ("F_DR_TA_1", "File directory"), 127: ("F_SC_NB_1", "Log query"),
}
SWITCHING = frozenset({45, 46, 47, 51, 58, 59, 60, 64})  # something is switched or stepped
SETPOINTS = frozenset({48, 49, 50, 61, 62, 63})
PARAMETERS = frozenset({110, 111, 112, 113})
CLOCK, RESET = 103, 105
COMMANDED = SWITCHING | SETPOINTS | PARAMETERS | {CLOCK, RESET}
ACTIVATION, CONFIRMED, DEACTIVATION, DEACTIVATED, TERMINATED = 6, 7, 8, 9, 10
CAUSES = {
    1: "periodic", 2: "background scan", 3: "spontaneous", 4: "initialized", 5: "requested", 6: "activation", 7: "activation confirmation",
    8: "deactivation", 9: "deactivation confirmation", 10: "activation termination", 11: "remote command", 12: "local command",
    13: "file transfer", 14: "authentication", 15: "session key maintenance", 16: "user role and update key maintenance",
    20: "station interrogation", **{20 + n: f"group {n} interrogation" for n in range(1, 17)}, 37: "counter interrogation",
    **{37 + n: f"group {n} counter interrogation" for n in range(1, 5)},
    44: "unknown type", 45: "unknown cause", 46: "unknown station address", 47: "unknown point address",
}
UNKNOWN = frozenset({44, 45, 46, 47})  # what a station sends back instead of a confirmation
# How long the element of a point is (Wireshark's table), and in a command at
# which of its bytes the select bit (the highest) stands.
_ELEMENTS = {
    1: (1, None), 2: (4, None), 3: (1, None), 4: (4, None), 5: (2, None), 6: (5, None), 9: (3, None), 10: (6, None), 11: (3, None),
    12: (6, None), 13: (5, None), 14: (8, None), 15: (5, None), 16: (8, None), 21: (2, None), 30: (8, None), 31: (8, None), 32: (9, None),
    34: (10, None), 35: (10, None), 36: (12, None), 37: (12, None),
    45: (1, 0), 46: (1, 0), 47: (1, 0), 48: (3, 2), 49: (3, 2), 50: (5, 4), 51: (4, None),
    58: (8, 0), 59: (8, 0), 60: (8, 0), 61: (10, 2), 62: (10, 2), 63: (12, 4), 64: (11, None),
    103: (7, None), 105: (1, None), 110: (3, None), 111: (3, None), 112: (5, None), 113: (1, None),
}
# Reported types that say the same as another, with a time tag or without the quality.
_LIKE = {2: 1, 30: 1, 4: 3, 31: 3, 6: 5, 32: 5, 10: 9, 21: 9, 34: 9, 12: 11, 35: 11, 14: 13, 36: 13, 16: 15, 37: 15}


def type_name(code: int) -> str:
    """ "Single command (C_SC_NA_1)"."""
    short, words = _WORDS.get(code, ("", ""))
    return f"{words} ({short})" if short else f"ASDU type {code}"


def element_size(code: int) -> int:
    """How long what a unit says of a point is; 0 when that isn't known here."""
    return _ELEMENTS.get(code, (0, None))[0]


class Asdu(NamedTuple):
    """One application data unit."""

    type: int
    cause: int
    negative: bool
    test: bool
    station: int
    points: tuple[tuple[int, bytes], ...]  # addresses with their elements, of the commands and the values reported

    @property
    def refusal(self) -> Optional[str]:
        """What a station's answer to a command says: "" for yes, else why
        not; None when it is no answer."""
        if self.cause in UNKNOWN:
            return CAUSES[self.cause]
        if self.cause in (CONFIRMED, DEACTIVATED):
            return "negative confirmation" if self.negative else ""
        return None


def read_asdu(data: bytes, cause_size: int = 2, station_size: int = 2, address_size: int = 3) -> Optional[Asdu]:
    """An application data unit with the sizes of -104 (those of -101 are a
    matter of agreement). A unit that is shorter than its count of points
    says is given without them."""
    head = 2 + cause_size + station_size
    if len(data) < head:
        return None
    code, count, cause = data[0], data[1] & 0x7F, data[2]
    size = _ELEMENTS.get(code, (None, None))[0]
    points: list[tuple[int, bytes]] = []
    if size is not None:
        one_address = bool(data[1] & 0x80)
        step = size if one_address else address_size + size
        if len(data) >= head + count * step + (address_size if one_address else 0):
            for number in range(count):
                start = head + number * step + (address_size if one_address else 0)
                at = head if one_address else start
                address = int.from_bytes(data[at:at + address_size], "little") + (number if one_address else 0)
                start += 0 if one_address else address_size
                points.append((address, bytes(data[start:start + size])))
    return Asdu(code, cause & 0x3F, bool(cause & 0x40), bool(cause & 0x80),
                int.from_bytes(data[2 + cause_size:head], "little"), tuple(points))


def is_select(code: int, element: bytes) -> bool:
    """The command only arms the point; another one executes it."""
    at = _ELEMENTS.get(code, (0, None))[1]
    return at is not None and len(element) > at and bool(element[at] & 0x80)


def value_text(code: int, element: bytes) -> str:
    """What a point was told to become."""
    base = code - 13 if 58 <= code <= 64 else code
    if base == 45:
        return "ON" if element[0] & 1 else "OFF"
    if base == 46:
        return {1: "OFF", 2: "ON"}.get(element[0] & 3, "neither ON nor OFF")
    if base == 47:
        return {1: "one step down", 2: "one step up"}.get(element[0] & 3, "neither up nor down")
    if base in (48, 110):
        return f"{int.from_bytes(element[:2], 'little', signed=True) / 32768:.4g} of full scale"
    if base in (49, 111):
        return str(int.from_bytes(element[:2], "little", signed=True))
    if base in (50, 112):
        return f"{struct.unpack('<f', element[:4])[0]:.6g}"
    if base == 51:
        return f"0x{int.from_bytes(element[:4], 'little'):08x}"
    if code == CLOCK:
        return clock_text(element)
    if code == RESET:
        return {1: "general reset", 2: "event buffer cleared"}.get(element[0], f"qualifier {element[0]}")
    return ""


def number(code: int, element: bytes) -> Optional[float]:
    """What a point stands at, or is told to: None when that is no number,
    or the station itself calls it invalid."""
    base = code - 13 if 58 <= code <= 63 else _LIKE.get(code, code)
    if base in (1, 45):
        value: Optional[float] = element[0] & 1
    elif base in (3, 46):
        value = {1: 0, 2: 1}.get(element[0] & 3)  # 0 and 3: neither off nor on
    elif base == 5:
        value = (element[0] & 0x7F) - (element[0] & 0x40) * 2
    elif base in (9, 48, 110):
        value = int.from_bytes(element[:2], "little", signed=True) / 32768
    elif base in (11, 49, 111):
        value = int.from_bytes(element[:2], "little", signed=True)
    elif base in (13, 50, 112):
        value = struct.unpack("<f", element[:4])[0]
    elif base == 15:
        value = int.from_bytes(element[:4], "little", signed=True)
    else:
        return None
    at = {1: 0, 3: 0, 5: 1, 9: 2, 11: 2, 13: 4, 15: 4}.get(base) if code != 21 else None
    return None if at is not None and element[at] & 0x80 else value


def clock_text(element: bytes) -> str:
    """A CP56Time2a as "2009-08-13 08:21:59.123"; its zone is not on the wire."""
    if len(element) < 7:
        return ""
    ms = int.from_bytes(element[:2], "little")
    minute, hour, day, month, year = element[2] & 63, element[3] & 31, element[4] & 31, element[5] & 15, element[6] & 127
    return f"20{year:02d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{ms // 1000:02d}.{ms % 1000:03d}"


# -- IEC 60870-5-104: the frame on TCP ---------------------------------------
LINK = {
    0x07: "Start data transfer (STARTDT)", 0x0B: "Start data transfer confirmed", 0x13: "Stop data transfer (STOPDT)",
    0x23: "Stop data transfer confirmed", 0x43: "Link test (TESTFR)", 0x83: "Link test confirmed",
}


def apdu_size(data: bytes) -> Optional[int]:
    """How long the -104 frame is that the bytes open with (see
    :class:`.tcp_order.Messages`)."""
    if len(data) < 6:
        return None if data[:1] == b"\x68" else 0
    if data[0] != 0x68 or not 4 <= data[1] <= 253:
        return 0
    supervises = data[2] & 3
    if supervises == 3:
        right = data[1] == 4 and data[2] in LINK
    else:
        right = not data[4] & 1 and (data[1] == 4 if supervises == 1 else data[1] >= 10)
    return 2 + data[1] if right else 0


# -- IEC 60870-5-101 and -103: the serial frame ------------------------------
class Ft12(NamedTuple):
    """A frame of the format FT 1.2 with user data."""

    control: int
    data: bytes  # from the link address on

    @property
    def from_primary(self) -> bool:
        return bool(self.control & 0x40)


def ft12_frames(payload: bytes) -> list[Ft12]:
    """The frames 68 L L 68 ... checksum 16 of a payload."""
    found = []
    at = payload.find(b"\x68")
    while 0 <= at <= len(payload) - 6:
        length = payload[at + 1]
        end = at + length + 6
        if (length and payload[at + 2] == length and payload[at + 3] == 0x68 and end <= len(payload) and payload[end - 1] == 0x16
                and sum(payload[at + 4:end - 2]) & 0xFF == payload[end - 2]):
            found.append(Ft12(payload[at + 4], bytes(payload[at + 5:end - 2])))
        else:
            end = at + 1
        at = payload.find(b"\x68", end)
    return found


# What a relay is told and tells; elsewhere the same numbers mean -101 types.
RELAY_ORDERS = {
    6: "Time synchronization", 7: "General interrogation", 10: "Generic data", 20: "General command", 21: "Generic command",
    24: "Order for disturbance data", 25: "Acknowledgement for disturbance data",
}
RELAY_REPORTS = {
    1: "Time-tagged message", 2: "Time-tagged message with relative time", 3: "Measurands I", 4: "Time-tagged measurands",
    5: "Identification", 6: "Time synchronization", 8: "General interrogation end", 9: "Measurands II", 10: "Generic data",
    11: "Generic identification", 23: "List of recorded disturbances", 26: "Disturbance data ready", 27: "Disturbance channel ready",
    28: "Disturbance tags ready", 29: "Disturbance tags", 30: "Disturbance values", 31: "Disturbance data end",
}
_RELAY_ORDER_CAUSES = {6: (8,), 7: (9,), 10: (40, 42), 20: (20,), 21: (40, 42), 24: (31,), 25: (31,)}


def is_relay_order(data: bytes) -> bool:
    """Whether a frame's data (link address of one byte, type, qualifier,
    cause) is an order of -103: only there does the control side send types
    below 45."""
    return len(data) >= 7 and data[2] == 0x81 and data[3] in _RELAY_ORDER_CAUSES.get(data[1], ())
