from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PassStats, PcapMeta, iter_packets
from .utils import extract_packet_endpoints, memoize_analysis, safe_float

try:
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    UDP = None  # type: ignore
    IPv6 = None  # type: ignore


@dataclass(frozen=True)
class Iec101103Summary:
    path: Path
    total_packets: int
    candidate_packets: int
    client_counts: Counter[str]
    server_counts: Counter[str]
    type_counts: Counter[str]
    cause_counts: Counter[str]
    detections: list[dict[str, object]]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]


CAUSES = {
    1: "Periodic",
    2: "Background",
    3: "Spontaneous",
    4: "Initialized",
    5: "Request",
    6: "Activation",
    7: "Activation Confirmation",
    8: "Deactivation",
    9: "Deactivation Confirmation",
    10: "Activation Termination",
}

# Control-direction ASDU type IDs (commands that change process/IED state).
# A command type carrying an Activation/Deactivation cause (COT 6/8) is an
# unauthorized-command indicator -- benign monitoring uses Periodic/Spontaneous.
IEC_COMMAND_TYPES = {
    45: "C_SC_NA (Single Command)",
    46: "C_DC_NA (Double Command)",
    47: "C_RC_NA (Regulating Step Command)",
    48: "C_SE_NA (Setpoint, normalized)",
    49: "C_SE_NB (Setpoint, scaled)",
    50: "C_SE_NC (Setpoint, short float)",
    51: "C_BO_NA (Bitstring 32-bit)",
    58: "C_SC_TA (Single Command +time)",
    59: "C_DC_TA (Double Command +time)",
    60: "C_RC_TA (Regulating Step +time)",
    61: "C_SE_TA (Setpoint normalized +time)",
    62: "C_SE_TB (Setpoint scaled +time)",
    63: "C_SE_TC (Setpoint float +time)",
    64: "C_BO_TA (Bitstring +time)",
    105: "C_RP_NA (Reset Process Command)",
}
_IEC_ACTIVATION_COTS = {6, 8}


def _parse_asdu(
    payload: bytes,
) -> tuple[Optional[str], Optional[str], Optional[int], Optional[int]]:
    if not _iec_apdu_candidate(payload):
        return None, None, None, None
    idx = 6
    if idx + 6 > len(payload):
        return None, None, None, None
    type_id = payload[idx]
    vsq = payload[idx + 1]
    _ = vsq
    cot_raw = int.from_bytes(payload[idx + 2 : idx + 4], "little")
    cot = cot_raw & 0x3F
    cause_name = CAUSES.get(cot, f"COT {cot}")
    type_name = f"ASDU {type_id}"
    return type_name, cause_name, type_id, cot


def _iec_from_primary(payload: bytes) -> bool:
    """PRM bit of the FT1.2 control field (variable frame: 0x68 L L 0x68 C)."""
    if len(payload) < 5 or payload[0] != 0x68:
        return True
    return bool(payload[4] & 0x40)


def _iec_apdu_candidate(payload: bytes) -> bool:
    return bool(_extract_iec_apdus(payload))


def _extract_iec_apdus(payload: bytes) -> list[bytes]:
    apdus: list[bytes] = []
    idx = 0
    while idx + 4 <= len(payload):
        start = payload.find(b"\x68", idx)
        if start < 0 or start + 4 > len(payload):
            break
        length = payload[start + 1]
        if (
            payload[start + 2] != length
            or payload[start + 3] != 0x68
            or not 1 <= length <= 253
        ):
            idx = start + 1
            continue
        frame_end = start + length + 6
        if frame_end > len(payload):
            break
        checksum_idx = start + length + 4
        if (
            payload[frame_end - 1] != 0x16
            or sum(payload[start + 4 : checksum_idx]) & 0xFF
            != payload[checksum_idx]
        ):
            idx = start + 1
            continue
        apdus.append(payload[start:frame_end])
        idx = frame_end
    return apdus


def _iec_prefilter(record: LitePacket) -> bool:
    """Only a transport payload holding an FT1.2 frame can count; the rest
    count toward the capture totals alone."""
    l4 = record.lite_l4()
    if l4 is UNSUPPORTED:
        return True
    if l4 is None:
        return False
    if l4[5] < 0:
        return True  # a payload layer only scapy can rebuild
    return bool(_extract_iec_apdus(record.original[l4[7] :]))


@memoize_analysis
def analyze_iec101_103(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> Iec101103Summary:
    total_packets = 0
    candidate_packets = 0
    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    type_counts: Counter[str] = Counter()
    cause_counts: Counter[str] = Counter()
    # (src, dst, type_id) -> count of control commands carrying an
    # Activation/Deactivation cause (the unauthorized-command surface).
    command_activations: dict[tuple[str, str, int], int] = {}
    command_outcomes: dict[tuple[str, str], Counter[str]] = {}
    detections: list[dict[str, object]] = []
    errors: list[str] = []
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    # Read from disk, only packets carrying FT1.2 frames are handed over (the
    # totals come from the pass), as lite records parsed from their bytes.
    stats = PassStats()
    for pkt in iter_packets(
        path,
        packets=packets,
        meta=meta,
        show_status=show_status,
        lite=True,
        prefilter=_iec_prefilter,
        stats=stats,
    ):
        total_packets += 1
        ts = safe_float(getattr(pkt, "time", None))

        lite = pkt.lite_l4() if type(pkt) is LitePacket else UNSUPPORTED
        if lite is None:
            payload = b""  # no TCP/UDP layer anywhere
        elif lite is not UNSUPPORTED and lite[5] >= 0:  # type: ignore[index]
            # bytes() of the only transport's payload: its Raw layer and any
            # padding scapy split off behind it, i.e. the rest of the record.
            payload = pkt.original[lite[7] :]  # type: ignore[index]
        else:
            if type(pkt) is LitePacket:
                pkt = pkt.materialize()
            payload = b""
            if TCP is not None and pkt.haslayer(TCP):  # type: ignore[truthy-bool]
                payload = bytes(getattr(pkt[TCP], "payload", b""))  # type: ignore[index]
            elif UDP is not None and pkt.haslayer(UDP):  # type: ignore[truthy-bool]
                payload = bytes(getattr(pkt[UDP], "payload", b""))  # type: ignore[index]
        apdus = _extract_iec_apdus(payload)
        if not apdus:
            continue

        src_ip, dst_ip = extract_packet_endpoints(pkt)
        if not src_ip or not dst_ip:
            continue

        candidate_packets += 1
        # FT1.2 control field: PRM=1 marks a frame from the primary (master)
        # station. Counting the sender of every frame as the "client" made the
        # outstation's replies look like a second master.
        if _iec_from_primary(payload):
            client_ip, server_ip = src_ip, dst_ip
        else:
            client_ip, server_ip = dst_ip, src_ip
        # The report window spans this protocol's traffic, not every packet.
        if ts is not None:
            if first_seen is None or ts < first_seen:
                first_seen = ts
            if last_seen is None or ts > last_seen:
                last_seen = ts
        client_counts[client_ip] += 1
        server_counts[server_ip] += 1

        for apdu in apdus:
            type_name, cause_name, type_id, cot = _parse_asdu(apdu)
            if type_name:
                type_counts[type_name] += 1
            if cause_name:
                cause_counts[cause_name] += 1
            if (
                type_id in IEC_COMMAND_TYPES
                and cot in _IEC_ACTIVATION_COTS
            ):
                key = (src_ip, dst_ip, type_id)
                command_activations[key] = command_activations.get(key, 0) + 1
            elif type_id in IEC_COMMAND_TYPES and cot == 7 and len(apdu) > 8:
                # The station's Activation Confirmation; its P/N bit says
                # whether it took the command (keyed to the commander).
                tally = command_outcomes.setdefault((dst_ip, src_ip), Counter())
                tally["refused" if apdu[8] & 0x40 else "confirmed"] += 1

    if stats.active:
        total_packets = stats.packets
    if candidate_packets:
        detections.append(
            {
                "severity": "info",
                "summary": "IEC 60870-5-101/103 candidate traffic observed",
                "details": f"{candidate_packets} packets matched IEC 101/103 APDU framing heuristics.",
            }
        )
    if command_activations:
        pairs = {(src, dst) for (src, dst, _tid) in command_activations}
        confirmed = sum(command_outcomes.get(pair, Counter())["confirmed"] for pair in pairs)
        refused = sum(command_outcomes.get(pair, Counter())["refused"] for pair in pairs)
        refused_only = bool(refused) and not confirmed
        top = sorted(
            command_activations.items(), key=lambda kv: kv[1], reverse=True
        )[:8]
        evidence = [
            f"{src} -> {dst}: {IEC_COMMAND_TYPES[tid]} x{cnt} (Activation)"
            for (src, dst, tid), cnt in top
        ]
        has_reset = any(tid == 105 for (_s, _d, tid) in command_activations)
        detections.append(
            {
                "severity": "warning" if refused_only else "high",
                "summary": "IEC 101/103 Control Command refused" if refused_only
                else "IEC 101/103 Control Command (Activation)",
                "details": (
                    f"{sum(command_activations.values())} control-command activation(s) "
                    "observed (setpoint/command/reset to controlled equipment)"
                    + (f"; the station confirmed {confirmed}" if confirmed else "")
                    + (f", refused {refused} (ActCon NEG)" if refused else "")
                    + ". Confirm authorization and change-window."
                ),
                "evidence": evidence,
                "attack": "T0816 Device Restart/Shutdown"
                if has_reset
                else "T0855 Unauthorized Command Message",
            }
        )

    unique_clients = len(client_counts)
    unique_servers = len(server_counts)
    if unique_servers >= 20 and candidate_packets >= 50:
        detections.append(
            {
                "severity": "warning",
                "summary": "IEC 101/103 Broad Polling Pattern",
                "details": f"{unique_clients} clients contacted {unique_servers} servers (possible scanning or wide polling).",
            }
        )
    from .industrial_helpers import public_exposure

    exposure = public_exposure("IEC 101/103", set(client_counts) | set(server_counts))
    if exposure is not None:
        detections.append(
            {
                "severity": "high" if exposure[0] == "HIGH" else "warning",
                "summary": exposure[1],
                "details": exposure[2],
            }
        )

    duration = (
        (last_seen - first_seen)
        if first_seen is not None and last_seen is not None
        else None
    )
    return Iec101103Summary(
        path=path,
        total_packets=total_packets,
        candidate_packets=candidate_packets,
        client_counts=client_counts,
        server_counts=server_counts,
        type_counts=type_counts,
        cause_counts=cause_counts,
        detections=detections,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration,
    )
