from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PassStats, PcapMeta, iter_packets
from .utils import extract_packet_endpoints, safe_float, memoize_analysis

try:
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
    from scapy.packet import Raw  # type: ignore
except Exception:  # pragma: no cover
    IP = TCP = UDP = IPv6 = Raw = None  # type: ignore

# IEEE C37.118 synchrophasor (PMU/PDC) — power-transmission grid monitoring and
# protection. Standard ports are TCP/UDP 4712 (some deployments add 4713). The
# frame begins with sync byte 0xAA; the second byte carries the frame type in
# bits 6-4 and the protocol version in bits 3-0.
SYNCHROPHASOR_PORTS = {4712, 4713}
SYNC_BYTE = 0xAA

C37118_FRAME_TYPES = {
    0: "Data",
    1: "Header",
    2: "Config-1",
    3: "Config-2",
    4: "Command",
    5: "Config-3",
}

# Command-frame CMD field (offset 14, 2 bytes). Turning OFF data transmission
# blinds grid operators/PDCs; reconfiguration commands change PMU behaviour.
C37118_COMMANDS = {
    1: "Turn OFF data transmission",
    2: "Turn ON data transmission",
    3: "Send HDR frame",
    4: "Send CFG-1 frame",
    5: "Send CFG-2 frame",
    6: "Send CFG-3 frame",
    8: "Extended frame",
}
# CMD values that disrupt monitoring (data off) or reconfigure the PMU.
_C37118_DISRUPTIVE_CMDS = {1}


@dataclass(frozen=True)
class SynchrophasorSummary:
    path: Path
    total_packets: int
    synchrophasor_packets: int
    frame_types: Counter[str]
    id_codes: Counter[int]
    commands: Counter[str]
    src_ips: Counter[str]
    dst_ips: Counter[str]
    detections: list[dict[str, object]]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]


def _looks_like_c37118(payload: bytes) -> Optional[int]:
    """Return the frame type if the payload is a plausible C37.118 frame, else None."""
    if len(payload) < 14:
        return None
    if payload[0] != SYNC_BYTE:
        return None
    frame_byte = payload[1]
    if frame_byte & 0x80:  # top bit is reserved/0 in C37.118
        return None
    frame_type = (frame_byte >> 4) & 0x07
    if frame_type not in C37118_FRAME_TYPES:
        return None
    framesize = int.from_bytes(payload[2:4], "big")
    # Framesize must be at least the fixed header+CRC and not absurd; allow the
    # captured payload to be >= the declared size (TCP may coalesce frames).
    if framesize < 16 or framesize > len(payload):
        return None
    return frame_type


def _synchrophasor_prefilter(record: LitePacket) -> bool:
    """Only a packet with a C37.118 port on its transport can yield frames;
    the rest count toward the capture totals alone."""
    l4 = record.lite_l4()
    if l4 is UNSUPPORTED:
        return True
    return l4 is not None and (l4[1] in SYNCHROPHASOR_PORTS or l4[2] in SYNCHROPHASOR_PORTS)


def _iter_c37118_frames(payload: bytes) -> list[tuple[int, bytes]]:
    frames: list[tuple[int, bytes]] = []
    offset = 0
    while offset + 14 <= len(payload):
        frame_type = _looks_like_c37118(payload[offset:])
        if frame_type is None:
            break
        frame_size = int.from_bytes(payload[offset + 2 : offset + 4], "big")
        frames.append((frame_type, payload[offset : offset + frame_size]))
        offset += frame_size
    return frames


@memoize_analysis
def analyze_synchrophasor(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> SynchrophasorSummary:

    total_packets = 0
    synchrophasor_packets = 0
    frame_types: Counter[str] = Counter()
    id_codes: Counter[int] = Counter()
    commands: Counter[str] = Counter()
    src_ips: Counter[str] = Counter()
    dst_ips: Counter[str] = Counter()
    detections: list[dict[str, object]] = []
    errors: list[str] = []
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    command_sources: dict[str, Counter[str]] = {}

    if TCP is None:
        return SynchrophasorSummary(
            path=path,
            total_packets=0,
            synchrophasor_packets=0,
            frame_types=frame_types,
            id_codes=id_codes,
            commands=commands,
            src_ips=src_ips,
            dst_ips=dst_ips,
            detections=detections,
            errors=["Scapy TCP/UDP unavailable"],
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )

    # Read from disk, only packets on a C37.118 port are handed over (the
    # totals come from the pass), as lite records parsed from their bytes.
    # Each Turn OFF (ts, PDC, PMU address, ID code) and when the PMU's data
    # resumed after it, if it did; Turn ON times per ID code.
    off_events: list[dict[str, object]] = []
    pending_off: dict[int, dict[str, object]] = {}
    on_times: dict[int, float] = {}
    # Who owns each PMU stream: where its data frames go, and who sent it
    # Turn ON or configuration requests.
    owners: dict[int, set[str]] = {}
    stats = PassStats()
    try:
        for pkt in iter_packets(
            path,
            packets=packets,
            meta=meta,
            show_status=show_status,
            lite=True,
            prefilter=_synchrophasor_prefilter,
            stats=stats,
        ):
            total_packets += 1
            ts = safe_float(getattr(pkt, "time", None))

            lite = pkt.lite_l4() if type(pkt) is LitePacket else UNSUPPORTED
            if lite is None:
                continue  # no TCP/UDP layer anywhere
            if lite is not UNSUPPORTED and lite[5] >= 0:  # type: ignore[index]
                # The packet's only transport, its payload a Raw layer: that
                # is the first Raw layer, its load these bytes.
                sport, dport = lite[1], lite[2]  # type: ignore[index]
                on_port = bool({sport, dport} & SYNCHROPHASOR_PORTS)
                payload = pkt.original[lite[5] : lite[6]]  # type: ignore[index]
                if not payload:
                    continue
                frames = _iter_c37118_frames(payload) if on_port else []
                if not frames:
                    continue
                src_ip, dst_ip = extract_packet_endpoints(pkt, include_arp=False)
                src_ip = src_ip or ""
                dst_ip = dst_ip or ""
            else:
                if type(pkt) is LitePacket:
                    pkt = pkt.materialize()
                l4 = None
                if pkt.haslayer(TCP):  # type: ignore[truthy-bool]
                    l4 = pkt[TCP]  # type: ignore[index]
                elif UDP is not None and pkt.haslayer(UDP):  # type: ignore[truthy-bool]
                    l4 = pkt[UDP]  # type: ignore[index]
                if l4 is None:
                    continue
                sport = int(getattr(l4, "sport", 0) or 0)
                dport = int(getattr(l4, "dport", 0) or 0)
                on_port = bool({sport, dport} & SYNCHROPHASOR_PORTS)

                payload = b""
                if Raw is not None and pkt.haslayer(Raw):  # type: ignore[truthy-bool]
                    try:
                        payload = bytes(pkt[Raw].load)  # type: ignore[index]
                    except Exception:
                        payload = b""
                if not payload:
                    continue

                # Require either the standard port or a strong signature to avoid
                # matching unrelated traffic that happens to start with 0xAA.
                frames = _iter_c37118_frames(payload) if on_port else []
                if not frames:
                    continue

                src_ip = ""
                dst_ip = ""
                if IP is not None and pkt.haslayer(IP):  # type: ignore[truthy-bool]
                    src_ip = str(pkt[IP].src)  # type: ignore[index]
                    dst_ip = str(pkt[IP].dst)  # type: ignore[index]
                elif IPv6 is not None and pkt.haslayer(IPv6):  # type: ignore[truthy-bool]
                    src_ip = str(pkt[IPv6].src)  # type: ignore[index]
                    dst_ip = str(pkt[IPv6].dst)  # type: ignore[index]
            if src_ip:
                src_ips[src_ip] += 1
            if dst_ip:
                dst_ips[dst_ip] += 1

            for frame_type, frame in frames:
                synchrophasor_packets += 1
                # The report window spans this protocol's traffic, not every packet.
                if ts is not None:
                    if first_seen is None or ts < first_seen:
                        first_seen = ts
                    if last_seen is None or ts > last_seen:
                        last_seen = ts
                frame_types[C37118_FRAME_TYPES[frame_type]] += 1
                idcode = int.from_bytes(frame[4:6], "big")
                id_codes[idcode] += 1
                if frame_type == 0:  # data: the stream an OFF stops
                    receivers = owners.setdefault(idcode, set())
                    if dst_ip and len(receivers) < 64:
                        receivers.add(dst_ip)
                    waiting = pending_off.get(idcode)
                    if waiting is not None and ts is not None and ts > float(waiting["ts"]):  # type: ignore[arg-type]
                        waiting["resumed"] = ts
                        pending_off.pop(idcode, None)

                # A command frame needs its command field and trailing CRC.
                if frame_type == 4 and len(frame) >= 18:
                    cmd_val = int.from_bytes(frame[14:16], "big")
                    cmd_name = C37118_COMMANDS.get(cmd_val, f"CMD 0x{cmd_val:04x}")
                    commands[cmd_name] += 1
                    command_sources.setdefault(src_ip or "?", Counter())[cmd_name] += 1
                    if cmd_val == 1 and ts is not None and len(off_events) < 1000:
                        event = {"ts": ts, "src": src_ip or "?", "dst": dst_ip or "?", "idcode": idcode, "resumed": None}
                        off_events.append(event)
                        pending_off[idcode] = event
                    elif cmd_val == 2 and ts is not None:
                        on_times[idcode] = ts
                    if cmd_val in (2, 3, 4, 5, 6) and src_ip:
                        owners.setdefault(idcode, set()).add(src_ip)
    except Exception as exc:
        errors.append(str(exc))
    if stats.active:
        total_packets = stats.packets

    # Turn OFF stops the PMU stream PDCs and operators rely on: a denial of
    # view if it stays off. A PDC's start-up handshake (OFF, CFG-2, ON) turns
    # it straight back on, so the grade follows what the stream did after.
    # The stream's own PDC turns it off at start-up and teardown; anyone else
    # turning it off is the attack.
    foreign = [e for e in off_events if str(e["src"]) not in owners.get(int(e["idcode"]), set())]  # type: ignore[call-overload]
    stopped = [e for e in foreign if e["resumed"] is None and not (
        on_times.get(int(e["idcode"])) and float(on_times[int(e["idcode"])]) > float(e["ts"]))]  # type: ignore[arg-type]
    restored = [e for e in foreign if e not in stopped]
    if stopped:
        first = stopped[0]
        detections.append(
            {
                "severity": "high",
                "summary": "Synchrophasor data-transmission disabled (denial of view)",
                "details": (
                    f"{first['src']}, which does not receive the stream, turned off PMU {first['idcode']} "
                    f"({first['dst']})" + (f" and {len(stopped) - 1} more" if len(stopped) > 1 else "")
                    + ": no data followed to the end of the capture. PDCs and operators lose that "
                    "PMU's view of the grid (T0815 Denial of View; Industroyer technique)."
                ),
                "source": "Synchrophasor",
                "src": first["src"],
                "dst": first["dst"],
                "mitre": "T0815",
            }
        )
    if restored:
        first = restored[0]
        back = first["resumed"] or on_times.get(int(first["idcode"]))  # type: ignore[arg-type]
        gap = float(back) - float(first["ts"]) if back else 0.0  # type: ignore[arg-type]
        detections.append(
            {
                "severity": "warning",
                "summary": "Synchrophasor data transmission turned off by another host, then back on",
                "details": (
                    f"{first['src']}, which does not receive the stream, turned off PMU {first['idcode']} "
                    f"({first['dst']}); it was back {gap:.1f}s later"
                    + (f" ({len(restored)} such stop(s))" if len(restored) > 1 else "")
                    + ": a blind spot while it lasted."
                ),
                "source": "Synchrophasor",
                "src": first["src"],
                "dst": first["dst"],
            }
        )
    # Requests for configuration and Turn ON are what every PDC sends: context.
    # A command outside the standard set is worth a look.
    unusual = {name: n for name, n in commands.items() if name not in C37118_COMMANDS.values()}
    if commands:
        detections.append(
            {
                "severity": "warning" if unusual else "info",
                "summary": "Synchrophasor command frames observed",
                "details": (
                    "C37.118 command frames to PMU(s): "
                    + ", ".join(
                        f"{name} (x{count})" for name, count in commands.most_common(6)
                    )
                    + ". Confirm these originate from an authorized PDC/control host "
                    "(ATT&CK ICS T0855 Unauthorized Command Message)."
                ),
                "source": "Synchrophasor",
            }
        )

    from .industrial_helpers import public_exposure

    exposure = public_exposure("Synchrophasor (C37.118)", set(src_ips) | set(dst_ips))
    if exposure is not None:
        detections.append(
            {
                "severity": "high" if exposure[0] == "HIGH" else "warning",
                "summary": exposure[1],
                "details": exposure[2],
                "source": "Synchrophasor",
            }
        )
    if synchrophasor_packets and not commands:
        detections.append(
            {
                "severity": "info",
                "summary": "IEEE C37.118 synchrophasor traffic observed",
                "details": (
                    f"{synchrophasor_packets} C37.118 frames across "
                    f"{len(id_codes)} PMU/PDC ID code(s)."
                ),
                "source": "Synchrophasor",
            }
        )

    duration = (
        (last_seen - first_seen)
        if first_seen is not None and last_seen is not None
        else None
    )
    return SynchrophasorSummary(
        path=path,
        total_packets=total_packets,
        synchrophasor_packets=synchrophasor_packets,
        frame_types=frame_types,
        id_codes=id_codes,
        commands=commands,
        src_ips=src_ips,
        dst_ips=dst_ips,
        detections=detections,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration,
    )
