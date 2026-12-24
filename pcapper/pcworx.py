from __future__ import annotations

from pathlib import Path

from .industrial_helpers import (
    append_public_exposure_anomaly,
    IndustrialAnalysis,
    IndustrialAnomaly,
    analyze_port_protocol,
)
from .utils import memoize_analysis

PCWORX_PORT = 1962
# ILC 15x/17x take CPU START/STOP here, over ADE Remoting (Metasploit
# phoenix_command); ILC 39x use ProConOS on 20547 (--prconos).
PCWORX_CPU_PORT = 41100
# (service, command) of an ADE Remoting call, as phoenix_command sends them.
_ADE_CALLS = {(1, 6): "Start CPU (cold)", (1, 7): "Stop CPU", (3, 3): "Read"}

# PCWorx (Phoenix Contact ILC/AXC PLCs) message types. byte0 = 0x01 request /
# 0x81 response; byte1 = function. Derived from the Redpoint pcworx-info probe
# and validated against 4SICS PCWorx traffic.
PCWORX_FUNCTIONS = {
    0x01: "Connect/Init",
    0x05: "Setup Communication",
    0x06: "Read PLC Info (type/firmware)",
}


def _parse_ade(payload: bytes) -> list[str]:
    """An ADE Remoting frame on TCP 41100: 01 00, kind (00 00 service bind,
    02 00 call), 00 00, payload length, service and command (little-endian),
    four zero bytes, then the payload."""
    if len(payload) < 16 or payload[0:2] != b"\x01\x00":
        return []
    kind = int.from_bytes(payload[2:4], "little")
    if kind == 0 and b"Ade.Remoting" in payload:
        return ["ADE: Service Bind"]
    if kind != 2 or payload[4:6] != b"\x00\x00" or payload[12:16] != b"\x00\x00\x00\x00":
        return []
    if 16 + int.from_bytes(payload[6:8], "little") > len(payload) + 1500:
        return []
    service = int.from_bytes(payload[8:10], "little")
    command = int.from_bytes(payload[10:12], "little")
    return [f"ADE: {_ADE_CALLS.get((service, command), f'Service {service} Command {command}')}"]


def _parse_commands(payload: bytes) -> list[str]:
    ade = _parse_ade(payload)
    if ade:
        return ade
    if len(payload) < 4 or payload[0] not in (0x01, 0x81):
        return []
    message_length = int.from_bytes(payload[2:4], "big")
    if message_length < 4 or message_length > len(payload):
        return []
    direction = "Request" if payload[0] == 0x01 else "Response"
    func = PCWORX_FUNCTIONS.get(payload[1], f"Function 0x{payload[1]:02x}")
    return [f"{direction}: {func}"]


def _detect_anomalies(
    payload: bytes, src_ip: str, dst_ip: str, ts: float, commands: list[str]
) -> list[IndustrialAnomaly]:
    anomalies: list[IndustrialAnomaly] = []
    # START/STOP of the CPU (ILC 15x/17x, TCP 41100): what phoenix_command
    # does. Kept for the request direction in analyze_pcworx.
    for command in commands:
        if command in ("ADE: Start CPU (cold)", "ADE: Stop CPU"):
            anomalies.append(
                IndustrialAnomaly(
                    severity="HIGH",
                    title="PCWorx CPU Start/Stop",
                    description=(
                        f"{command[5:]} sent to the PLC over ADE Remoting (TCP 41100): changes "
                        "whether the controller runs. Confirm an authorized engineering station "
                        "and change window."
                    ),
                    src=src_ip,
                    dst=dst_ip,
                    ts=ts,
                    attack="T0858 Change Operating Mode",
                    evidence=[command],
                )
            )
    # Reading the PLC type / firmware is the device-fingerprinting step that
    # precedes targeted OT attacks (the Redpoint pcworx-info probe). Flag it as
    # remote system information discovery.
    if any("Read PLC Info" in c and "Request" in c for c in commands):
        anomalies.append(
            IndustrialAnomaly(
                severity="MEDIUM",
                title="PCWorx PLC Information Disclosure",
                description=(
                    "PCWorx Read-PLC-Info request (type/firmware enumeration) — "
                    "device fingerprinting that precedes targeted OT attacks. "
                    "Confirm it originates from an authorized engineering station."
                ),
                src=src_ip,
                dst=dst_ip,
                ts=ts,
                attack="T0888 Remote System Information Discovery",
                evidence=[c for c in commands if c],
            )
        )
    return anomalies


@memoize_analysis
def analyze_pcworx(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    analysis = analyze_port_protocol(
        port_key="pcworx",
        path=path,
        protocol_name="PCWorx",
        tcp_ports={PCWORX_PORT, PCWORX_CPU_PORT},
        command_parser=_parse_commands,
        anomaly_detector=_detect_anomalies,
        enable_enrichment=True,
        show_status=show_status,
    )
    # A reply could echo a call's service and command: a start/stop counts
    # when it went to the PLC (the server side of the session).
    servers = set(analysis.server_ips)
    analysis.anomalies = [a for a in analysis.anomalies
                          if a.title != "PCWorx CPU Start/Stop" or a.dst in servers]
    append_public_exposure_anomaly(analysis, "PCWorx")
    return analysis
