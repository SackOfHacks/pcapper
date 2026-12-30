"""Registry of the table-driven OT analyzers (KNXnet/IP, XGT FEnet, ROC Plus ...).

Each entry is everything the CLI, ``--overview``, ``--threats`` and
``--ot-commands`` need to wire one analyzer in: the step/flag name, labels,
registered ports, inventory tokens and the analyzer function. All of them
return :class:`~pcapper.industrial_helpers.IndustrialAnalysis`, so the shared
renderer, merge and command plumbing apply unchanged. Adding a protocol is
one entry here.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class OtAnalyzerSpec:
    step: str
    flag: str
    label: str  # display / module label
    title: str  # report section title
    help: str
    ports: tuple[int, ...]  # registered ports (overview port hints)
    tokens: tuple[str, ...]  # protocol/service inventory tokens (overview)
    module: str
    function: str

    def analyzer(self) -> Callable[..., object]:
        return getattr(importlib.import_module(f"pcapper.{self.module}"), self.function)


OT_EXTRA: tuple[OtAnalyzerSpec, ...] = (
    OtAnalyzerSpec(
        "knx", "--knx", "KNXnet/IP", "KNXNET/IP ANALYSIS",
        "KNXnet/IP (building automation): group addresses with their values and who wrote them, devices programmed or restarted, scans of the bus and of devices, floods.",
        (3671,), ("knx", "knxnet", "knxip", "eib"), "knx", "analyze_knx",
    ),
    OtAnalyzerSpec(
        "xgt", "--xgt", "XGT FEnet", "LS XGT FEnet ANALYSIS",
        "LS ELECTRIC XGT FEnet: variables read and written, with the values and the answer.",
        (2004, 2005), ("xgt", "fenet", "lsis"), "xgt", "analyze_xgt",
    ),
    OtAnalyzerSpec(
        "rocplus", "--rocplus", "ROC Plus", "ROC PLUS ANALYSIS",
        "Emerson ROC Plus: logons, parameters written, outputs switched, restarts, files, with the device's answer.",
        (4000,), ("roc plus", "rocplus", "roc800"), "rocplus", "analyze_rocplus",
    ),
    OtAnalyzerSpec(
        "ads", "--ads", "ADS/AMS", "BECKHOFF ADS/AMS ANALYSIS",
        "Beckhoff TwinCAT (ADS/AMS): devices, values read and written, state changes, routes added.",
        (48898, 48899), ("ads/ams", "beckhoff", "twincat", "ams"), "ads", "analyze_ads",
    ),
    OtAnalyzerSpec(
        "dlms", "--dlms", "DLMS/COSEM", "DLMS/COSEM ANALYSIS",
        "DLMS/COSEM smart meters, also behind a gateway for their serial framing (HDLC): associations, objects read and written, supply disconnected, firmware, with the meter's answer.",
        (4059,), ("dlms", "cosem"), "dlms", "analyze_dlms",
    ),
    OtAnalyzerSpec(
        "c1222", "--c1222", "C12.22", "ANSI C12.22 ANALYSIS",
        "ANSI C12.22 smart meters: logons, tables read and written, procedures run, with the meter's answer.",
        (1153,), ("c12.22", "c1222"), "c1222", "analyze_c1222",
    ),
    OtAnalyzerSpec(
        "lontalk", "--lontalk", "LonTalk", "LONTALK (CN/IP) ANALYSIS",
        "LonTalk over IP (building automation): network variables and which nodes update them, nodes programmed or restarted.",
        (1628, 1629), ("lontalk", "lonworks", "cn/ip", "cnip"), "lontalk", "analyze_lontalk",
    ),
    OtAnalyzerSpec(
        "powerlink", "--powerlink", "POWERLINK", "ETHERNET POWERLINK ANALYSIS",
        "Ethernet POWERLINK: nodes, cycles, states ordered, objects written, a second managing node.",
        (3819,), ("powerlink", "epl", "0x88ab"), "powerlink", "analyze_powerlink",
    ),
)

BY_STEP: dict[str, OtAnalyzerSpec] = {spec.step: spec for spec in OT_EXTRA}
