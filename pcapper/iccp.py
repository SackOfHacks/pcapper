"""ICCP (TASE.2, IEC 60870-6): control centres that read each other's points
and command each other's devices, with MMS on port 102. The names of its
objects tell it from other MMS (see :func:`.industrial_helpers.tpkt_carries`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .mms import MmsReader, Order
from .mms_wire import Name, data_text, integer, number_of, tlvs
from .osi_wire import ISO_PORT
from .ot_acts import Act, Place, Talk
from .utils import memoize_analysis, text_of


class _Reader(MmsReader):
    """A device is armed by reading "<name>_SBO", commanded by writing to its
    name, and tagged by writing to "<name>_TAG"."""

    def selects(self, name: Name) -> Optional[Order]:
        return Order("command", "", Place(name.domain, "", name.item[:-4]), True) if name.item.endswith("_SBO") else None

    def written(self, name: Name, tag: int, value: bytes) -> tuple[str, str, Optional[Act], str, Optional[Order]]:
        parts = list(tlvs(value)) if number_of(tag) == 2 else []
        if name.item == "IM_Transfer_Set" or parts and number_of(parts[0][0]) == 2 and _names_a_set(parts[0][1]):
            return "Write transfer set", "setup", None, "", None  # starts or stops the reports of a data set
        if name.item.endswith("_TAG") and len(parts) == 2 and number_of(parts[0][0]) == 4:
            flags = parts[0][1][1:2] or b"\0"
            text = f"{name.domain}/{name.item[:-4]}: tag {(flags[0] >> 7) * 2 + (flags[0] >> 6 & 1)}, {data_text(*parts[1])}"
            return "Tag", "control", self.act["tag"], text, None
        if number_of(tag) in (5, 6, 7):
            return "Command", "control", None, "", Order("command", data_text(tag, value), Place(name.domain, "", name.item))
        return super().written(name, tag, value)

    def got(self, talk: Talk, values: list[tuple[Name, tuple[int, bytes]]], origin: Any) -> None:
        for name, (tag, value) in values:
            if name.item == "Bilateral_Table_ID" and number_of(tag) == 10:
                self.learn(talk, "table", f"bilateral table {data_text(tag, value)}", origin)
            elif name.item in ("TASE2_Version", "TASE.2_Version") and number_of(tag) == 2:
                version = [integer(part) for _tag, part in tlvs(value)]
                self.learn(talk, "version", "TASE.2 version " + ".".join(str(part) for part in version if part is not None), origin)


def _names_a_set(value: bytes) -> bool:
    """Whether a structure is the name of a data set: whose it is, its
    domain, and its own name."""
    parts = list(tlvs(value))
    return len(parts) == 3 and number_of(parts[0][0]) in (5, 6) and all(number_of(tag) == 10 and text_of(text) for tag, text in parts[1:])


@memoize_analysis
def analyze_iccp(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="iccp", path=path, protocol_name="ICCP/TASE.2", tcp_ports={ISO_PORT}, reader=_Reader("ICCP"), show_status=show_status,
        connection_carries="ICCP")
