"""The protocols nobody has described in public: a report says what their ports
carried and that it isn't read, and tells nothing from a port alone."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, DEVICE, save, tcp, udp

from pcapper.csp import analyze_csp
from pcapper.honeywell import analyze_honeywell
from pcapper.ot_ports import OT_PORT_PROTOCOLS
from pcapper.reporting import render_csp_summary, render_honeywell_summary, render_yokogawa_summary
from pcapper.services import COMMON_PORTS, port_name
from pcapper.yokogawa import analyze_yokogawa

UNKNOWN = [("c", bytes(range(1, 40))), ("d", bytes(range(200, 240)))]


@pytest.mark.parametrize("analyze, render, talk, port, name", [
    (analyze_honeywell, render_honeywell_summary, tcp, 55_565, "Honeywell CDA"), (analyze_yokogawa, render_yokogawa_summary, udp, 5_313,
        "Yokogawa Vnet/IP"),
    (analyze_csp, render_csp_summary, tcp, 2_222, "CSP"),
])
def test_what_is_said_of_them(tmp_path, analyze, render, talk, port, name) -> None:
    analysis = analyze(save(tmp_path, talk(port, UNKNOWN)), show_status=False)
    assert not analysis.anomalies and not analysis.protocol_packets and f"no {name} traffic" in render(analysis)
    assert analysis.errors[0].startswith(f"2 packets on {'UDP' if talk is udp else 'TCP'} port {port} between {CLIENT} and {DEVICE} not read: ")
    others = analyze(save(tmp_path, talk(port, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")]), name="http.pcap"),
                     show_status=False)
    assert not others.errors and not others.anomalies


def test_their_ports_have_names() -> None:
    assert OT_PORT_PROTOCOLS[55565] == "Honeywell CDA" and OT_PORT_PROTOCOLS[5313] == "Yokogawa Vnet/IP"
    assert port_name(34378, False) == COMMON_PORTS[34378] == "P-NET"
