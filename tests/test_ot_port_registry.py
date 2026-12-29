from pcapper.ot_ports import OT_PORT_PROTOCOLS
from pcapper.services import port_name


def test_ot_port_registry_includes_industrial_ptp_and_crimson() -> None:
    assert OT_PORT_PROTOCOLS[319] == port_name(319, False) == "PTP Event"
    assert OT_PORT_PROTOCOLS[320] == port_name(320, False) == "PTP General"
    assert OT_PORT_PROTOCOLS[789] == port_name(789, True) == "Crimson"


def test_codesys_and_ethercat_port_labels_are_consistent() -> None:
    for port in (1217, 2455):
        assert OT_PORT_PROTOCOLS[port] == port_name(port, True) == "CODESYS"
    assert OT_PORT_PROTOCOLS[34980] == port_name(34980, False) == "EtherCAT"
