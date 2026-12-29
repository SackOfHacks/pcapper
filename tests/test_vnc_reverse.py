"""VNC: roles follow the protocol, not who dialled: the desktop speaks first.
One that calls a viewer is told; one whose words the capture lacks is not."""

from __future__ import annotations

from ot_talk import CLIENT, DEVICE, save, tcp

from pcapper.vnc import analyze_vnc

VIEWER = "140.228.29.110"
VERSION = b"RFB 003.008\n"


def test_reverse_vnc_with_ultravnc_hello(tmp_path) -> None:
    hello = b"ID:5376529\x00" + b"\x7fwu\x00" + b"C:\\Games\x00taskhost.exe\x00"
    hello += b"\x00" * (250 - len(hello))
    call = tcp(5500, [("c", hello), ("c", VERSION)], client=DEVICE, device=VIEWER)
    summary = analyze_vnc(save(tmp_path, call), show_status=False)
    [conv] = summary.conversations
    assert conv.reverse and conv.repeater_id == "5376529" and conv.standby
    assert (conv.server_ip, conv.client_ip, conv.client_port) == (DEVICE, VIEWER, 5500)
    assert conv.packets == 5 and summary.vnc_packets == 5 and summary.server_ports == {5500: 5}
    assert conv.handshake == "viewer never answered"
    assert "taskhost.exe" in conv.hello_strings
    [finding] = summary.detections
    assert (finding["severity"], finding["summary"], finding["src"], finding["dst"]) == ("high", "Reverse VNC to a repeater", DEVICE, VIEWER)
    assert "5376529" in finding["details"] and "no viewer attached" in finding["details"]


def test_a_desktop_that_calls_a_listening_viewer(tmp_path) -> None:
    said = [("c", VERSION), ("d", VERSION), ("c", b"\x01\x01"), ("d", b"\x01"), ("c", bytes(4))]
    summary = analyze_vnc(save(tmp_path, tcp(5500, said, client=DEVICE, device=CLIENT)), show_status=False)
    [conv] = summary.conversations
    assert conv.reverse and conv.peer_role == "listening viewer" and not conv.standby and conv.logon == "accepted"
    titles = {finding["summary"]: finding["severity"] for finding in summary.detections}
    assert titles["Reverse VNC to a viewer"] == "warning" and titles["VNC desktop without a password"] == "high"


def test_normal_vnc_is_not_reverse(tmp_path) -> None:
    said = [("d", VERSION), ("c", VERSION), ("d", b"\x01"), ("d", b"\x02"), ("c", b"\x02")]  # the ways to log on in two segments
    summary = analyze_vnc(save(tmp_path, tcp(5900, said)), show_status=False)
    [conv] = summary.conversations
    assert not conv.reverse and conv.packets == 8
    assert (conv.client_ip, conv.server_ip, conv.server_port) == (CLIENT, DEVICE, 5900)
    assert conv.handshake == "security: VNC password" and not summary.detections


def test_a_viewer_whose_desktop_the_capture_lacks_is_no_reverse_connection(tmp_path) -> None:
    summary = analyze_vnc(save(tmp_path, tcp(5900, [("c", VERSION)])), show_status=False)
    [conv] = summary.conversations
    assert not conv.reverse and (conv.client_ip, conv.server_ip) == (CLIENT, DEVICE) and not summary.detections


def test_a_viewer_at_a_repeater(tmp_path) -> None:
    asked = b"ID:4815162\x00" + bytes(239)
    said = [("d", b"RFB 000.000\n"), ("c", asked), ("d", VERSION), ("c", VERSION), ("d", b"\x01\x02")]
    [conv] = analyze_vnc(save(tmp_path, tcp(5901, said)), show_status=False).conversations
    assert conv.repeater_id == "4815162" and not conv.reverse and conv.offered == ("VNC password",)
