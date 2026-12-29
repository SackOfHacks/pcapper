"""OPC UA: sessions, writes and method calls with what the server says to them."""

from __future__ import annotations

import datetime as dt
import struct
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ot_talk import (
    CLIENT, DEVICE, OTHER, asked, done, save, tcp, told, ua_answer, ua_application, ua_array, ua_ask, ua_call, ua_called, ua_endpoint, ua_frame, ua_got,
    ua_logon, ua_message, ua_node, ua_open, ua_read, ua_request, ua_results, ua_say, ua_session, ua_spot, ua_text, ua_value, ua_write)
from pcapper.control_loop import analyze_control_loop
from pcapper.creds import analyze_creds
from pcapper.opc import analyze_opc
from pcapper.port_heuristics import auto_decode, clear_detections
from pcapper.port_overrides import clear
from pcapper.reporting import render_opc_summary

PORT = 4840
URL = "opc.tcp://10.0.0.9:4840"
DENIED, REJECTED, NO_NODE, NOT_WRITABLE, TIMEOUT = 0x801F0000, 0x80210000, 0x80340000, 0x803B0000, 0x800A0000
SPEED, PUMP, START = "ns=2;s=Pump.Speed", "ns=2;i=70", "ns=2;i=71"
OPENED = [("ActivateSession", ua_logon(), ua_text("") + ua_array([]) * 2, 0)]
NO_SECURITY = ("LOW", "OPC UA sessions without security", CLIENT, DEVICE)


def certificate(name: str) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    whom = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    start = dt.datetime(2020, 1, 1)
    return (x509.CertificateBuilder().subject_name(whom).issuer_name(whom).public_key(key.public_key()).serial_number(7).not_valid_before(start)
            .not_valid_after(start + dt.timedelta(days=9_000)).sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))


def talk(*exchanges: tuple, policy: str = "None", mode: int = 1, holder: bytes = b"") -> list[tuple[str, bytes]]:
    """A channel, and (service, request, answer, status) of each exchange; no
    answer when that is None, a ServiceFault when it is empty and the status
    is bad."""
    said = ua_open(policy, mode, holder)
    for number, (service, request, answer, status) in enumerate(exchanges, 2):
        said.append(ua_ask(service, request, number))
        if answer is not None:
            said.append(ua_say("Fault" if status and not answer else service, answer, number, status))
    return said


def read(tmp_path: Path, *exchanges: tuple, **channel: object):
    return analyze_opc(save(tmp_path, tcp(PORT, talk(*exchanges, **channel))), show_status=False)


def reference(node: str, name: str) -> bytes:
    return ua_node("i=35") + b"\x01" + ua_node(node) + b"\x02\x00" + ua_text(name) + b"\x02" + ua_text(name) + struct.pack("<I", 2) + ua_node("i=63")


BROWSE = ("Browse", ua_node("i=0") + struct.pack("<qII", 0, 0, 9) + ua_array([ua_node("i=85") + struct.pack("<I", 0) + ua_node("i=33") + b"\x01" + bytes(8)]),
          ua_array([struct.pack("<I", 0) + ua_text("") + ua_array([reference(PUMP, "Pump"), reference(START, "Start"), reference("ns=2;i=77", "Speed")])])
          + ua_array([]), 0)


# -- what changes something --------------------------------------------------


def structure(kind: int, body: bytes) -> bytes:
    return ua_node(f"i={kind}") + b"\x01" + len(body).to_bytes(4, "little") + body


ADD = ua_array([ua_node("i=85") + ua_node("i=35") + ua_node("ns=2;i=900") + b"\x02\x00" + ua_text("Extra") + struct.pack("<I", 1) + b"\x00\x00\x00" + ua_node("i=58")])
FORGET = ua_array([structure(688, ua_node("ns=2;s=Level") + b"\x00" + struct.pack("<qq", 0, 1))])
CHANGES = [
    ("Write", ua_write((SPEED, 72.5)), ua_results(0), "Values written", f"{SPEED}: 72.5", "MEDIUM", "Values written", "T0836"),
    ("Write", ua_write(("ns=2;s=Mode", [1, 2, 3, 4, 5]), ("ns=2;s=Name", "x")), ua_results(0, 0), "Values written",
     'ns=2;s=Mode: 1 2 3 4 …, ns=2;s=Name: "x"', "MEDIUM", "Values written", "T0836"),
    ("Write", ua_array([ua_spot(SPEED, 17, "2:4") + b"\x01" + ua_value(3)]), ua_results(0), "Values written", f"{SPEED} AccessLevel[2:4]: 3", "MEDIUM",
     "Values written", "T0836"),
    ("Call", ua_call((PUMP, START, 5, True)), ua_called(0), "Method called", f"{START} of {PUMP}: 5 true", "MEDIUM", "Methods called", "T0871"),
    ("AddNodes", ADD, ua_array([struct.pack("<I", 0) + ua_node("ns=2;i=900")]) + ua_array([]), "Nodes added", '"Extra" under ObjectsFolder', "MEDIUM",
     "Nodes added", "T0836"),
    ("DeleteNodes", ua_array([ua_node(PUMP) + b"\x01"]), ua_results(0), "Nodes deleted", PUMP, "HIGH", "Nodes deleted", "T0809"),
    ("HistoryUpdate", FORGET, ua_array([struct.pack("<I", 0) + ua_array([]) * 2]) + ua_array([]), "Stored history changed", "ns=2;s=Level: values deleted",
     "MEDIUM", "Stored history changed", "T0832"),
]


@pytest.mark.parametrize("service, request_, answer, action, detail, grade, title, attack", CHANGES)
def test_a_change_with_its_place_and_the_servers_answer(tmp_path, service, request_, answer, action, detail, grade, title, attack):
    accepted = read(tmp_path, *OPENED, (service, request_, answer, 0))
    worked = "2 accepted" if ", " in detail else "accepted"
    assert done(accepted) == [(action, detail, worked)]
    assert told(accepted) == [(grade, f"{title} over OPC UA", CLIENT, DEVICE), NO_SECURITY]
    assert accepted.anomalies[0].attack == attack and f"{detail}; {worked}" == accepted.anomalies[0].description
    assert asked(accepted)[service][1:] == (1, 0, 0)

    refused = analyze_opc(save(tmp_path, tcp(PORT, talk((service, request_, b"", DENIED))), name="refused.pcap"), show_status=False)
    assert done(refused) == [(action, detail, f"{'2 ' if worked[0] == '2' else ''}refused (user access denied)")]
    assert told(refused) == [({"HIGH": "MEDIUM", "MEDIUM": "LOW"}[grade], f"{title} over OPC UA refused", CLIENT, DEVICE)]
    assert not refused.anomalies[0].attack
    assert asked(refused)[service][1:] == (1, 1, 0)


def test_each_value_of_a_write_has_a_result_of_its_own(tmp_path):
    result = read(tmp_path, ("Write", ua_write((SPEED, 1.0), ("ns=2;s=Level", 2.0), ("ns=2;s=Gone", 3.0)), ua_results(0, NOT_WRITABLE, NO_NODE), 0))
    assert done(result) == [("Values written", f"{SPEED}: 1, ns=2;s=Level: 2, ns=2;s=Gone: 3", "1 accepted, 2 refused (not writable, node id unknown)")]
    assert result.targets == {f"{DEVICE} {SPEED}": 1, f"{DEVICE} ns=2;s=Level": 1, f"{DEVICE} ns=2;s=Gone": 1}


STANDARD = [  # the number of the method, what is done, and the finding
    (2426, "Program started", "Start of ns=2;s=X", ("MEDIUM", "Program started over OPC UA", "T0858")),
    (2427, "Program stopped", "Suspend of ns=2;s=X", ("HIGH", "Program stopped over OPC UA", "T0881")),
    (2429, "Program stopped", "Halt of ns=2;s=X", ("HIGH", "Program stopped over OPC UA", "T0881")),
    (2430, "Program reset", "Reset of ns=2;s=X", ("MEDIUM", "Program reset over OPC UA", "T0858")),
    (9028, "Alarm suppressed", "Disable of ns=2;s=X", ("MEDIUM", "Alarms suppressed over OPC UA", "T0878")),
    (9027, "Alarm suppression ended", "Enable of ns=2;s=X", None),
    (9111, "Alarm acknowledged", "Acknowledge of ns=2;s=X", None),
    (11585, "", "", ("MEDIUM", "File read over OPC UA", "T0893")),
    (11588, "File written", "Write of ns=2;s=X", ("HIGH", "File written over OPC UA", "T0867")),
    (13393, "File deleted", "DeleteFileSystemObject of ns=2;s=X", ("HIGH", "File deleted over OPC UA", "T0809")),
    (12548, "Security settings changed", "AddCertificate of ns=2;s=X", ("HIGH", "Security settings changed over OPC UA", "T0836")),
    (24269, "Security settings changed", "AddUser of ns=2;s=X", ("HIGH", "Security settings changed over OPC UA", "T0836")),
    (16598, "Settings changed", "AddConnection of ns=2;s=X", ("MEDIUM", "Settings changed over OPC UA", "T0836")),
    (3875, "", "", None), (11489, "", "", None), (12775, "", "", None),  # ConditionRefresh, GetMonitoredItems, GetRejectedList
]


@pytest.mark.parametrize("number, action, detail, finding", STANDARD)
def test_the_methods_that_the_standard_defines(tmp_path, number, action, detail, finding):
    result = read(tmp_path, ("Call", ua_call(("ns=2;s=X", f"i={number}")), ua_called(0), 0))
    assert done(result) == ([(action, detail, "accepted")] if action else [])
    assert [(row.severity, row.title, row.attack) for row in result.anomalies] == ([finding] if finding else [])
    (name,) = [name for name in asked(result) if name.startswith("Call ")]
    assert asked(result)[name][0] == ("control" if action else "read")


def test_a_change_of_the_servers_state(tmp_path):
    result = read(tmp_path, ("Call", ua_call(("i=2253", "i=12886", 4, 0, 30, "service", False)), ua_called(0), 0))
    assert done(result) == [("Server state changed", "shut down", "accepted")]
    assert [(row.severity, row.attack) for row in result.anomalies] == [("HIGH", "T0816")]


def test_names_that_the_client_learnt_by_browsing(tmp_path):
    result = read(tmp_path, BROWSE, ("Call", ua_call((PUMP, START)), ua_called(0), 0), ("Write", ua_write(("ns=2;i=77", 5)), ua_results(0), 0))
    assert [row[:2] for row in done(result)] == [("Method called", f"Start ({START}) of Pump ({PUMP})"), ("Values written", "Speed (ns=2;i=77): 5")]


def test_requests_that_change_nothing(tmp_path):
    result = read(tmp_path, *OPENED, BROWSE, ("Read", ua_read(SPEED), ua_got(1.0), 0), ("CreateSubscription", bytes(29), bytes(20), 0),
                  ("Publish", ua_array([]), None, 0), ("Publish", ua_array([]), None, 0))
    assert not result.actions and told(result) == [NO_SECURITY]
    # Servers answer Publish when they have something to tell.
    assert asked(result) == {
        "Hello": ("setup", 1, 0, 0), "OpenSecureChannel": ("setup", 1, 0, 0), "ActivateSession": ("setup", 1, 0, 0), "Browse": ("read", 1, 0, 0),
        "Read": ("read", 1, 0, 0), "CreateSubscription": ("setup", 1, 0, 0), "Publish": ("setup", 2, 0, 0)}


def test_nodes_that_the_server_does_not_have(tmp_path):
    nodes = [f"ns=2;s=Guess{n}" for n in range(12)]
    result = read(tmp_path, ("Read", ua_read(*nodes), ua_got(*[(NO_NODE,)] * 12), 0))
    assert told(result) == [("MEDIUM", "OPC UA addresses tried in vain", CLIENT, DEVICE)]
    assert result.anomalies[0].attack == "T0861" and "12 addresses that the device does not have" in result.anomalies[0].description


# -- values ------------------------------------------------------------------


def published(handle: int, value: float) -> bytes:
    note = ua_array([struct.pack("<I", handle) + b"\x05" + ua_value(value) + struct.pack("<q", 0)]) + ua_array([])
    return struct.pack("<I", 5) + ua_array([]) + b"\x00" + struct.pack("<Iq", 1, 0) + ua_array([structure(811, note)]) + ua_array([]) * 2


def test_values_read_published_and_written(tmp_path):
    watch = struct.pack("<II", 5, 2) + ua_array(
        [ua_spot(node) + b"\x00\x00" + ua_text("") + struct.pack("<IId", 2, handle, 500.0) + b"\x00\x00\x00" + struct.pack("<I", 1) + b"\x01"
         for node, handle in ((SPEED, 901), ("ns=2;s=Gone", 902))])
    agreed = ua_array([struct.pack("<IIdI", status, 1, 500.0, 1) + b"\x00\x00\x00" for status in (0, NO_NODE)]) + ua_array([])
    path = save(tmp_path, tcp(PORT, talk(
        ("Read", ua_read(SPEED, "i=2259"), ua_got(50.0, 0), 0), ("CreateMonitoredItems", watch, agreed, 0), ("Publish", ua_array([]), published(901, 51.5), 0),
        ("Publish", ua_array([]), published(902, 9.0), 0), ("Write", ua_write((SPEED, 72.5)), ua_results(0), 0),
        ("Write", ua_write((SPEED, 99.0)), ua_results(NOT_WRITABLE), 0))))
    (row,) = analyze_opc(path, show_status=False).values
    assert (row.device, row.place, row.min_value, row.max_value, row.last_value, row.seen_count, row.write_count) == (DEVICE, SPEED, 50.0, 72.5, 72.5, 3, 1)
    assert row.writers == {CLIENT: 1}
    (point,) = analyze_control_loop(path, show_status=False).values
    assert (point.protocol, point.place) == ("OPC UA", SPEED)


# -- sessions ----------------------------------------------------------------


def logons(result) -> list[tuple]:
    return [(row.application, row.user, row.security, row.attempt_count, row.refused_count, row.unanswered_count) for row in result.logons]


CREATE = ("CreateSession", ua_session("Line 4 HMI"), ua_node("ns=1;i=9") * 2 + struct.pack("<d", 6e4) + ua_text("") * 2 + ua_array([ua_endpoint(URL)])
          + ua_array([]) + ua_text("") * 2 + bytes(4), 0)


@pytest.mark.parametrize("logon, status, user, text", [
    (ua_logon(), 0, "anonymous", "1 session as anonymous; anybody on the way can read and change what is sent"),
    (ua_logon("operator", "made-up"), 0, "operator, password readable",
     "1 session as operator, password readable; anybody on the way can read and change what is sent"),
    (ua_logon("operator", b"\x01\x02\x03", "http://www.w3.org/2001/04/xmlenc#rsa-oaep"), 0, "operator",
     "1 session as operator; anybody on the way can read and change what is sent"),
    (ua_logon(), REJECTED, "anonymous", ""),
])
def test_who_opens_a_session(tmp_path, logon, status, user, text):
    result = read(tmp_path, CREATE, ("ActivateSession", logon, b"" if status else ua_text("") + ua_array([]) * 2, status))
    assert logons(result) == [("Line 4 HMI", user, "none", 1, int(status > 0), 0)]
    assert [row.description for row in result.anomalies if row.title.endswith("without security")] == ([text] if text else [])
    assert "made-up" not in repr(result) and "made-up" not in render_opc_summary(result)
    assert [row.detail for row in result.artifacts if row.kind == "logon"] == (['"operator" with a readable password'] if "readable" in user else [])


def test_a_logon_with_a_certificate(tmp_path):
    token = ua_text("a way") + ua_text(certificate("Alex")) + ua_text("")
    logon = ua_text("") * 2 + ua_array([]) * 2 + structure(327, token) + ua_text("") * 2
    assert logons(read(tmp_path, CREATE, ("ActivateSession", logon, ua_text("") + ua_array([]) * 2, 0))) == [
        ("Line 4 HMI", "certificate of Alex", "none", 1, 0, 0)]


def test_a_signed_channel_is_readable_an_encrypted_one_is_not(tmp_path):
    result = read(tmp_path, *OPENED, ("Write", ua_write((SPEED, 1.0)), ua_results(0), 0), policy="Basic256Sha256", mode=2, holder=certificate("Line 4 HMI"))
    assert logons(result) == [("Line 4 HMI", "anonymous", "signed (Basic256Sha256)", 1, 0, 0)]
    assert told(result) == [("MEDIUM", "Values written over OPC UA", CLIENT, DEVICE)] and not result.errors

    said = ua_open("Aes256_Sha256_RsaPss", 3, certificate("Line 4 HMI")) + [("c", ua_frame(b"MSG", bytes(range(90, 220)))), ("d", ua_frame(b"MSG", bytes(range(80, 200))))]
    hidden = analyze_opc(save(tmp_path, tcp(PORT, said), name="hidden.pcap"), show_status=False)
    assert logons(hidden) == [("Line 4 HMI", "not visible", "encrypted (Aes256_Sha256_RsaPss)", 1, 0, 0)]
    assert hidden.errors == [f"2 OPC UA messages between {CLIENT} and {DEVICE} not read: encrypted."]
    assert not hidden.anomalies and hidden.commands["Encrypted message"] == 2


def test_an_outdated_policy(tmp_path):
    result = read(tmp_path, *OPENED, policy="Basic256", mode=2)
    assert told(result) == [("LOW", "Outdated OPC UA security policy", CLIENT, DEVICE)]
    assert result.anomalies[0].description == "Basic256, which relies on SHA-1"


def test_what_a_server_offers(tmp_path):
    offered = ua_array([ua_endpoint(URL, 1, "None", (0, 1)), ua_endpoint(URL, 2, "Basic256Sha256", (1,)), ua_endpoint(URL, 3, "Basic256Sha256", (1, 2))])
    result = read(tmp_path, ("GetEndpoints", ua_text(URL) + ua_array([]) * 2, offered, 0))
    (row,) = result.endpoints
    assert (row.server, row.url, row.name, row.logons) == (DEVICE, URL, "Line 4", ["anonymous", "user name", "certificate"])
    assert row.security == ["none", "signed (Basic256Sha256)", "encrypted (Basic256Sha256)"]
    assert told(result) == [("LOW", "OPC UA server open to anyone", "", DEVICE), ("MEDIUM", "OPC UA servers identified", CLIENT, DEVICE)]
    assert [row.detail for row in result.artifacts if row.kind == "device"] == ["Line 4"]
    assert "none · signed (Basic256Sha256) · encrypted (Basic256Sha256)" in render_opc_summary(result)


def test_a_client_that_goes_on_to_a_session_is_no_scanner(tmp_path):
    look = ("GetEndpoints", ua_text(URL) + ua_array([]) * 2, ua_array([ua_endpoint(URL, logons=(1,))]), 0)
    first, second = tcp(PORT, talk(look)), tcp(PORT, talk(CREATE, *OPENED), sport=40_001, at=1_600_000_100.0, first=70_000)
    assert told(analyze_opc(save(tmp_path, first, second), show_status=False)) == [NO_SECURITY]


def test_servers_that_a_client_only_looks_at(tmp_path):
    look = talk(("GetEndpoints", ua_text(URL) + ua_array([]) * 2, ua_array([ua_endpoint(URL, logons=(1,))]), 0))
    result = analyze_opc(save(tmp_path, *(tcp(PORT, look, device=f"10.0.1.{n}") for n in range(1, 4))), show_status=False)
    (finding,) = result.anomalies
    assert (finding.severity, finding.title, finding.src, finding.dst, finding.attack) == ("MEDIUM", "OPC UA servers identified", CLIENT, "", "T0888")
    assert {host for host, _count in finding.top_destinations} == {"10.0.1.1", "10.0.1.2", "10.0.1.3"}


@pytest.mark.parametrize("logon, count, title, grade", [
    (lambda n: ua_logon("operator", f"guess {n}"), 12, "OPC UA password guessing", "HIGH"),
    (lambda n: ua_logon("operator", bytes((n,)) * 9, "rsa-oaep"), 12, "OPC UA password refused many times", "MEDIUM"),
    (lambda n: ua_logon(f"user{n}", "summer"), 6, "OPC UA password spraying", "HIGH"),
    (lambda n: ua_logon("operator", "outdated"), 40, "OPC UA password refused", "LOW"),
])
def test_guessed_passwords(tmp_path, logon, count, title, grade):
    result = read(tmp_path, *(("ActivateSession", logon(n), b"", DENIED) for n in range(count)))
    assert told(result) == [(grade, title, CLIENT, DEVICE)]
    assert "guess 1" not in repr(result) and "summer" not in repr(result) and "outdated" not in repr(result)


def test_a_readable_password_is_among_the_credentials(tmp_path):
    path = save(tmp_path, tcp(PORT, talk(("ActivateSession", ua_logon("operator", "made-up"), ua_text(""), 0),
                                         ("ActivateSession", ua_logon("service", b"\x01\x02", "rsa-oaep"), ua_text(""), 0))))
    assert [(hit.protocol, hit.kind, hit.username, hit.secret) for hit in analyze_creds(path, show_status=False).hits] == [
        ("OPC UA", "OPC UA Password", "operator", "made-up")]


# -- the device --------------------------------------------------------------


@pytest.mark.parametrize("nodes, values", [
    (("i=2263", "i=2261", "i=2264"), ("Acme", "Line Server", "4.2")),
    (("i=2260",), (("build",),)), (("i=2256",), (("status",),)),
])
def test_the_servers_software(tmp_path, nodes, values):
    build = ua_text("urn:acme") + ua_text("Acme") + ua_text("Line Server") + ua_text("4.2") + ua_text("17") + bytes(8)
    whole = {("build",): structure(340, build), ("status",): structure(864, bytes(20) + build + bytes(5))}
    answer = ua_array(b"\x01" + (b"\x16" + whole[value] if value in whole else ua_value(value)) for value in values) + ua_array([])
    result = read(tmp_path, ("Read", ua_read(*nodes), answer, 0))
    assert [(row.src, row.detail.replace(",", "")) for row in result.artifacts if row.kind == "device"] == [(DEVICE, "Acme Line Server 4.2")]


# -- on the wire -------------------------------------------------------------


@pytest.mark.parametrize("policy, mode, signature", [("None", 1, 0), ("Basic256", 2, 20), ("Basic256Sha256", 2, 32)])
def test_a_message_in_chunks(tmp_path, policy, mode, signature):
    whole = ua_request("Write", ua_write(*((f"ns=2;s=Tag{n}", n) for n in range(40))))
    parts = [whole[at:at + 300] for at in range(0, len(whole), 300)]
    said = ua_open(policy, mode) + [("c", ua_message(5, part + b"S" * signature, b"F" if part is parts[-1] else b"C")) for part in parts]
    result = analyze_opc(save(tmp_path, tcp(PORT, said + [ua_say("Write", ua_results(*[0] * 40), 5)])), show_status=False)
    ((action, detail, outcome),) = done(result)
    assert (action, outcome) == ("Values written", "40 accepted") and detail.startswith("ns=2;s=Tag0: 0, ns=2;s=Tag1: 1") and detail.endswith("+37")
    assert result.actions[0].packet == 8 and result.commands["Message part"] == len(parts) - 1
    assert not [row for row in result.anomalies if row.title.startswith("Malformed")]


def test_a_message_that_is_given_up(tmp_path):
    whole = ua_request("Write", ua_write((SPEED, 1.0)))
    said = ua_open() + [("c", ua_message(5, whole[:40], b"C")), ("c", ua_message(5, struct.pack("<I", TIMEOUT) + ua_text(""), b"A"))]
    result = analyze_opc(save(tmp_path, tcp(PORT, said)), show_status=False)
    assert not result.actions and "Write" not in asked(result) and result.commands["Message given up"] == 1


def test_an_error_answers_all_that_is_still_open(tmp_path):
    said = talk(("Write", ua_write((SPEED, 1.0)), None, 0), ("Read", ua_read(SPEED), None, 0)) + [("d", ua_frame(b"ERR", struct.pack("<I", 0x80020000) + ua_text("")))]
    result = analyze_opc(save(tmp_path, tcp(PORT, said)), show_status=False)
    assert done(result) == [("Values written", f"{SPEED}: 1", "refused (internal error)")]
    assert asked(result)["Read"] == ("read", 1, 1, 0)


def test_a_server_that_opens_the_connection_itself(tmp_path):
    """Behind a firewall the server calls its client, and says so first."""
    said = [("c", ua_frame(b"RHE", ua_text("urn:Line 4") + ua_text(URL)))]
    said += [("d" if side == "c" else "c", raw) for side, raw in talk(*OPENED, ("Write", ua_write((SPEED, 1.0)), ua_results(0), 0))]
    result = analyze_opc(save(tmp_path, tcp(PORT, said, client=DEVICE, device=CLIENT)), show_status=False)
    assert [(row.src, row.dst, row.outcome) for row in result.actions] == [(CLIENT, DEVICE, "accepted")]
    assert told(result) == [("MEDIUM", "Values written over OPC UA", CLIENT, DEVICE), NO_SECURITY]


def test_a_request_that_breaks_off_inside(tmp_path):
    whole = ua_call((PUMP, START, 5))
    result = read(tmp_path, ("Call", whole[:-2], None, 0))
    assert told(result) == [("LOW", "Malformed OPC UA messages", CLIENT, DEVICE)]
    assert result.anomalies[0].description == "1 message whose content breaks off: Call"


def test_an_answer_without_its_request_is_no_request(tmp_path):
    result = analyze_opc(save(tmp_path, tcp(PORT, [ua_say("Write", ua_results(0), 5)])), show_status=False)
    assert not asked(result) and result.commands == {"Write (answer)": 1}


def test_long_messages_prove_the_protocol_on_another_port(tmp_path):
    """TCP cuts them into full segments, of which only the first begins one."""
    clear_detections()
    certificates = ua_array([ua_endpoint(URL, logons=(1,), name="Line 4 " + "x" * 2_000)] * 3)
    whole = ua_message(2, ua_answer("GetEndpoints", certificates))
    packets = tcp(12_001, ua_open() + [ua_ask("GetEndpoints", ua_text(URL) + ua_array([]) * 2, 2)] + [("d", whole[at:at + 1_400]) for at in range(0, len(whole), 1_400)])
    for packet in packets:
        if packet["TCP"].dport == 40_000 and len(packet["TCP"].payload) == 1_400:
            packet["TCP"].flags = "A"  # only the last segment of a message says that nothing follows
    path = save(tmp_path, packets)
    try:
        assert [(found.step, found.port, found.hits, found.total) for found in auto_decode(path)] == [("opc", 12_001, 6, 6)]
        result = analyze_opc(path, show_status=False)
        assert [row.url for row in result.endpoints] == [URL]
        assert ("MEDIUM", "OPC UA on an unusual port", CLIENT, DEVICE) in told(result)
    finally:
        clear()
        clear_detections()


def test_a_list_of_servers(tmp_path):
    result = read(tmp_path, *OPENED, ("FindServers", ua_text(URL) + ua_array([]) * 2, ua_array([ua_application("Line 4"), ua_application("Line 5")]), 0))
    assert [row.detail for row in result.artifacts if row.kind == "server"] == ["Line 4, urn:Line 4", "Line 5, urn:Line 5"]


def test_two_clients_are_told_apart(tmp_path):
    result = analyze_opc(save(tmp_path, tcp(PORT, talk(*OPENED)), tcp(PORT, talk(("Write", ua_write((SPEED, 2.0)), ua_results(0), 0)), client=OTHER)), show_status=False)
    assert told(result) == [("MEDIUM", "Values written over OPC UA", OTHER, DEVICE), NO_SECURITY]
