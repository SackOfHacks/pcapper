"""--dns: what is asked and answered, and what malware and attackers do with it:
data in names and records, made-up domains, fast flux, names that lead into
Tor, lookups past the resolver, forged answers, zones handed out."""

from __future__ import annotations

import base64

import pytest
from scapy.all import rdpcap

import dns_talk as wire
from dns_talk import AAAA, ANY, AXFR, CLIENT, CNAME, HTTPS, OTHER, PTR, PUBLIC, RESOLVER, SIG, SOA, TXT, A, Talk, message
from pcapper import dns, dns_wire
from pcapper.dns import analyze_dns
from pcapper.reporting import render_dns_summary
from pcapper.rollup import merge_generic_rollup_summaries

MADE_UP = ["smavkhjupetsaymaqd.com", "lttulzaiaoctpa7.com", "ztqnmsruernxksa0l.com", "pjhsifwomccopmgaw.com", "vrndmdrdrjoff.com", "wdmrbcepuquiclvc.com"]
SCRIPT = b"$_ns = 'ns.example.org.'\r\nforeach ($i in 1..9) { Start-Sleep 5; $r = Get-Random; Write-Output $r }\r\n" * 12


def _titles(summary, *, all_of_them: bool = False):
    return [(item["severity"], item["summary"], item["src"], item["dst"]) for item in summary.detections if all_of_them or not item.get("from")]


def _found(tmp_path, talk: Talk, name: str = "dns.pcap"):
    return analyze_dns(talk.save(tmp_path, name), show_status=False)


# ---- the messages


def test_a_message_is_read_with_its_values() -> None:
    told = dns_wire.read(message(7, [("www.Example.org", A)], [
        ("www.example.org", CNAME, "edge.example.net"), ("edge.example.net", A, PUBLIC, 60), ("example.org", wire.MX, b"\0\x0a" + wire.name_bytes("mail.example.org")),
        ("example.org", TXT, b"v=spf1 -all"), ("example.org", HTTPS, b"\0\1\0\0\1\0\6\2h3\2h2"), ("example.org", 4711, b"abc"),
    ], reply=True, result=3, more=[("", 41, b"", 0x01000000)]))
    assert (told.answers, told.number, told.questions, told.whole) == (True, 7, (("www.example.org", A),), True)
    assert [record.value for record in told.records] == ["edge.example.net", PUBLIC, "10 mail.example.org", "v=spf1 -all", ". alpn=h3,h2", "", ""]
    assert told.records[1].ttl == 60 and told.result == 0x13  # the upper bits of the result stand in the OPT record
    assert dns_wire.type_name(HTTPS) == "HTTPS" and dns_wire.type_name(4711) == "TYPE4711" and dns_wire.result_name(5) == "REFUSED"


def test_a_message_cut_short_and_bytes_that_are_none() -> None:
    whole = message(7, [("www.example.org", A)], [("www.example.org", A, PUBLIC)], reply=True)
    cut = dns_wire.read(whole[:-3])
    assert cut.questions == (("www.example.org", A),) and not cut.whole
    assert dns_wire.read(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n") is None
    loop = message(1, [], [], reply=True)[:6] + b"\0\1\0\0\0\0" + b"\xc0\x0c\0\1\0\1\0\0\0\0\0\4aaaa"
    assert dns_wire.read(loop) is None  # a name that points at itself


# ---- who asked what, and what came back


def test_queries_are_counted_not_their_replies(tmp_path) -> None:
    talk = Talk().lookup("www.example.org", [PUBLIC]).lookup("WWW.example.org", [PUBLIC]).lookup("mail.example.org", [PUBLIC])
    talk.lookup("nothing.example.org", result=3).lookup("closed.example.org", result=5, client=OTHER).lookup("lost.example.net", lost=True)
    summary = _found(tmp_path, talk)
    assert (summary.message_count, summary.query_count, summary.response_count) == (11, 6, 5)
    assert (summary.lookup_count, summary.unanswered_count) == (6, 1)
    assert summary.qname_counts["www.example.org"] == 2 and summary.answers_by_qname["www.example.org"] == {PUBLIC}
    server, = summary.servers
    assert (server.address, server.query_count, server.answered_count, server.missing_count, server.refused_count) == (RESOLVER, 6, 5, 1, 1)
    assert server.waits["p50"] == pytest.approx(100.0) and dict(server.clients) == {CLIENT: 5, OTHER: 1}
    assert [(row.domain, row.query_count, len(row.names), row.missing_count) for row in summary.domains] == [("example.org", 5, 4, 1), ("example.net", 1, 1, 0)]
    assert not _titles(summary)
    text = render_dns_summary(summary)
    assert "2 clients -> 1 name server · 6 lookups of 5 names · 1 for names that don't exist · 1 refused or failed" in text


def test_a_query_sent_again_is_answered_once(tmp_path) -> None:
    question = message(9, [("www.example.org", A)])
    talk = Talk().udp(CLIENT, RESOLVER, 5000, 53, question).udp(CLIENT, RESOLVER, 5000, 53, question)
    talk.udp(RESOLVER, CLIENT, 53, 5000, message(9, [("www.example.org", A)], [("www.example.org", A, PUBLIC)], reply=True))
    summary = _found(tmp_path, talk)
    assert (summary.lookup_count, summary.unanswered_count) == (2, 0)


def test_who_answers_over_mdns_and_llmnr(tmp_path) -> None:
    group = "224.0.0.251"
    talk = Talk().udp(CLIENT, group, 5353, 5353, message(0, [("printer.local", A), ("_ipp._tcp.local", PTR)]))
    talk.udp(OTHER, group, 5353, 5353, message(0, [], [("printer.local", A, OTHER)], reply=True))
    talk.udp(OTHER, group, 5353, 5353, message(0, [("other.local", ANY)], authority=[("other.local", A, OTHER)]))  # it claims its name
    talk.udp(OTHER, group, 5353, 5353, message(0, [], [("other.local", A, OTHER)], reply=True))
    talk.udp(CLIENT, "224.0.0.252", 5001, 5355, message(4, [("filesrv", A)])).udp(OTHER, CLIENT, 5355, 5001, message(4, [("filesrv", A)], [("filesrv", A, OTHER)], reply=True))
    summary = _found(tmp_path, talk)
    assert {row.name: dict(row.responders) for row in summary.local_names} == {
        "printer.local": {OTHER: 1}, "_ipp._tcp.local": {}, "other.local": {}, "filesrv": {OTHER: 1}}
    assert dict(summary.protocol_counts) == {"mDNS": 4, "LLMNR": 2} and not _titles(summary)


# ---- data in names and records


def test_a_script_in_numbered_txt_records_is_put_together(tmp_path) -> None:
    text, talk = base64.b64encode(SCRIPT), Talk()
    for number, at in enumerate(range(0, len(text), 200)):
        talk.lookup(f"l.{number}.ns.example.org", [b"@" + text[at : at + 200] + b"@"], kind=TXT)
    summary = _found(tmp_path, talk)
    assert _titles(summary) == [("high", "Data tunnelled through DNS", CLIENT, RESOLVER)]
    item, = summary.detections
    assert item["attack"] == "T1071.004" and "a PowerShell script in Base64" in item["details"] and "under example.org" in item["details"]
    assert f"{len(SCRIPT):,} bytes put together" in item["evidence"][1]


def test_script_code_in_a_txt_record(tmp_path) -> None:
    summary = _found(tmp_path, Talk().lookup("l.example.org", [SCRIPT[:200]], kind=TXT).lookup("example.org", [b"v=spf1 include:_spf.example.net -all"], kind=TXT))
    assert _titles(summary) == [("high", "Script code in a TXT record", CLIENT, RESOLVER)]


def _coded(number: int) -> str:
    return base64.b32encode(bytes((number * 37 + at * 91) % 256 for at in range(30))).decode().lower().strip("=")


def test_data_in_the_names_themselves(tmp_path) -> None:
    talk = Talk()
    for number in range(14):
        talk.lookup(f"{_coded(number)}.t.example.org", result=3)
    summary = _found(tmp_path, talk)
    assert _titles(summary) == [("high", "Data tunnelled through DNS", CLIENT, RESOLVER)]
    assert "14 names under example.org asked for (A)" in summary.detections[0]["details"]


@pytest.mark.parametrize("domain", ["avqs.mcafee.com", "cloudfront.net"])
def test_what_security_products_and_networks_code_into_names(tmp_path, domain) -> None:
    talk = Talk()
    for number in range(14):
        talk.lookup(f"{_coded(number)}.{domain}", ["127.0.0.8"])
    assert not _titles(_found(tmp_path, talk))


def test_a_server_that_poses_as_a_big_domains(tmp_path) -> None:
    talk = Talk().lookup("www.example.org", [PUBLIC])
    for number in range(8):
        talk.lookup(f"{number}.6932.images.google.com", [base64.b64encode(bytes((number * 7 + at * 13) % 256 for at in range(150)))], kind=TXT, server=PUBLIC)
    assert _titles(_found(tmp_path, talk)) == [("high", "Data tunnelled through DNS", CLIENT, PUBLIC)]


# ---- domains


def test_domains_made_up_by_an_algorithm(tmp_path) -> None:
    talk = Talk().lookup("qcemzrfxxqimzkxm.com", [PUBLIC]).lookup("www.gobroadway.com", [PUBLIC]).lookup("mshome.net", result=3)
    for name in MADE_UP:
        talk.lookup(name, result=3)
    summary = _found(tmp_path, talk)
    assert _titles(summary) == [("high", "Domains made up by an algorithm", CLIENT, RESOLVER)]
    text = summary.detections[0]["details"]
    assert text.startswith(f"6 domains tried that don't exist, and qcemzrfxxqimzkxm.com ({PUBLIC}), which does")
    assert summary.detections[0]["attack"] == "T1568.002" and "mshome" not in summary.detections[0]["evidence"][0]


def test_names_of_words_that_dont_exist_are_mistakes(tmp_path) -> None:
    talk = Talk()
    for name in ("abuseat.org", "barracudacentral.org", "joshuatreeresearch.com", "dinosaurstyle.store", "sillysocklife.com", "tiffanyrosethomas.com"):
        talk.lookup(name, result=3)
    for name in MADE_UP:  # with the network's own suffix behind it: one domain
        talk.lookup(f"{name.split('.')[0]}.corp.example.org", result=3)
    assert not _titles(_found(tmp_path, talk))


def _spread(count: int) -> list[str]:
    return [f"{31 + 13 * number}.{40 + number}.7.{number + 1}" for number in range(count)]


def test_fast_flux(tmp_path) -> None:
    records = [("nitomsk.example.com", A, address, 60) for address in _spread(11)]
    summary = _found(tmp_path, Talk().lookup("nitomsk.example.com", records))
    assert _titles(summary) == [("high", "Fast flux domain looked up", CLIENT, RESOLVER)]
    assert "nitomsk.example.com leads to 11 addresses in 11 networks far apart, valid for 1m" in summary.detections[0]["details"]


@pytest.mark.parametrize("name, ttl, alias", [
    ("us.pool.ntp.org", 60, ""), ("irc.example.net", 60, ""), ("www.example.com", 3600, ""), ("www.example.com", 20, "e1234.dscb.akamaiedge.net")])
def test_many_addresses_that_are_no_fast_flux(tmp_path, name, ttl, alias) -> None:
    records = ([(name, CNAME, alias, ttl)] if alias else []) + [(alias or name, A, address, ttl) for address in _spread(11)]
    assert not _titles(_found(tmp_path, Talk().lookup(name, records)))


@pytest.mark.parametrize("name, answer, title, attack, words", [
    ("kpai7ycr7jxqkilp.tor2web.org", [PUBLIC], "Tor gateway looked up", "T1090.003", f"({PUBLIC}): a website that leads to a Tor hidden service"),
    ("64rm6667itlid5rf.onion", [], "Tor hidden service looked up", "T1090.003", "it doesn't exist"),
    ("qcmbartuop.bit", [PUBLIC], "Name outside the public DNS looked up", "T1568", "only servers of Namecoin know such names"),
    ("felixbrown.no-ip.org", [PUBLIC], "Dynamic DNS name looked up", "T1568", "a provider where anybody gets a name"),
])
def test_names_that_tell_something(tmp_path, name, answer, title, attack, words) -> None:
    summary = _found(tmp_path, Talk().lookup(name, answer, result=0 if answer else 3))
    assert _titles(summary) == [("warning", title, CLIENT, RESOLVER)]
    assert summary.detections[0]["attack"] == attack and words in summary.detections[0]["details"]


def test_a_provider_of_dynamic_names_itself_is_no_finding(tmp_path) -> None:
    assert not _titles(_found(tmp_path, Talk().lookup("checkip.dyndns.org", [PUBLIC]).lookup("www.no-ip.org", [PUBLIC])))


def test_a_spambot_checks_its_own_address(tmp_path) -> None:
    talk = Talk()
    for blocklist in ("zen.spamhaus.org", "bl.spamcop.net", "cbl.abuseat.org"):
        talk.lookup(f"34.216.184.93.{blocklist}", result=3)
    summary = _found(tmp_path, talk)
    assert _titles(summary) == [("warning", "Spam blocklists asked about one address", CLIENT, RESOLVER)]
    assert f"3 lists asked whether {PUBLIC} is on them" in summary.detections[0]["details"]
    for host in range(1, 5):  # a mail server asks about everybody who sends
        for blocklist in ("zen.spamhaus.org", "bl.spamcop.net", "cbl.abuseat.org"):
            talk.lookup(f"{host}.216.184.93.{blocklist}", result=3)
    assert not _titles(_found(tmp_path, talk, "mail.pcap"))


# ---- servers


def test_lookups_past_the_networks_name_server(tmp_path) -> None:
    talk = Talk().lookup("www.example.org", [PUBLIC]).lookup("cc.example.net", ["198.18.0.1"], server="91.213.8.35")
    summary = _found(tmp_path, talk)
    assert _titles(summary) == [("warning", "Lookups sent past the network's name server", CLIENT, "91.213.8.35")]
    assert f"91.213.8.35 asked for cc.example.net, though {RESOLVER} is the host's name server" in summary.detections[0]["details"]


def test_a_resolver_on_the_internet_is_no_finding(tmp_path) -> None:
    only = Talk().lookup("www.example.org", [PUBLIC], server="205.152.37.23")  # the provider's, and no other
    google = Talk().lookup("www.example.org", [PUBLIC]).lookup("www.example.net", [PUBLIC], server="8.8.8.8")
    assert not _titles(_found(tmp_path, only, "only.pcap")) and not _titles(_found(tmp_path, google, "google.pcap"))
    assert "Google" in render_dns_summary(_found(tmp_path, google, "google.pcap"))


def _transfer(answers: list, result: int = 0, client: str = CLIENT) -> Talk:
    ask = message(5, [("corp.example", AXFR)])
    talk = Talk().tcp(client, RESOLVER, 41000, 53, len(ask).to_bytes(2, "big") + ask, 100)
    said = b""
    for records in answers:
        told = message(5, [("corp.example", AXFR)], records, reply=True, result=result)
        said += len(told).to_bytes(2, "big") + told
    return talk.tcp(RESOLVER, client, 53, 41000, said, 900, cut=300)


@pytest.mark.parametrize("answers, result, client, expected", [
    ([[("corp.example", SOA, "ns.corp.example"), *((f"pc{n}.corp.example", A, f"10.1.0.{n}") for n in range(40))],
      [("corp.example", SOA, "ns.corp.example")]], 0, CLIENT, ("warning", "Zone transferred", "42 records")),
    ([[("corp.example", SOA, "ns.corp.example")]], 0, PUBLIC, ("high", "Zone transferred", "not to its end")),
    ([[]], 5, CLIENT, ("low", "Zone transfer refused", "REFUSED")),
    ([], 0, CLIENT, ("low", "Zone transfer asked for", "no answer captured")),
])
def test_a_zone_transfer_with_its_outcome(tmp_path, answers, result, client, expected) -> None:
    summary = _found(tmp_path, _transfer(answers, result, client))
    severity, title, words = expected
    assert _titles(summary) == [(severity, title, client, RESOLVER)] and words in summary.detections[0]["details"]
    assert summary.zones[0].zone == "corp.example"


def test_a_name_server_that_keeps_a_copy(tmp_path) -> None:
    talk = _transfer([[("corp.example", SOA, "ns.corp.example"), ("corp.example", SOA, "ns.corp.example")]])
    assert not _titles(_found(tmp_path, talk.lookup("www.example.org", [PUBLIC], client=OTHER, server=CLIENT)))


def test_a_dynamic_update_is_listed_with_its_outcome(tmp_path) -> None:
    change = [("pc7.corp.example", A, CLIENT)]
    talk = Talk().udp(CLIENT, RESOLVER, 5000, 53, message(3, [("corp.example", SOA)], operation=5, authority=change))
    talk.udp(RESOLVER, CLIENT, 53, 5000, message(3, [("corp.example", SOA)], operation=5, reply=True, result=5))
    summary = _found(tmp_path, talk)
    work, = summary.zones
    assert (work.what, work.outcome) == (f"pc7.corp.example set to {CLIENT}", "refused (REFUSED)") and not summary.detections and not summary.lookup_count


# ---- attacks on the lookups themselves


def _two_answers(first: list, second: list, name: str = "www.example.org") -> Talk:
    talk = Talk().udp(CLIENT, RESOLVER, 5000, 53, message(8, [(name, A)]))
    for values in (first, second):
        talk.udp(RESOLVER, CLIENT, 53, 5000, message(8, [(name, A)], [(name, A, value) for value in values], reply=True))
    return talk


def test_two_different_answers_to_one_lookup(tmp_path) -> None:
    summary = _found(tmp_path, _two_answers(["10.0.0.66"], [PUBLIC]))
    assert _titles(summary) == [("high", "Two different answers to one lookup", RESOLVER, CLIENT)]
    assert "10.0.0.66 by the first and 93.184.216.34 by the second answer" in summary.detections[0]["details"]
    assert not _titles(_found(tmp_path, _two_answers([PUBLIC], [PUBLIC]), "same.pcap"))
    assert not _titles(_found(tmp_path, _two_answers(["142.250.1.1"], ["172.217.5.5"], "ajax.googleapis.com"), "cdn.pcap"))


def _llmnr(answers: dict[str, str]) -> Talk:
    talk = Talk()
    for number, (name, responder) in enumerate(answers.items()):
        talk.udp(CLIENT, "224.0.0.252", 51000 + number, 5355, message(number, [(name, A)]))
        if responder:
            talk.udp(responder, CLIENT, 5355, 51000 + number, message(number, [(name, A)], [(name, A, responder)], reply=True))
    return talk


def test_a_host_that_poses_as_any_name(tmp_path) -> None:
    summary = _found(tmp_path, _llmnr({"fileshar": "10.0.0.66", "wpad": "10.0.0.66", "printsrv01": "10.0.0.66"}))
    assert _titles(summary) == [("high", "Host poses as any name over LLMNR", "10.0.0.66", CLIENT)]
    assert summary.detections[0]["attack"] == "T1557.001" and "answers for wpad, fileshar, printsrv01, asked by 1 host" in summary.detections[0]["details"]
    assert not _titles(_found(tmp_path, _llmnr({"filesrv": OTHER, "wpad": "", "nas": "10.0.0.7"}), "own.pcap"))


def test_sigred(tmp_path) -> None:
    question = [("9.example.org", SIG)]
    told = message(2, question, [("9.example.org", SIG, b"\0" * 65_400)], reply=True)
    ask = message(2, question)
    talk = Talk().tcp(CLIENT, PUBLIC, 41000, 53, len(ask).to_bytes(2, "big") + ask, 100)
    summary = _found(tmp_path, talk.tcp(PUBLIC, CLIENT, 53, 41000, len(told).to_bytes(2, "big") + told, 900))
    assert _titles(summary) == [("high", "SIGRed exploit sent to a DNS server", PUBLIC, CLIENT)]


def test_something_other_than_dns_on_port_53(tmp_path) -> None:
    talk = Talk().tcp(CLIENT, PUBLIC, 41000, 53, bytes.fromhex("0e003b74b9e9000000008100000000"), 100)
    talk.tcp(PUBLIC, CLIENT, 53, 41000, bytes.fromhex("2e0000003b74b9e900000000000000000000000001"), 900)
    talk.udp(CLIENT, "91.213.8.35", 41001, 53, bytes.fromhex("c6d065558e9c9e98486a5c362c717a62cf274175"))
    summary = _found(tmp_path, talk)
    assert _titles(summary) == [("warning", "Something other than DNS on port 53", CLIENT, PUBLIC),
                                ("low", "Something other than DNS on port 53", CLIENT, "91.213.8.35")]
    assert "15 B out, 21 B in" in summary.detections[0]["details"] and summary.detections[0]["attack"] == "T1571"


def test_a_scan_from_port_53_is_no_dns(tmp_path) -> None:
    summary = _found(tmp_path, Talk().udp("10.0.0.66", OTHER, 53, 123, bytes.fromhex("e30004fa00010000000100000000000000000000")))
    assert not summary.message_count and not summary.detections


# ---- the whole


def test_schedules_are_the_beacon_analysiss(tmp_path) -> None:
    talk = Talk()
    for number in range(10):
        talk.lookup("gone.example.net", result=3)
        for pkt in talk.packets[-2:]:
            pkt.time = wire.T0 + 45 * number
    summary = _found(tmp_path, talk)
    assert not _titles(summary) and [item["from"] for item in summary.detections] == ["Beacon"]


def test_a_limit_that_was_reached_is_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(dns, "MAX_NAMES", 3)
    talk = Talk()
    for number in range(6):
        talk.lookup(f"www.example{number}.org", [PUBLIC])
    summary = _found(tmp_path, talk)
    assert summary.lookup_count == 6 and len(summary.qname_counts) == 3
    assert any("PCAPPER_MAX_DNS_UNIQUE" in error for error in summary.errors)


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    path = _transfer([[("corp.example", SOA, "ns.corp.example"), ("pc1.corp.example", AAAA, "2001:db8::1")]]).lookup("www.example.org", [PUBLIC]).save(tmp_path)
    assert analyze_dns(path, show_status=False, packets=list(rdpcap(str(path)))) == analyze_dns(path, show_status=False)


def test_several_captures_as_one(tmp_path) -> None:
    one = _found(tmp_path, Talk().lookup("www.example.org", [PUBLIC]).lookup("felixbrown.no-ip.org", [PUBLIC]), "one.pcap")
    two = _found(tmp_path, Talk().lookup("www.example.org", [PUBLIC]).lookup("gone.example.org", result=3, client=OTHER), "two.pcap")
    both = merge_generic_rollup_summaries([one, two])
    assert (both.lookup_count, both.qname_counts["www.example.org"]) == (4, 2)
    server, = both.servers
    assert (server.query_count, server.missing_count, len(server.clients)) == (4, 1, 2)
    assert "DNS · all captures (2)" in render_dns_summary(both) and "Dynamic DNS name looked up" in render_dns_summary(both)


def test_a_capture_without_dns(tmp_path) -> None:
    summary = _found(tmp_path, Talk().udp(CLIENT, OTHER, 5000, 6000, b"hello"))
    assert not summary.detections and "no DNS traffic" in render_dns_summary(summary)
