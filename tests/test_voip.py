"""--voip: calls over IP with their outcome, the phones, the sound, and what the
messages prove against somebody.

``voip.pcap`` holds a whole SIP call: registration, logon, INVITE with an SRTP
key in its SDP, G.711 sound, telephone events, RTCP, BYE, and a phone that
fetches its settings. ``voip_multiproto.pcap`` holds Skinny, MGCP, IAX2 and
H.323. In ``voip_attack.pcap`` SIPVicious guesses extensions and a password."""

from __future__ import annotations

import wave
from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, T0, save, tcp, udp

import pcapper.voip as voip
from pcapper.headed_messages import read_message
from pcapper.reporting import render_voip_summary
from pcapper.voip import _SIP_RE, analyze_voip, auth_parameters, hashcat_sip_digest, parse_sdp, party
from pcapper.voip_media import (
    ALAW_TABLE,
    ULAW_TABLE,
    RtpState,
    decode_dtmf_event,
    decode_g711,
    is_rtcp,
    is_rtp_candidate,
    is_stun,
    parse_rtcp,
    parse_rtp,
    parse_stun,
    update_rtp_state,
)
from pcapper.voip_signaling import (
    classify_provisioning,
    looks_like_sccp,
    parse_iax2,
    parse_mgcp,
    parse_q931,
    parse_ras,
    parse_sccp,
    parse_tftp_request,
)

STRANGER = "45.77.1.2"  # outside
_NUMBER = 'nonce="{}", realm="pbx"'


def sip(line: str, *more: str, call: str = "a", turn: str = "1 REGISTER", user: str = "1001", to: str = "", body: str = "") -> bytes:
    """A SIP message; ``to`` is whom it is about, else ``user`` himself."""
    head = [line, f"Call-ID: {call}", f"CSeq: {turn}", f"From: <sip:{user}@pbx.example>;tag=1", f"To: <sip:{to or user}@pbx.example>", *more,
            f"Content-Length: {len(body)}"]
    return "\r\n".join([*head, "", body]).encode()


def ask(method: str, *more: str, number: int = 1, **about: str) -> tuple[str, bytes]:
    return "c", sip(f"{method} sip:{about.get('to') or about.get('user', '1001')}@pbx.example SIP/2.0", *more, turn=f"{number} {method}", **about)


def say(code: int, method: str, *more: str, number: int = 1, **about: str) -> tuple[str, bytes]:
    return "d", sip(f"SIP/2.0 {code} So", *more, turn=f"{number} {method}", **about)


def logon(user: str = "1001", nonce: str = "n1") -> str:
    return f'Authorization: Digest username="{user}", {_NUMBER.format(nonce)}, uri="sip:pbx.example", response="{"0" * 32}"'


def challenge(nonce: str = "n1") -> str:
    return f"WWW-Authenticate: Digest {_NUMBER.format(nonce)}"


def register(user: str = "1001", code: int = 200, *, call: str = "a", nonce: str = "n1") -> list[tuple[str, bytes]]:
    """A registration that is asked for a logon, and what becomes of it."""
    about = {"call": call, "user": user}
    return [ask("REGISTER", **about), say(401, "REGISTER", challenge(nonce), **about), ask("REGISTER", logon(user, nonce), number=2, **about),
            say(code, "REGISTER", *([challenge(nonce)] if code == 401 else []), number=2, **about)]


def sdp(address: str, port: int, *lines: str, kinds: str = "0 101") -> str:
    return "\r\n".join(["v=0", "o=- 1 1 IN IP4 x", "s=-", f"c=IN IP4 {address}", "t=0 0", f"m=audio {port} RTP/AVP {kinds}", *lines, ""])


def rtp(number: int, *, kind: int = 0, stamp: int = -1, body: bytes = b"\xff" * 160, source: int = 7) -> bytes:
    return bytes([0x80, kind]) + (number & 0xFFFF).to_bytes(2, "big") + (number * 160 if stamp < 0 else stamp).to_bytes(4,
        "big") + source.to_bytes(4, "big") + body


def run(folder: Path, *talks: list, **options: object) -> voip.VoipSummary:
    return analyze_voip(save(folder, *talks), show_status=False, **options)  # type: ignore[arg-type]


def every(seconds: float, packets: list) -> list:
    """The same packets with another distance in time."""
    for index, packet in enumerate(packets):
        packet.time = T0 + index * seconds
    return packets


def told(summary: voip.VoipSummary) -> list[tuple]:
    return [(item["severity"], item["summary"], item["src"], item["dst"], item.get("attack", "")) for item in summary.detections]


# --- the parsers ----------------------------------------------------------------


class TestSip:
    @pytest.mark.parametrize("text, known", [
        (b"INVITE sip:a@b SIP/2.0\r\n", True), (b"SIP/2.0 200 OK\r\n", True), (b"NOTIFY sip:a SIP/2.0\n", True), (b"GET / HTTP/1.1\r\n", False),
        (b"INVITE sip:a@b HTTP/1.1\r\n", False), (b"SIP/2.0 2x\r\n", False), (b"", False), (b"\x00\x01", False),
    ])
    def test_a_message_is_known_by_its_first_line(self, text: bytes, known: bool) -> None:
        assert bool(_SIP_RE.match(text)) is known

    def test_party(self) -> None:
        assert party("<sip:1001@pbx.example.com>;tag=x") == ("1001", "pbx.example.com")
        assert party("sips:alice@example.org;transport=tls")[0] == "alice"
        assert party('"Bob" <sip:bob:made-up@10.0.0.1:5070>') == ("bob", "10.0.0.1")
        assert party("sip:[fd00::9]:5060") == ("", "[fd00::9]") and party("tel:+4930123") == ("+4930123", "") and party("garbage") == ("", "")

    def test_auth_parameters(self) -> None:
        params = auth_parameters('Digest username="1001", realm="as=te,risk", nonce=abc, qop=auth, nc=00000001')
        assert params == {"username": "1001", "realm": "as=te,risk", "nonce": "abc", "qop": "auth", "nc": "00000001"}

    def test_hashcat_line(self) -> None:
        params = {"username": "1001", "realm": "asterisk", "nonce": "abc", "uri": "sip:pbx.example.com", "response": "deadbeef", "algorithm": "MD5",
                  "cnonce": "xyz", "nc": "00000001", "qop": "auth"}
        line = hashcat_sip_digest(params, "REGISTER", "10.0.0.1", "10.0.0.2")
        assert line == "$sip$*10.0.0.2*10.0.0.1*1001*asterisk*REGISTER*sip*pbx.example.com**abc*xyz*00000001*auth*MD5*deadbeef"

    def test_short_names_of_headers(self, tmp_path: Path) -> None:
        text = b"INVITE sip:2000@pbx SIP/2.0\r\ni: abc@phone\r\nf: <sip:1001@pbx>;tag=x\r\nt: <sip:2000@pbx>\r\nCSeq: 1 INVITE\r\nc: application/sdp\r\n\r\n"
        assert read_message(text).get("call-id", "i") == "abc@phone"
        summary = run(tmp_path, udp(5060, [("c", text + sdp("10.0.0.5", 4000).encode())]))
        assert [(call.call_id, call.from_user, call.to_user) for call in summary.calls] == [("abc@phone", "1001", "2000")]
        assert [(media.address, media.port) for media in summary.media] == [("10.0.0.5", 4000)]


class TestSdp:
    SDP = (
        "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n"
        "m=audio 40000 RTP/SAVP 0 8 101\r\n"
        "a=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
        "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:Zm9vYmFyYmF6cXV4\r\n"
        "a=sendonly\r\n"
    )

    def test_media_line(self) -> None:
        media = parse_sdp(self.SDP, "call-1", "10.0.0.1")
        assert len(media) == 1
        entry = media[0]
        assert (entry.media_type, entry.port, entry.address) == ("audio", 40000, "10.0.0.1")
        assert entry.transport == "RTP/SAVP"
        assert entry.direction == "sendonly"
        assert "telephone-event/8000" in entry.codecs

    def test_cleartext_srtp_key_is_captured(self) -> None:
        entry = parse_sdp(self.SDP, "call-1", "10.0.0.1")[0]
        assert entry.crypto_suites == ("AES_CM_128_HMAC_SHA1_80",)
        assert entry.cleartext_keys == ("Zm9vYmFyYmF6cXV4",)

    def test_session_level_connection_is_inherited(self) -> None:
        sdp = "v=0\r\nc=IN IP4 192.0.2.9\r\nm=audio 5000 RTP/AVP 0\r\n"
        assert parse_sdp(sdp, "c", "x")[0].address == "192.0.2.9"

    def test_empty_body(self) -> None:
        assert parse_sdp("", "c", "x") == []


class TestG711:
    def test_tables_cover_every_byte(self) -> None:
        assert len(ULAW_TABLE) == 256
        assert len(ALAW_TABLE) == 256

    def test_mu_law_silence_and_extremes(self) -> None:
        # 0xFF is mu-law silence; 0x00 is the largest negative excursion.
        assert ULAW_TABLE[0xFF] == 0
        assert ULAW_TABLE[0x00] == -32124
        assert ULAW_TABLE[0x80] == 32124

    def test_decode_produces_two_bytes_per_sample(self) -> None:
        assert len(decode_g711(b"\xff" * 160, 0)) == 320
        assert len(decode_g711(b"\xd5" * 160, 8)) == 320

    def test_unsupported_codec_decodes_to_nothing(self) -> None:
        # G.729 needs a real codec; returning noise would be worse than nothing.
        assert decode_g711(b"\x01" * 20, 18) == b""


class TestRtp:
    HEADER = bytes([0x80, 0x00]) + (7).to_bytes(2, "big") + (160).to_bytes(4, "big")
    PACKET = HEADER + (0xDEADBEEF).to_bytes(4, "big") + b"\xff" * 160

    def test_valid_packet_is_a_candidate(self) -> None:
        assert is_rtp_candidate(self.PACKET, 40000, 40002)

    def test_parsed_fields(self) -> None:
        parsed = parse_rtp(self.PACKET)
        assert parsed is not None
        assert parsed["sequence"] == 7
        assert parsed["ssrc"] == 0xDEADBEEF
        assert len(parsed["payload"]) == 160

    @pytest.mark.parametrize("sport,dport", [(53, 40000), (40000, 123), (5353, 40000)])
    def test_well_known_service_ports_are_never_rtp(self, sport, dport) -> None:
        assert not is_rtp_candidate(self.PACKET, sport, dport)

    def test_stun_on_a_media_port_is_not_rtp(self) -> None:
        stun = bytes([0x00, 0x01, 0x00, 0x00]) + b"\x21\x12\xa4\x42" + b"\x00" * 12
        assert not is_rtp_candidate(stun, 40000, 40002)

    def test_version_1_is_rejected(self) -> None:
        assert not is_rtp_candidate(b"\x40" + self.PACKET[1:], 40000, 40002)

    def test_rtcp_shadow_payload_types_are_rejected(self) -> None:
        # 72-76 are reserved so RTCP is never read as RTP.
        assert not is_rtp_candidate(bytes([0x80, 72]) + self.PACKET[2:], 40000, 40002)

    def test_csrc_list_is_skipped(self) -> None:
        packet = bytes([0x81, 0x00]) + self.PACKET[2:12] + b"\xaa\xbb\xcc\xdd" + b"\x11" * 20
        parsed = parse_rtp(packet)
        assert parsed is not None
        assert parsed["csrc_count"] == 1
        assert len(parsed["payload"]) == 20

    @staticmethod
    def _count(*numbers: int) -> tuple[int, int, int]:
        state = RtpState("10.0.0.1", 40000, "10.0.0.2", 40002, 1, 0)
        for number in numbers:
            update_rtp_state(state, {"sequence": number & 0xFFFF, "timestamp": 0, "payload_type": 0, "payload": b""}, None)
        assert len(state.seen_seqs) == 8192
        return state.lost, state.duplicates, state.restarts

    def test_lost_repeated_and_late_packets(self) -> None:
        assert self._count(*range(65_530, 65_545)) == (0, 0, 0)
        assert self._count(65_535, 65_535, 65_536) == (0, 1, 0)
        assert self._count(65_534, 65_536, 65_535, 65_537) == (0, 0, 0)  # one that is late across the end of the numbers
        assert self._count(1, 2, 5, 6, 6) == (2, 1, 0)
        assert self._count(*range(200_000)) == (0, 0, 0)  # around three times

    def test_a_stream_that_counts_anew_has_lost_nothing(self) -> None:
        assert self._count(*range(100, 110), *range(40_000, 40_010)) == (0, 0, 1)
        assert self._count(5, 40_000, 6, 7) == (0, 0, 2)


class TestDtmf:
    def test_decodes_a_digit(self) -> None:
        assert decode_dtmf_event(bytes([7, 0x0A, 0x01, 0x40])) == ("7", 320, False)

    def test_end_flag(self) -> None:
        assert decode_dtmf_event(bytes([1, 0x8A, 0x00, 0x10]))[2] is True

    @pytest.mark.parametrize("code,digit", [(0, "0"), (9, "9"), (10, "*"), (11, "#"), (12, "A")])
    def test_full_keypad(self, code, digit) -> None:
        assert decode_dtmf_event(bytes([code, 0, 0, 0]))[0] == digit

    def test_short_payload(self) -> None:
        assert decode_dtmf_event(b"\x01") is None


class TestRtcp:
    SDES = (
        b"\x81\xca\x00\x05"
        + (0x11223344).to_bytes(4, "big")
        + bytes([1, 11])
        + b"alice@host1"
        # NUL terminator plus padding to the 24 bytes the header declares
        # ((length + 1) * 4 with length = 5).
        + b"\x00\x00\x00"
    )

    def test_recognised(self) -> None:
        assert is_rtcp(self.SDES)

    def test_cname_is_recovered(self) -> None:
        """The CNAME survives SSRC changes, so it is the one durable
        attribution handle the media plane offers."""
        parsed = parse_rtcp(self.SDES)
        assert ("CNAME", "alice@host1") in parsed["sdes"]

    def test_truncated_input_does_not_raise(self) -> None:
        assert parse_rtcp(b"\x81\xca\xff\xff")["sdes"] == []


class TestStun:
    BINDING = (
        bytes([0x01, 0x01, 0x00, 0x0C])
        + b"\x21\x12\xa4\x42"
        + b"\x00" * 12
        + bytes([0x00, 0x20, 0x00, 0x08])
        + bytes([0x00, 0x01])
        + (40000 ^ 0x2112).to_bytes(2, "big")
        + bytes([192 ^ 0x21, 0 ^ 0x12, 2 ^ 0xA4, 9 ^ 0x42])
    )

    def test_recognised(self) -> None:
        assert is_stun(self.BINDING)

    def test_xor_mapped_address_is_decoded(self) -> None:
        parsed = parse_stun(self.BINDING)
        assert parsed["method"] == "Binding"
        assert parsed["attributes"]["XOR-MAPPED-ADDRESS"] == "192.0.2.9:40000"

    def test_an_address_of_ipv6(self) -> None:
        cookie, transaction = b"\x21\x12\xa4\x42", bytes(range(12))
        hidden = bytes(a ^ b for a, b in zip(bytes.fromhex("20010db8000000000000000000000007"), cookie + transaction))
        value = b"\0\2" + (40000 ^ 0x2112).to_bytes(2, "big") + hidden
        packet = b"\1\1\0\x18" + cookie + transaction + b"\0\x20\0\x14" + value
        assert parse_stun(packet)["attributes"]["XOR-MAPPED-ADDRESS"] == "[2001:db8::7]:40000"


class TestSkinny:
    def _frame(self, message_id: int, body: bytes) -> bytes:
        return (
            (len(body) + 4).to_bytes(4, "little")
            + b"\x00\x00\x00\x00"
            + message_id.to_bytes(4, "little")
            + body
        )

    def test_little_endian_framing(self) -> None:
        """Skinny is little-endian throughout, which is the usual reason a
        hand-rolled parser reads it as garbage."""
        frame = self._frame(0x0003, (7).to_bytes(4, "little") + b"\x00" * 8)
        assert looks_like_sccp(frame)
        assert parse_sccp(frame)[0]["name"] == "KeypadButton"

    def test_keypad_digit(self) -> None:
        frame = self._frame(0x0003, (11).to_bytes(4, "little") + b"\x00" * 8)
        assert parse_sccp(frame)[0]["digit"] == "#"

    def test_device_registration(self) -> None:
        body = b"SEP001122334455".ljust(16, b"\x00") + b"\x00" * 8
        assert parse_sccp(self._frame(0x0001, body))[0]["device"] == "SEP001122334455"

    def test_multiple_messages_in_one_segment(self) -> None:
        frame = self._frame(0x0003, (1).to_bytes(4, "little") + b"\x00" * 8)
        assert len(parse_sccp(frame * 3)) == 3

    def test_garbage_is_rejected(self) -> None:
        assert not looks_like_sccp(b"\xff" * 32)


class TestMgcp:
    def test_notify_carries_dialled_digits(self) -> None:
        """NTFY ObservedEvents is where a media gateway reports the digits the
        caller pressed."""
        parsed = parse_mgcp(
            "NTFY 1201 aaln/1@gw.example.com MGCP 1.0\r\nO: D/5,D/1,D/9\r\n"
        )
        assert parsed is not None
        assert parsed["verb"] == "NTFY"
        assert parsed["digits"] == "519"
        assert parsed["endpoint"] == "aaln/1@gw.example.com"

    def test_response(self) -> None:
        parsed = parse_mgcp("200 1201 OK\r\n")
        assert parsed is not None and parsed["code"] == 200

    def test_non_mgcp(self) -> None:
        assert parse_mgcp("hello world") is None


class TestIax2:
    @staticmethod
    def _full(subclass: int, *parts: tuple[int, bytes], source: int = 1, to: int = 2, kind: int = 6) -> bytes:
        return ((0x8000 | source).to_bytes(2, "big") + to.to_bytes(2, "big") + bytes(4) + bytes([0, 1, kind, subclass])
                + b"".join(bytes([number, len(value)]) + value for number, value in parts))

    def test_new_frame_carries_the_numbers(self) -> None:
        frame = parse_iax2(self._full(0x01, (2, b"1001"), (1, b"90210")))
        assert frame is not None and frame["name"] == "NEW" and frame["ies"] == {"CALLING_NUMBER": "1001", "CALLED_NUMBER": "90210"}

    def test_logon(self) -> None:
        """RFC 5456 8.6: 14 the ways to log on, 15 the challenge, 16 the MD5."""
        asks = parse_iax2(self._full(0x08, (6, b"trunk1"), (14, b"\x00\x02"), (15, b"483920175")))
        answers = parse_iax2(self._full(0x09, (16, b"0" * 32)))
        assert asks is not None and asks["name"] == "AUTHREQ" and asks["ies"] == {"USERNAME": "trunk1", "AUTHMETHODS": 2, "CHALLENGE": "483920175"}
        assert answers is not None and answers["name"] == "AUTHREP" and answers["ies"] == {"MD5_RESULT": "0" * 32}

    def test_other_frames(self) -> None:
        mini, answer = parse_iax2(b"\x00\x01\x00\x02" + bytes(8)), parse_iax2(self._full(0x04, kind=4))
        assert mini is not None and mini["kind"] == "mini" and answer is not None and answer["name"] == "ANSWER"
        assert parse_iax2(self._full(0x01, kind=77)) is None and parse_iax2(b"\x80\x01") is None

    def test_a_call_and_its_logon(self, tmp_path: Path) -> None:
        full = self._full
        summary = run(tmp_path, udp(4569, [
            ("c", full(0x01, (2, b"1001"), (1, b"90210"), source=5, to=0)), ("d", full(0x08, (14, b"\x00\x02"), (15, b"77"), source=9, to=5)),
            ("c", full(0x09, (16, b"0" * 32), source=5, to=9)), ("d", full(0x07, source=9, to=5)), ("d", full(0x04, source=9, to=5, kind=4)),
            ("c", b"\x00\x05" + bytes(162))], sport=4569))
        assert [(c.from_user, c.to_user, c.result, c.logon) for c in summary.calls] == [("1001", "90210", "answered", "accepted")]
        assert summary.protocols == {"IAX2": 6} and [("challenge=77" in c.crackable, c.outcome) for c in summary.credentials] == [(True, "")]


class TestH323:
    SETUP = (b"\x08\x02\x12\x34\x05" b"\x04\x03\x80\x90\xa3" b"\x28\x03Ann" b"\x6c\x06\x21\x831001" b"\x70\x0d\x80442079460000"
             b"\x7e\x00\x0c\x05\x01\x40\x02\x00B\x00o\x00b\x00\x00")

    @staticmethod
    def _tpkt(message: bytes) -> bytes:
        return b"\x03\x00" + (len(message) + 4).to_bytes(2, "big") + message

    def test_the_elements_of_a_setup(self) -> None:
        assert parse_q931(self._tpkt(self.SETUP)) == {"message": "SETUP", "calling": "1001", "called": "442079460000", "display": "Ann",
                                                      "names": ["Bob"]}
        assert parse_q931(b"\x01\x02\x03") is None and parse_q931(self._tpkt(b"\x08\x02\x12\x34\x99")) is None

    def test_a_call(self, tmp_path: Path) -> None:
        connect, over = b"\x08\x02\x92\x34\x07", b"\x08\x02\x12\x34\x5a"
        summary = run(tmp_path, tcp(1720, [("c", self._tpkt(self.SETUP)), ("d", self._tpkt(connect)), ("c", self._tpkt(over))]))
        assert [(c.protocol, c.from_user, c.to_user, c.result, c.talk_seconds)
                for c in summary.calls] == [("H.323", "1001", "442079460000", "answered", 1.0)]

    def test_registration_at_a_gatekeeper(self, tmp_path: Path) -> None:
        asks = b"\x0e\x80\x05\x1d\x06\x00\x08\x91\x4a\x00\x04"
        product = b"\x00\x00\x07Phone 3x\x03v1.0"
        named = asks + b"\x01\x40\x02\x00A\x00n\x00n" + product
        renewed = asks + b"\x01\x18\x00\x31\x00\x30\x00\x2e\x00\x30" + product  # an identifier that the gatekeeper gave it
        assert parse_ras(named) == {"message": "registrationRequest", "names": ["Ann"], "product": "Phone 3x v1.0"}
        assert parse_ras(b"\x16\x80") is None and parse_ras(b"\x16\x80", known=True)["message"] == "registrationReject"
        summary = run(tmp_path, udp(1719, [("c", renewed), ("d", b"\x16\x80"), ("c", named), ("d", b"\x12\x80")]))
        assert [(r.account, r.accepted_count, r.refused_count) for r in summary.registrations] == [("Ann", 1, 1)]
        assert summary.protocols == {"H.323": 4}


class TestPhoneSettings:
    def test_tftp_request(self) -> None:
        asked = parse_tftp_request(b"\x00\x01SEP001122334455.cnf.xml\x00octet\x00")
        assert asked is not None and (asked["opcode"], asked["filename"]) == ("RRQ", "SEP001122334455.cnf.xml")

    @pytest.mark.parametrize("name", ["SEP001122334455.cnf.xml", "001122334455.cfg", "y000000000000.cfg", "/prov/cfg001122334455.xml",
                                      "snom370-1.htm"])
    def test_known_names(self, name: str) -> None:
        assert classify_provisioning(name)

    @pytest.mark.parametrize("name", ["holiday-photo.jpg", "site.xml", "web.config", "boot.cfg", "1001.xml"])
    def test_other_names(self, name: str) -> None:
        assert classify_provisioning(name) == ""


# --- calls and registrations ------------------------------------------------------


def _call(*, answer: int = 200, over: bool = True) -> list[tuple[str, bytes]]:
    about = {"call": "c1", "to": "1002"}
    return [
        ask("INVITE", **about), say(407, "INVITE", challenge().replace("WWW", "Proxy"), **about), ask("ACK", **about),
        ask("INVITE", logon().replace("Auth", "Proxy-Auth"), number=2, **about), say(180, "INVITE", number=2, **about),
        say(answer, "INVITE", number=2, **about),
        ask("ACK", number=2, **about), *([ask("BYE", number=3, **about), say(200, "BYE", number=3, **about)] if over else [])]


def test_a_call_with_its_logon_and_its_end(tmp_path: Path) -> None:
    summary = run(tmp_path, udp(5060, _call()))
    assert [(c.caller, c.callee, c.from_user, c.to_user, c.result, c.logon, c.talk_seconds, c.packet) for c in summary.calls] == [
        (CLIENT, DEVICE, "1001", "1002", "answered", "accepted", 2.0, 1)]
    assert [(c.username, c.realm, c.outcome) for c in summary.credentials] == [("1001", "pbx", "ok")] and summary.detections == []


@pytest.mark.parametrize("code, result, accepted", [
    (486, "busy", "accepted"), (404, "no such number", "accepted"), (403, "refused (403)", "asked for"), (503, "failed (503)", "accepted"),
    (302, "passed on (302)", "accepted")])
def test_how_a_call_ends(tmp_path: Path, code: int, result: str, accepted: str) -> None:
    call = run(tmp_path, udp(5060, _call(answer=code, over=False))).calls[0]
    assert (call.result, call.logon, call.talk_seconds) == (result, accepted, None)


def test_a_call_that_the_capture_does_not_see_answered(tmp_path: Path) -> None:
    assert [c.result for c in run(tmp_path, udp(5060, _call()[:1])).calls] == ["no answer captured"]
    assert [c.result for c in run(tmp_path, udp(5060, _call()[:5])).calls] == ["rang, end not captured"]


def test_a_logon_at_the_end_of_a_call(tmp_path: Path) -> None:
    """All that a capture has which begins during the call; the ACK repeats
    the INVITE's digest, which would be wrong for its own method."""
    about = {"call": "c1", "to": "1002"}
    summary = run(tmp_path, udp(5060, [ask("ACK", logon(), number=2, **about), ask("BYE", logon(), number=3, **about),
                                       say(200, "BYE", number=3, **about)]))
    assert [(c.context, c.outcome) for c in summary.credentials] == [("BYE Digest", "ok")] and summary.calls == []


@pytest.mark.parametrize("port, first", [(5060, 9), (5070, 90)])
def test_sip_over_tcp_in_pieces(tmp_path: Path, port: int, first: int) -> None:
    """On another port than 5060 a segment has to begin with a whole first line."""
    summary = run(tmp_path, tcp(port, [(side, part) for side, text in _call() for part in (text[:first], text[first:200], text[200:]) if part]))
    assert [(c.result, c.logon) for c in summary.calls] == [("answered", "accepted")] and summary.protocols == {"SIP": 9}


def test_registrations(tmp_path: Path) -> None:
    program = "User-Agent: Phone 7"
    summary = run(tmp_path, udp(5060, [*register(), *register("1002", 401, call="b"), ask("REGISTER", program, call="c", user="1003")]))
    assert [(r.account, r.accepted_count, r.refused_count, r.unanswered_count, r.program) for r in summary.registrations] == [
        ("1001", 1, 0, 0, ""), ("1002", 0, 1, 0, ""), ("1003", 0, 0, 1, "Phone 7")]
    assert [c.outcome for c in summary.credentials] == ["ok", "failed"] and summary.detections == []


def test_a_number_that_is_used_up_is_no_refused_logon(tmp_path: Path) -> None:
    """A phone renews with the server's old number, is given another and gets
    in: nobody guesses there."""
    said = register()
    for turn in range(1, 15):
        said += [ask("REGISTER", logon(nonce=f"n{turn}"), number=2 * turn + 1), say(401, "REGISTER", challenge(f"n{turn + 1}"), number=2 * turn + 1),
                 ask("REGISTER", logon(nonce=f"n{turn + 1}"), number=2 * turn + 2), say(200, "REGISTER", number=2 * turn + 2)]
    summary = run(tmp_path, udp(5060, said))
    assert summary.detections == [] and summary.registrations[0].accepted_count == 15 and summary.registrations[0].refused_count == 0


# --- what speaks against somebody ----------------------------------------------------


def _guesses(tries: int, users: tuple[str, ...] = ("1001",), last: int = 401) -> list[tuple[str, bytes]]:
    said = []
    for number in range(tries):
        said += register(users[number % len(users)], last if number == tries - 1 else 401, call=f"g{number}", nonce=f"n{number}")
    return said


def test_guessed_password(tmp_path: Path) -> None:
    summary = run(tmp_path, udp(5060, _guesses(12)))
    assert told(summary) == [("high", "SIP password guessing", CLIENT, DEVICE, "T1110.001")]
    assert summary.detections[0]["details"] == "12 logons refused for 1001" and summary.detections[0]["packet"] == 1
    assert run(tmp_path, udp(5060, _guesses(9))).detections == []


def test_guessed_password_that_was_accepted(tmp_path: Path) -> None:
    summary = run(tmp_path, udp(5060, _guesses(12, last=200)))
    assert told(summary) == [("critical", "SIP password guessing, one accepted", CLIENT, DEVICE, "T1110.001")]
    assert summary.detections[0]["details"] == "11 logons refused for 1001; accepted as 1001"


def test_a_phone_with_a_wrong_password_is_told_apart(tmp_path: Path) -> None:
    summary = run(tmp_path, every(60.0, udp(5060, _guesses(12))))
    assert told(summary)[0][:2] == ("warning", "SIP password guessing") and "a phone with a wrong password" in str(summary.detections[0]["details"])


def test_sprayed_password(tmp_path: Path) -> None:
    summary = run(tmp_path, udp(5060, _guesses(12, tuple(str(1000 + n) for n in range(6)))))
    assert told(summary) == [("high", "SIP password spraying", CLIENT, DEVICE, "T1110.003")]


def _searched(codes: dict[int, int], method: str = "OPTIONS", *more: str) -> list[tuple[str, bytes]]:
    said = []
    for number, code in codes.items():
        said.append(ask(method, *more, call=f"s{number}", to=str(number)))
        said += [say(code, method, call=f"s{number}", to=str(number))] if code else []
    return said


def test_guessed_extensions(tmp_path: Path) -> None:
    summary = run(tmp_path, udp(5060, _searched({**{n: 404 for n in range(100, 115)}, 115: 200, 116: 401}, "REGISTER")))
    assert told(summary) == [("high", "SIP extensions guessed", CLIENT, DEVICE, "T1087")]
    assert summary.detections[0]["details"] == "17 extensions asked for: 100, 101, 102 +14; 15 not there or refused; found 115, 116"
    summary = run(tmp_path, udp(5060, _searched(dict.fromkeys(range(100, 115), 403))))
    assert told(summary) == [("warning", "SIP extensions guessed", CLIENT, DEVICE, "T1087")]
    assert "no answer captured" in str(run(tmp_path, udp(5060, _searched(dict.fromkeys(range(100, 115), 0)))).detections[0]["details"])


@pytest.mark.parametrize("codes", [dict.fromkeys(range(100, 109), 404), dict.fromkeys(range(100, 140), 486),
                                   {**dict.fromkeys(range(100, 112), 404), **dict.fromkeys(range(200, 206), 200)}])
def test_numbers_that_a_switchboard_calls(tmp_path: Path, codes: dict[int, int]) -> None:
    """Few in vain, busy ones, or many that are there."""
    assert run(tmp_path, udp(5060, _searched(codes, "INVITE"))).detections == []


def test_flood_of_calls(tmp_path: Path) -> None:
    def calls(count: int) -> list:
        return every(0.05, udp(5060, [ask("INVITE", call=f"f{n}", to="1002") for n in range(count)]))

    summary = run(tmp_path, calls(150))
    assert told(summary) == [("high", "Flood of calls to one number", CLIENT, DEVICE, "T1499.002")]
    assert summary.detections[0]["details"] == "150 calls to 1002, up to 150 within 10 s"
    assert run(tmp_path, calls(90)).detections == []


def test_scanner_by_its_own_name(tmp_path: Path) -> None:
    program = "User-Agent: friendly-scanner"
    summary = run(tmp_path, udp(5060, _searched({100: 200}, "OPTIONS", program)))
    assert told(summary) == [("warning", "SIP scanner at work", CLIENT, DEVICE, "T1046")]
    assert summary.detections[0]["details"] == "SIPVicious by its own name: 1 request (OPTIONS), 1 answered"
    assert told(run(tmp_path, udp(5060, _searched({100: 0}, "OPTIONS", program)))) == [("low", "SIP scanner at work", CLIENT, DEVICE, "")]
    assert told(run(tmp_path, udp(5060, _searched({100: 200}, "OPTIONS", program), client=STRANGER)))[0][4] == "T1595.002"


def _stranger(to: str, code: int, calls: int = 1) -> list:
    said = []
    for number in range(calls):
        about = {"call": f"x{number}", "to": to}
        said += [ask("INVITE", **about), say(code, "INVITE", **about)]
    return udp(5060, said, client=STRANGER)


def test_calls_from_the_internet_without_a_logon(tmp_path: Path) -> None:
    summary = run(tmp_path, _stranger("900442079460000", 200))
    assert told(summary)[0] == ("high", "Calls from the internet without a logon", STRANGER, DEVICE, "T1496")
    assert summary.detections[0]["details"] == "1 call to 900442079460000: answered (1), numbers abroad that cost the owner"
    assert told(run(tmp_path, _stranger("200", 200)))[0][:2] == ("warning", "Calls from the internet without a logon")
    refused = run(tmp_path, _stranger("900442079460000", 403, calls=4))
    assert told(refused)[0] == ("low", "Calls from the internet without a logon, refused", STRANGER, DEVICE, "")


def test_the_provider_calls_without_a_logon(tmp_path: Path) -> None:
    """The server inside registers with it."""
    provider = udp(5060, register(), client=DEVICE, device=STRANGER, sport=5060, at=T0 - 100)
    assert run(tmp_path, provider, _stranger("4930123456", 200)).detections == []


def test_a_server_that_answers_the_internet(tmp_path: Path) -> None:
    assert told(run(tmp_path, udp(5060, _searched({100: 200}), client=STRANGER))) == [("low", "SIP server answers the internet", STRANGER, DEVICE,
        "")]


def test_phone_settings_and_keys(tmp_path: Path) -> None:
    fetch = udp(69, [("c", b"\x00\x01SEP001122334455.cnf.xml\x00octet\x00")])
    info = [ask("INFO", "Content-Type: application/dtmf-relay", call="k", number=n, body=f"Signal={key}\r\nDuration=160\r\n") for n,
            key in enumerate("123#4", 1)]
    summary = run(tmp_path, fetch, udp(5060, info, at=T0 + 50))
    assert [(row.carrier, row.digits) for row in summary.digits] == [("SIP INFO", "123#4")]
    assert told(summary) == [("low", "Phone settings fetched in clear", CLIENT, DEVICE, ""),
                             ("low", "Keys pressed in a call sent in clear", CLIENT, DEVICE, "")]
    assert run(tmp_path, udp(5060, info[:3])).detections == []  # a menu


def test_keys_are_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(voip, "_MOST_DIGITS", 3)
    info = [ask("INFO", "Content-Type: application/dtmf-relay", call="k", number=n, body="Signal=1\r\n") for n in range(9)]
    assert [row.digits for row in run(tmp_path, udp(5060, info)).digits] == ["111"]


# --- sound -------------------------------------------------------------------------


def _offer(*lines: str, kinds: str) -> list:
    body = sdp(CLIENT, 4000, *lines, kinds=kinds)
    return udp(5060, [ask("INVITE", "Content-Type: application/sdp", call="s", to="1002", body=body)])


def test_the_codec_is_the_one_that_was_agreed(tmp_path: Path) -> None:
    talk = every(0.02, udp(4000, [("c", rtp(n, kind=97, stamp=n * 320)) for n in range(20)], client=DEVICE, device=CLIENT, at=T0 + 5))
    summary = run(tmp_path, _offer("a=rtpmap:97 speex/16000", kinds="97 101"), [p for p in talk if not setattr(p, "time", p.time + 5)])
    stream = summary.streams[0]
    assert (stream.codec, stream.packet_count, stream.lost_count, stream.jitter_ms, stream.call_id) == ("speex/16000", 20, 0, 0.0, "s")


def test_lost_and_repeated_packets(tmp_path: Path) -> None:
    numbers = [*range(65530, 65536), *range(0, 6), 6, 6, 9, 10]
    summary = run(tmp_path, udp(4000, [("c", rtp(n)) for n in numbers]))
    assert [(s.packet_count, s.lost_count, s.codec, s.call_id)
            for s in summary.streams] == [(16, 2, "PCMU/8000", "")] and summary.protocols == {"RTP": 16}


def test_telephone_events_only_where_they_were_agreed(tmp_path: Path) -> None:
    def events(kind: int) -> list:
        return [("c", rtp(n, kind=kind, stamp=1000 * (n // 3), body=bytes([5 + n // 3, 10, 0, 160]))) for n in range(12)]

    agreed = _offer("a=rtpmap:96 telephone-event/8000", kinds="0 96")
    summary = run(tmp_path, agreed, udp(4000, events(96), client=DEVICE, device=CLIENT, at=T0 + 5))
    assert [stream.digits for stream in summary.streams] == ["5678"] and [row.digits for row in summary.digits] == ["5678"]
    other = run(tmp_path, _offer("a=rtpmap:96 opus/48000", kinds="0 96"), udp(4000, events(96), client=DEVICE, device=CLIENT, at=T0 + 5))
    assert [stream.digits for stream in other.streams] == [""]


def test_datagrams_that_only_begin_like_sound(tmp_path: Path) -> None:
    assert run(tmp_path, udp(4000, [("c", rtp(77, stamp=n)) for n in range(30)])).protocols == {}
    assert run(tmp_path, udp(4000, [("c", rtp(7_919 * n, stamp=n)) for n in range(30)])).protocols == {}


def test_a_capture_that_has_each_packet_twice(tmp_path: Path) -> None:
    summary = run(tmp_path, udp(4000, [("c", rtp(n // 2)) for n in range(40)]), output_dir=tmp_path / "calls")
    assert [(s.packet_count, s.lost_count) for s in summary.streams] == [(40, 0)]
    with wave.open(summary.extracted_audio[0]) as sound:
        assert sound.getnframes() == 20 * 160


# --- the whole ------------------------------------------------------------------------


class TestCapture:
    def test_a_whole_call(self, pcap) -> None:  # type: ignore[no-untyped-def]
        summary = analyze_voip(pcap("voip.pcap"), show_status=False)
        assert summary.errors == [] and summary.protocols == {"RTP": 72, "SIP": 11, "Phone set-up": 1, "RTCP": 1}
        assert [(c.from_user, c.to_user, c.result, c.talk_seconds, c.digits)
                for c in summary.calls] == [("1001", "441134960000", "answered", 1.5, "4827")]
        assert [(r.account, r.accepted_count, r.refused_count) for r in summary.registrations] == [("1001", 1, 0)]
        assert [(c.protocol, c.username, c.realm, c.outcome) for c in summary.credentials] == [("SIP", "1001", "asterisk", "ok")]
        assert any(media.cleartext_keys for media in summary.media)
        assert [(s.codec, s.lost_count) for s in summary.streams] == [("PCMU/8000", 0)] * 2
        assert [(c.name, c.kind) for c in summary.phone_configs] == [("SEP020000000003.cnf.xml", "Cisco phone config")]
        assert summary.extracted_audio == []

    def test_sound_as_wav(self, pcap, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
        summary = analyze_voip(pcap("voip.pcap"), show_status=False, output_dir=tmp_path / "calls")
        assert len(summary.extracted_audio) == 2 and [bool(s.audio_path) for s in summary.streams] == [True, True]
        for name in summary.extracted_audio:
            with wave.open(name) as sound:
                assert (sound.getnchannels(), sound.getsampwidth(), sound.getframerate()) == (1, 2, 8000)
                assert sound.getnframes() == 4800  # 30 packets of 160 samples; the telephone events are none
        assert summary.extracted_audio[0] in render_voip_summary(summary)

    def test_sound_has_a_limit(self, pcap, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
        monkeypatch.setattr(voip, "MAX_AUDIO_BYTES", 64)
        summary = analyze_voip(pcap("voip.pcap"), show_status=False, output_dir=tmp_path / "calls")
        total = 0
        for name in summary.extracted_audio:
            with wave.open(name) as sound:
                total += sound.getnframes() * sound.getsampwidth()
        assert 0 < total <= 64 and any("PCAPPER_VOIP_MAX_AUDIO_BYTES" in text for text in summary.errors)

    def test_the_other_protocols(self, pcap) -> None:  # type: ignore[no-untyped-def]
        """A site without SIP is not an empty capture; and an IAX2 frame, which
        begins like RTP, is none."""
        summary = analyze_voip(pcap("voip_multiproto.pcap"), show_status=False)
        assert summary.errors == [] and summary.protocols == {"Skinny": 7, "IAX2": 3, "MGCP": 2, "H.323": 1}
        assert {(row.carrier, row.digits) for row in summary.digits} == {("Skinny", "91123"), ("MGCP", "5551212")}
        assert [(r.protocol, r.account, r.accepted_count) for r in summary.registrations] == [("Skinny", "SEP020000000003", 1)]
        assert [(c.protocol, c.username, "challenge=483920175" in c.crackable) for c in summary.credentials] == [("IAX2", "trunk1", True)]
        assert [(c.protocol, c.from_user, c.to_user) for c in summary.calls] == [("IAX2", "1001", "442079460000"), ("H.323", "1001", "442079460000")]

    def test_an_attack(self, pcap) -> None:  # type: ignore[no-untyped-def]
        summary = analyze_voip(pcap("voip_attack.pcap"), show_status=False)
        assert [item[1] for item in told(summary)] == ["SIP extensions guessed", "SIP password guessing"]
        assert all("SIPVicious" in str(item["details"]) for item in summary.detections)

    @pytest.mark.parametrize("name", ["dns.pcap", "modbus.pcap", "mixed.pcap", "tls.pcap"])
    def test_captures_without_calls(self, pcap, name: str) -> None:  # type: ignore[no-untyped-def]
        summary = analyze_voip(pcap(name), show_status=False)
        assert (summary.errors, dict(summary.protocols), summary.calls, summary.detections) == ([], {}, [], [])
        assert "no calls over IP" in render_voip_summary(summary)


def test_only_one_host(tmp_path: Path) -> None:
    talks = [udp(5060, _call()), udp(5060, [ask("REGISTER", call="z", user="1009")], client="10.0.0.6")]
    assert [r.client for r in run(tmp_path, *talks, target_ip="10.0.0.6").registrations] == ["10.0.0.6"]


def test_the_report(tmp_path: Path) -> None:
    text = render_voip_summary(run(tmp_path, udp(5060, _call()), udp(5060, _guesses(12), at=T0 + 60, sport=40_001)))
    assert "SIP password guessing" in text and "1 call · 1 registration" in text and "--creds" in text
    binding = bytes([1, 1, 0, 12]) + b"\x21\x12\xa4\x42" + bytes(12) + bytes([0, 0x20, 0, 8, 0, 1, 0xBD, 0x52, 0xE1, 0x12, 0xA6, 0x4B])
    text = render_voip_summary(run(tmp_path, udp(3478, [("d", binding)])))
    assert "no calls" in text and "192.0.2.9" in text and "Public addresses" in text


def test_several_captures_together(tmp_path: Path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    first, second = (analyze_voip(save(tmp_path, udp(5060, register()), name=f"{name}.pcap"), show_status=False) for name in "ab")
    both = merge_generic_rollup_summaries([first, second])
    assert both.protocols["SIP"] == 8 and [(r.account, r.accepted_count) for r in both.registrations] == [("1001", 2)]


def test_megaco_in_its_binary_form(tmp_path: Path) -> None:
    message = b"\x30\x0a\x80\1\1\xa1\5\x30\3\2\1\7"
    summary = run(tmp_path, udp(2945, [("c", message), ("d", message), ("c", message[:-2]), ("c", b"0 is no message")]))
    assert dict(summary.protocols) == {"MEGACO/H.248": 2} and set(row.address for row in summary.hosts) == {CLIENT, DEVICE}
    assert summary.errors == ["2 MEGACO messages in binary form (ASN.1): counted, their content not read."]
