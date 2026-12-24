"""SMBv1 is in use when SMB1 runs beyond the opening negotiate -- not when a
Windows client's first NEGOTIATE (SMB1-framed, offering "SMB 2.002") is
answered in SMB2, which every modern client sends."""

from __future__ import annotations

from pcapper.smb import analyze_smb, smb1_offer_only
from test_lite_windows import _nbss, _smb1_negotiate, _smb2
from test_review_batches import T0, _tcp, _write

CLIENT, SERVER = "10.0.0.101", "10.0.0.2"


def _smb1_reply() -> bytes:
    offer = bytearray(_smb1_negotiate())
    offer[9] |= 0x80  # SMB_FLAGS_REPLY: the server answered in SMB1
    return bytes(offer)


def _capture(tmp_path, name: str, server_reply: bytes):
    packets = [_tcp(CLIENT, SERVER, 49700, 445, _nbss(_smb1_negotiate()), seq=1000),
               _tcp(SERVER, CLIENT, 445, 49700, _nbss(server_reply), seq=5000)]
    for n, pkt in enumerate(packets):
        pkt.time = T0 + n
    return analyze_smb(_write(tmp_path, name, packets), show_status=False)


def test_the_offer_is_not_smb1_in_use() -> None:
    assert smb1_offer_only(_smb1_negotiate())
    assert not smb1_offer_only(_smb1_reply())
    session_setup = bytearray(_smb1_negotiate())
    session_setup[4] = 0x73
    assert not smb1_offer_only(bytes(session_setup))


def test_an_offer_answered_in_smb2_is_not_smbv1(tmp_path) -> None:
    summary = _capture(tmp_path, "modern.pcap", _smb2(0, response=True))
    assert not summary.versions.get("SMB1")
    assert not any("SMBv1" in str(getattr(a, "title", "")) for a in summary.anomalies)


def test_a_server_answering_in_smb1_is_smbv1_in_use(tmp_path) -> None:
    summary = _capture(tmp_path, "legacy.pcap", _smb1_reply())
    assert summary.versions.get("SMB1") == 1
    [smb1] = [a for a in summary.anomalies if "SMBv1" in str(getattr(a, "title", ""))]
    assert smb1.severity == "MEDIUM"
