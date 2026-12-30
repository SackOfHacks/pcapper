"""Rendered output for --packet: one packet, what each of its headers says,
and its bytes."""

from __future__ import annotations

from typing import Iterator, Optional

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import NoPayload, Packet, Padding, Raw

from ..lite import bytes_of, frame_bytes, is_piece
from ..icmp import type_name
from ..ipmac import mac_manufacturer
from ..protocols import _dissected
from ..services import port_name
from ..transport import sender_serves
from ..utils import arp_ends, display_safe, format_ts, hexdump, is_private_ip, packet_wirelen
from . import _style as st

_FLAGS = (("SYN", 0x02), ("FIN", 0x01), ("RST", 0x04), ("PSH", 0x08), ("ACK", 0x10), ("URG", 0x20), ("ECE", 0x40), ("CWR", 0x80))


def _card(mac: object) -> str:
    maker = mac_manufacturer(str(mac))
    return f"{mac} ({maker})" if maker != "-" else str(mac)


def _said(layer: Packet) -> str:
    """A header in a line."""
    if isinstance(layer, Ether):
        return f"{_card(layer.src)} -> {_card(layer.dst)}"
    if isinstance(layer, Dot1Q):
        return f"VLAN {layer.vlan}, priority {layer.prio}"
    if isinstance(layer, ARP):
        src, mac, dst, _other = arp_ends(layer)
        return f"{src} ({mac}) asks who has {dst}" if layer.op == 1 else f"{src} is at {mac}, told to {dst}" if layer.op == 2 else f"operation {layer.op}: {src} ({mac}), {dst}"
    if isinstance(layer, IP):
        marks = int(layer.flags)
        return st.join([f"{layer.src} -> {layer.dst}", f"TTL {layer.ttl}", f"ID {layer.id}", "don't fragment" if marks & 2 else "",
                        f"fragment from byte {layer.frag * 8:,}" if layer.frag else "first fragment" if marks & 1 else "",
                        f"DSCP {layer.tos >> 2}" if layer.tos >> 2 else "", st.plural(layer.len or 0, "byte")])
    if isinstance(layer, IPv6):
        return st.join([f"{layer.src} -> {layer.dst}", f"hop limit {layer.hlim}", f"flow label {layer.fl:#x}" if layer.fl else "", st.plural((layer.plen or 0) + 40, "byte")])
    if isinstance(layer, TCP):
        return st.join([f"{int(layer.sport)} -> {int(layer.dport)}", ", ".join(name for name, bit in _FLAGS if int(layer.flags) & bit) or "no flags",
                        f"sequence {layer.seq}", f"acknowledges {layer.ack}" if int(layer.flags) & 0x10 else "", f"window {layer.window}"])
    if isinstance(layer, UDP):
        return st.join([f"{int(layer.sport)} -> {int(layer.dport)}", st.plural(layer.len or 0, "byte")])
    if isinstance(layer, ICMP):
        return st.join([type_name(4, int(layer.type)), f"code {layer.code}" if layer.code else ""])
    text = layer.mysummary()
    return str(text[0] if isinstance(text, tuple) else text)


def _headers(pkt: Packet) -> Iterator[tuple[str, str]]:
    layer: Optional[Packet] = pkt
    while layer is not None and not isinstance(layer, NoPayload):
        if isinstance(layer, (Raw, Padding)):
            data = bytes(layer.load)
            yield ("Padding" if isinstance(layer, Padding) else "Data"), st.plural(len(data), "byte")
        else:
            yield {"IP": "IPv4"}.get(str(layer.name), str(layer.name)), _said(layer)
        layer = layer.payload


def _in_lines(pkt: Packet) -> list[str]:
    rows = list(dict.fromkeys(_headers(pkt)))
    width = max(len(name) for name, _text in rows)
    return [f"  {name:<{width}}  {display_safe(text)}".rstrip() for name, text in rows]


def _as_captured(pkt: Packet) -> Packet:
    """A fragment by itself: the packet that completes a datagram holds all of
    it, and the others hold nothing (:mod:`pcapper.ip_fragments`)."""
    own = type(pkt)(frame_bytes(pkt)[0])
    own.time, own.wirelen = pkt.time, pkt.wirelen
    return own


def _datagram(pkt: Packet) -> Optional[Packet]:
    """The datagram that a packet completes, None for any other packet."""
    if bytes_of(pkt) == frame_bytes(pkt)[0]:
        return None
    layer: Packet = pkt
    while not isinstance(layer, NoPayload):
        if isinstance(layer, (IP, IPv6)) and not isinstance(layer.payload, NoPayload):
            inside = layer.payload
            while not isinstance(inside, NoPayload) and not isinstance(inside, (IP, IPv6)):
                inside = inside.payload
            if isinstance(inside, NoPayload):  # the innermost
                return layer
        layer = layer.payload
    return None


def _fields(pkt: Packet) -> list[str]:
    return [f"  {display_safe(line)}" for line in str(pkt.show(dump=True)).rstrip().split("\n")]


def render_packet(pkt: Packet, number: int, capture: str, *, as_text: bool = False) -> str:
    rep = st.Report(f"Packet {number:,}", capture)
    _tags, path, src, dst, ports, has_data = _dissected(pkt)
    datagram, piece = _datagram(pkt), is_piece(pkt)
    if datagram is not None or piece:
        pkt = _as_captured(pkt)
    # Whose doings to look at next: a host of the network, not all of them.
    what, host = path[-1], next((address for address in (src, dst) if is_private_ip(address) and not address.endswith((".0", ".255"))), "")
    if ports:
        tcp, sport, dport, _flags = ports
        src, dst = f"{src}:{sport}", f"{dst}:{dport}"
        name = port_name(sport if sender_serves(sport, dport) else dport, tcp)
        what = st.join([what, f"{name} port" if name else "", "" if has_data else "no data"])
    if datagram is not None or piece:
        what = st.join([what, "completes a datagram that came in fragments" if datagram is not None else "part of a datagram that another packet completes"])
    raw = bytes_of(pkt)
    size, sent = len(raw), packet_wirelen(pkt)
    rep.headline(False, st.join([f"{src} -> {dst}" if src and dst else src or dst, what]), st.join([
        format_ts(float(pkt.time)) if pkt.time is not None else "the file has no time for it", st.plural(sent, "byte") if sent <= size else f"{size:,} of {st.plural(sent, 'byte')} captured",
    ]))
    rep.section("Headers", _in_lines(pkt))
    if datagram is not None:
        rep.section("Datagram", _in_lines(datagram))
    rep.section("Fields", _fields(pkt), detail=True)
    for title, data in (("", raw), ("of the datagram", bytes_of(datagram) if datagram is not None else b"")):
        if data and as_text:
            rep.section(f"Text {title}".rstrip(), [f"  {line}" for line in display_safe(data.decode("latin-1")).split("\n")])
        elif data:
            rep.section(f"Bytes {title}".rstrip(), [f"  {line}" for line in hexdump(data).split("\n")])
    rep.chain((f"--timeline -ip {host}", "what else this host did") if host else None,
              ("--streams" if ports[0] else "--udp", "the connection it belongs to") if ports else None)
    return rep.render()
