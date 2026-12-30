"""ARP: who has which address, who looks for whom, and who lies about it.

ARP carries no proof of anything, but a host that poisons its neighbours
contradicts itself. It tells A that it is B and tells B that it is A. Or it
says that it is the router and asks where the router is, since it has to pass
the traffic on. And it says so unasked, over and over, because the real owner
answers too. A server with several addresses, a router that answers for others
(proxy ARP) or a virtual machine behind its host's network card does none of
this.

The gateway is no guess either: its MAC carries the packets of hosts that are
not on this network.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import cached_property
from itertools import islice
from pathlib import Path
from typing import Iterable, NamedTuple, Optional

from .ipmac import mac_manufacturer
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import frame_number, iter_packets
from .textscan import SuffixedRun
from .utils import arp_ends, format_duration, gateway_macs, memoize_analysis, plural, time_of

try:
    from scapy.layers.inet import IP  # type: ignore
    from scapy.layers.l2 import ARP, Dot1Q, Ether  # type: ignore
except Exception:
    ARP = Dot1Q = Ether = IP = None  # type: ignore


_FILENAME_RE = SuffixedRun(
    r"[\w\-.()\[\] ]+",
    r"\.(?:exe|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|txt|bat|ps1|jpg|jpeg|png|gif|iso|img|tar|gz|7z|rar)",
    re.IGNORECASE,
)
_PRINTABLE_RUN_RE = re.compile(r"[ -~]{6,}")

_OPERATIONS = {
    1: "Request", 2: "Reply", 3: "RARP request", 4: "RARP reply", 5: "DRARP request", 6: "DRARP reply",
    7: "DRARP error", 8: "InARP request", 9: "InARP reply",
}
_NOBODY = "0.0.0.0"
_ZERO_MAC = "00:00:00:00:00:00"
_EVERYONE = "ff:ff:ff:ff:ff:ff"
_VIRTUAL_MACS = (
    "00:00:5e:00:01", "00:00:5e:00:02",  # VRRP and CARP
    "00:00:0c:07:ac", "00:00:0c:9f:f", "00:05:73:a0:0",  # HSRP: v1, v2, v2 for IPv6
    "00:07:b4",  # GLBP
)

_ANSWER_WITHIN = 5.0  # seconds after which a reply no longer answers the request
_INSISTS = 3  # unasked claims of an address that belongs to another
_KEEPS_TELLING = 5  # unasked replies of one host to another before their rhythm says something
_TELLS_EVERY = 30.0  # seconds: poisoning tools repeat themselves every 1 to 10
_SWEEP = 16  # addresses that did not answer
_SWEEP_FAST = 32  # of them, first asked for within a minute, in any order
_SWEEP_RUN = 64  # consecutive addresses, however slowly
_STORM = 300  # ARP packets within one second
_ASKS_AGAIN = 10.0  # seconds: who got an answer keeps it for longer
_NEIGHBOURS = 8  # how far apart the MACs of one device's network cards are
_VMWARE = ("00:0c:29", "00:50:56")  # numbers a machine's cards in steps of ten

# Limits: a table that is full takes no new entry (and says so).
_MAX_ROWS = 100_000
_MAX_TIMES = 5_000
_MAX_CARRIED = 200_000
_MOST_RIVALS = 8  # devices that are named besides a liar, for each address


@dataclass
class ArpConversation:
    src_ip: str
    dst_ip: str
    src_mac: str
    dst_mac: str
    opcode: str
    packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ArpSummary:
    path: Path
    total_packets: int = 0
    arp_packets: int = 0
    arp_requests: int = 0
    arp_replies: int = 0
    unsolicited_replies: int = 0  # nobody had asked for them
    gratuitous_arp: int = 0  # a host announces its own address
    arp_probes: int = 0  # a host asks whether an address is free (RFC 5227)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration: float = 0.0
    peak_pps: int = 0  # packets in the busiest second
    gateway_ip: str = ""
    gateway_mac: str = ""
    operations: Counter[str] = field(default_factory=Counter)
    src_ips: Counter[str] = field(default_factory=Counter)
    dst_ips: Counter[str] = field(default_factory=Counter)
    src_macs: Counter[str] = field(default_factory=Counter)
    hosts: list[dict[str, object]] = field(default_factory=list)  # one row for each address and its MAC
    contested: list[dict[str, object]] = field(default_factory=list)  # addresses that several MACs claim
    sweeps: list[dict[str, object]] = field(default_factory=list)
    silent: list[dict[str, object]] = field(default_factory=list)  # asked for, never answered
    conversations: list[ArpConversation] = field(default_factory=list)
    reply_latency_summary: dict[str, float] = field(default_factory=dict)
    plaintext_observed: Counter[str] = field(default_factory=Counter)  # in the padding
    files_discovered: list[str] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class _Frame(NamedTuple):
    op: int
    src_ip: str
    src_mac: str
    dst_ip: str
    dst_mac: str
    ts: Optional[float]
    packet: int


@dataclass
class _Claim:
    """"This address is at this MAC", as that MAC says it."""

    ip: str
    mac: str
    requests: int = 0  # as the sender of a request
    replies: int = 0
    announced: int = 0
    unasked: int = 0
    first: Optional[float] = None
    last: Optional[float] = None
    told: dict[str, list[float]] = field(default_factory=dict)  # who was told unasked, and when
    packets: list[int] = field(default_factory=list)  # the first unasked replies

    @property
    def total(self) -> int:
        return self.requests + self.replies + self.announced

    @property
    def insists(self) -> bool:
        """Whether it is mostly said unasked. An address of its own is what a
        host asks as, and what it answers for when somebody asks."""
        return self.unasked > 0 and self.unasked >= self.requests and 2 * self.unasked >= self.replies


def _is_virtual(mac: str) -> bool:
    return mac.startswith(_VIRTUAL_MACS)


def _one_device(one: str, other: str) -> bool:
    """Whether two MACs are numbered like the network cards of one device."""
    try:
        apart = abs(int(one.replace(":", ""), 16) - int(other.replace(":", ""), 16))
    except ValueError:
        return False
    return apart <= _NEIGHBOURS or (one.startswith(_VMWARE) and apart <= 90 and apart % 10 == 0)


def _named(mac: str) -> str:
    vendor = (mac_manufacturer(mac) or "").split(",")[0].strip("- ")
    return f"{mac} ({vendor})" if vendor else mac


def _order(address: str) -> int:
    try:
        return int(ipaddress.IPv4Address(address))
    except ValueError:
        return -1


def _listed(addresses: Iterable[str], most: int = 3) -> str:
    rows = sorted(set(addresses), key=_order)
    return ", ".join(rows[:most]) + (f" and {len(rows) - most:,} more" if len(rows) > most else "")


def _median(values: list[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    return ordered[middle] if len(ordered) % 2 else (ordered[middle - 1] + ordered[middle]) / 2.0


def _longest_run(addresses: Iterable[str]) -> int:
    numbers = sorted(_order(address) for address in addresses)
    best = run = 1
    for one, other in zip(numbers, numbers[1:]):
        run = run + 1 if other == one + 1 else 1
        best = max(best, run)
    return best


def _range(addresses: Iterable[str]) -> str:
    """``10.0.0.1 – 10.0.0.254``: where most of the addresses lie."""
    networks: dict[str, list[str]] = defaultdict(list)
    for address in addresses:
        networks[address.rpartition(".")[0]].append(address)
    main = sorted(max(networks.values(), key=len), key=_order)
    others = sum(map(len, networks.values())) - len(main)
    return f"{main[0]} – {main[-1]}" + (f" and {others:,} elsewhere" if others else "")


def _most_within(times: list[float], seconds: float) -> int:
    ordered = sorted(times)
    best = start = 0
    for end, ts in enumerate(ordered):
        while ts - ordered[start] > seconds:
            start += 1
        best = max(best, end - start + 1)
    return best


def _trailer_strings(trailer: bytes) -> list[str]:
    """Printable runs in the bytes that follow the 28-byte ARP body.

    A minimum-size Ethernet frame pads an ARP with 18 bytes; scapy exposes
    them as ``Padding`` (never ``Raw``). Real padding is zeros, so anything
    printable here is either driver buffer leakage (Etherleak,
    CVE-2003-0001) or data deliberately hidden in a frame no IDS parses.
    """
    if not trailer.strip(b"\x00"):
        return []
    runs = (" ".join(run.split()) for run in _PRINTABLE_RUN_RE.findall(trailer.decode("latin-1")))
    return [run[:96] for run in runs if run]


def _lite_arp(record: LitePacket) -> Optional[tuple[int, str, str, str, str, bytes]]:
    """(operation, sender's address and MAC, target's address and MAC, what
    follows the message) of an ordinary ARP frame, read from its bytes."""
    l3 = record.headers()[1]
    if l3 is None or l3 is UNSUPPORTED or l3[0] != 1:
        return None
    data, at = record.original, l3[1]  # where the sender's address starts
    if data[at - 14:at - 12] != b"\x00\x01" or len(data) < at + 14:
        return None
    return (int.from_bytes(data[at - 8:at - 6], "big"), socket.inet_ntoa(data[at:at + 4]), data[at - 6:at].hex(":"),
            socket.inet_ntoa(data[at + 10:at + 14]), data[at + 4:at + 10].hex(":"), data[at + 14:])


def _lite_no_arp(record: LitePacket) -> bool:
    """True when the record has no ARP layer, read from its headers: an
    IPv4/IPv6 packet or a non-IP frame the parser read to its end, with
    nothing scapy could dissect below it. ARP, ICMPv6 (an ND option can carry
    a whole packet) and what the parser cannot read are dissected."""
    l3 = record.headers()[1]
    if l3 is UNSUPPORTED or record.lite_l4() is UNSUPPORTED:
        return False
    if l3 is None:
        return True
    if l3[0] == 1:
        return False
    return l3[0] == 4 or record.original[l3[1] - 2] != 58  # IPv6 next header


def _carrier(pkt: object) -> Optional[bytes]:
    """The MAC and IPv4 addresses of a packet, as one key: receiver's and
    sender's MAC, source and destination address."""
    if type(pkt) is LitePacket:
        l3 = pkt.headers()[1]
        if l3 is None or l3[0] != 4 or pkt.linktype != 1:
            return None
        data, at = pkt.original, l3[1]
        return data[:12] + data[at:at + 8]
    if not isinstance(pkt, Ether):
        return None
    layer = pkt.payload
    while isinstance(layer, Dot1Q):
        layer = layer.payload
    if not isinstance(layer, IP):
        return None
    try:
        macs = bytes.fromhex(f"{pkt.dst}{pkt.src}".replace(":", ""))
        return macs + socket.inet_aton(str(layer.src)) + socket.inet_aton(str(layer.dst))
    except (OSError, ValueError):
        return None


class _Reader:
    """What the frames say, before anybody judges it."""

    def __init__(self) -> None:
        self.claims: dict[tuple[str, str], _Claim] = {}
        self.asked: dict[tuple[str, str], float] = {}  # (who asks, for whom) -> when last
        self.asks: dict[tuple[str, str], dict[str, float]] = defaultdict(dict)  # (address, MAC) -> target -> when first
        self.asking: Counter[tuple[str, str]] = Counter()  # (address, MAC) -> requests
        self.answered: dict[str, set[str]] = defaultdict(set)  # who asked -> who replied
        self.requests: dict[str, Counter[str]] = defaultdict(Counter)  # target -> who asks for it
        self.request_window: dict[str, list[float]] = {}
        self.conversations: dict[tuple[str, str, str, str, str], ArpConversation] = {}
        self.per_second: Counter[tuple[int, str]] = Counter()
        self.carried: dict[bytes, int] = {}
        self.latencies: list[float] = []
        self.waiting: dict[tuple[str, str], float] = {}
        self.lengths: dict[tuple[str, str], dict[str, object]] = {}
        self.strings: Counter[str] = Counter()
        self.leaks: dict[tuple[str, str], list[object]] = {}  # (address, MAC) -> [frames with text, when first, its text]
        self.files: set[str] = set()
        self.full = False

    def carry(self, key: Optional[bytes]) -> None:
        if key is not None and (key in self.carried or len(self.carried) < _MAX_CARRIED):
            self.carried[key] = self.carried.get(key, 0) + 1

    def _claim(self, frame: _Frame) -> Optional[_Claim]:
        if frame.src_ip == _NOBODY or frame.src_mac == _ZERO_MAC:
            return None
        key = (frame.src_ip, frame.src_mac)
        claim = self.claims.get(key)
        if claim is None:
            if len(self.claims) >= _MAX_ROWS:
                self.full = True
                return None
            claim = self.claims[key] = _Claim(*key)
        if frame.ts is not None:
            claim.first = frame.ts if claim.first is None else min(claim.first, frame.ts)
            claim.last = frame.ts if claim.last is None else max(claim.last, frame.ts)
        return claim

    def feed(self, frame: _Frame, summary: ArpSummary) -> None:
        op, src_ip, src_mac, dst_ip, dst_mac, ts, _packet = frame
        summary.arp_packets += 1
        name = _OPERATIONS.get(op, f"Operation {op}")
        summary.operations[name] += 1
        summary.src_ips[src_ip] += 1
        summary.dst_ips[dst_ip] += 1
        summary.src_macs[src_mac] += 1
        if ts is not None:
            summary.first_seen = ts if summary.first_seen is None else min(summary.first_seen, ts)
            summary.last_seen = ts if summary.last_seen is None else max(summary.last_seen, ts)
            self.per_second[(int(ts), src_mac)] += 1
        key = (src_ip, dst_ip, src_mac, dst_mac, name)
        row = self.conversations.get(key)
        if row is None:
            if len(self.conversations) < _MAX_ROWS:
                row = self.conversations[key] = ArpConversation(src_ip, dst_ip, src_mac, dst_mac, name)
            else:
                self.full = True
        if row is not None:
            row.packets += 1
            if ts is not None:
                row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
                row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)
        if op == 1:
            self._request(frame, summary)
        elif op == 2:
            self._reply(frame, summary)

    def _request(self, frame: _Frame, summary: ArpSummary) -> None:
        summary.arp_requests += 1
        claim = self._claim(frame)
        asker, target, ts = (frame.src_ip, frame.src_mac), frame.dst_ip, frame.ts
        if frame.src_ip == target:
            summary.gratuitous_arp += 1
            if claim is not None:
                claim.announced += 1
            return
        if frame.src_ip == _NOBODY:
            summary.arp_probes += 1
        elif claim is not None:
            claim.requests += 1
        if target == _NOBODY:
            return
        if ts is not None:
            self.asked[(frame.src_ip, target)] = ts
            self.waiting.setdefault((frame.src_ip, target), ts)
            window = self.request_window.setdefault(target, [ts, ts])
            window[0], window[1] = min(window[0], ts), max(window[1], ts)
        self.requests[target][frame.src_ip] += 1
        self.asking[asker] += 1
        targets = self.asks[asker]
        if target not in targets:
            if len(targets) < _MAX_ROWS:
                targets[target] = ts or 0.0
            else:
                self.full = True

    def _reply(self, frame: _Frame, summary: ArpSummary) -> None:
        summary.arp_replies += 1
        claim = self._claim(frame)
        if frame.src_ip == frame.dst_ip:
            summary.gratuitous_arp += 1
            if claim is not None:
                claim.announced += 1
            return
        if claim is not None:
            claim.replies += 1
        self.answered[frame.dst_ip].add(frame.src_ip)
        pair, ts = (frame.dst_ip, frame.src_ip), frame.ts
        asked = self.asked.get(pair)
        if asked is not None and (ts is None or 0 <= ts - asked <= _ANSWER_WITHIN):
            since = self.waiting.pop(pair, None)
            if since is not None and ts is not None and len(self.latencies) < _MAX_ROWS:
                self.latencies.append(ts - asked)
            return
        summary.unsolicited_replies += 1
        if claim is None:
            return
        claim.unasked += 1
        if len(claim.packets) < 6:
            claim.packets.append(frame.packet)
        if frame.dst_ip in claim.told or len(claim.told) < 1_024:
            times = claim.told.setdefault(frame.dst_ip, [])
            if ts is not None and len(times) < _MAX_TIMES:
                times.append(ts)

    # -- the judgement ----------------------------------------------------------

    @cached_property
    def _asks_as(self) -> dict[str, tuple[int, str]]:
        own: dict[str, tuple[int, str]] = {}
        for claim in self.claims.values():
            if claim.requests:
                own[claim.mac] = max(own.get(claim.mac, (0, "")), (claim.requests, claim.ip))
        return own

    def own_address(self, mac: str) -> str:
        """The address a MAC asks as: a request has to name who gets the answer."""
        return self._asks_as.get(mac, (0, ""))[1]

    @cached_property
    def _handed(self) -> dict[bytes, Counter[bytes]]:
        """Packets by the MAC that got them and the address they are for."""
        handed: dict[bytes, Counter[bytes]] = defaultdict(Counter)
        for key, n in self.carried.items():
            handed[key[:6]][key[16:20]] += n
        return handed

    def carried_to(self, mac: str, addresses: Iterable[str]) -> int:
        """IPv4 packets for these addresses that were handed to this MAC."""
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            return 0
        got = self._handed.get(bytes.fromhex(mac.replace(":", "")), Counter())
        return sum(got[wanted] for wanted in {socket.inet_aton(ip) for ip in addresses})

    def poisoners(self) -> dict[str, dict[str, object]]:
        """MACs that contradict themselves, each with the addresses it only
        pretends to have."""
        by_mac: dict[str, list[_Claim]] = defaultdict(list)
        by_ip: dict[str, list[str]] = defaultdict(list)
        for claim in self.claims.values():
            by_mac[claim.mac].append(claim)
            if not _is_virtual(claim.mac):
                by_ip[claim.ip].append(claim.mac)
        sought_by: dict[str, set[str]] = defaultdict(set)
        for (ip, asker), targets in self.asks.items():
            if ip != _NOBODY:
                sought_by[asker].update(target for target in targets if target != ip)
        found: dict[str, dict[str, object]] = {}
        for mac, claims in by_mac.items():
            if _is_virtual(mac) or not any(claim.insists for claim in claims):
                continue
            own = self.own_address(mac)
            told = {(claim.ip, host) for claim in claims if claim.insists for host in claim.told}
            sought = sought_by.get(mac, set())
            both = {ip for ip, host in told if (host, ip) in told}
            itself = {claim.ip for claim in claims if claim.insists and claim.ip in sought and claim.ip != own}
            owners = {}
            for claim in claims:
                rivals = list(islice((other for other in by_ip[claim.ip] if other != mac and not _one_device(other, mac)), _MOST_RIVALS))
                if rivals:
                    owners[claim.ip] = rivals
            taken = {claim.ip for claim in claims if claim.ip in owners and claim.insists and claim.unasked >= _INSISTS
                     and claim.ip != own and (own or len(claims) > 1)}
            lies = both | itself | taken
            if lies:
                found[mac] = {"own": own if own not in lies else "", "lies": lies, "both": both, "sought": lies & sought,
                              "owners": {ip: owners[ip] for ip in lies if ip in owners},
                              "claims": [claim for claim in claims if claim.ip in lies]}
        return found


def _rhythm(claims: list[_Claim]) -> tuple[int, float, float, float]:
    """(times told, seconds between two, first, last) of the unasked claims."""
    series = [sorted(times) for claim in claims for times in claim.told.values()]
    gaps = [later - earlier for times in series for earlier, later in zip(times, times[1:])]
    every = [ts for times in series for ts in times]
    if not every:
        return sum(claim.unasked for claim in claims), 0.0, 0.0, 0.0
    return sum(claim.unasked for claim in claims), _median(gaps) if gaps else 0.0, min(every), max(every)


def _spoken(times: int, every: float, first: float, last: float) -> str:
    text = "once" if times == 1 else f"{times:,} times"
    if last > first:
        text += f" in {format_duration(last - first)}"
    return text + (f", every {format_duration(every)}" if every >= 0.05 and times > 3 else "")


def _poisoning(read: _Reader, mac: str, facts: dict) -> dict[str, object]:
    claims: list[_Claim] = facts["claims"]
    told: Counter[str] = Counter()
    for claim in claims:
        for host, times in claim.told.items():
            told[host] += len(times) or 1
    if facts["both"]:
        ends = sorted(facts["both"], key=_order)
        one = ends[0]
        told_one = {claim.ip for claim in claims if one in claim.told}
        other = next(ip for ip in ends if ip != one and ip in told_one)
        lie = f"tells {one} that it is {other}, and {other} that it is {one}"
        if len(ends) > 2:
            lie += f" (and {len(ends) - 2:,} more)"
    else:
        lie = f"tells {_listed(told, 1) if len(told) == 1 else plural(len(told), 'host')} that it is {_listed(facts['lies'])}"
    times, every, first, last = _rhythm(claims)
    details = f"{lie}, unasked, {_spoken(times, every, first, last)}"
    if facts["sought"]:
        details += f"; it asks for {_listed(facts['sought'])} itself"
    diverted = read.carried_to(mac, facts["lies"])
    if diverted:
        details += f"; {plural(diverted, 'packet')} for {'them' if len(facts['lies']) > 1 else 'it'} went to this host"
    details += f"; MAC {_named(mac)}"
    evidence = [f"{ip} is {', '.join(map(_named, macs))}" for ip, macs in sorted(facts["owners"].items(), key=lambda kv: _order(kv[0]))]
    packets = sorted({packet for claim in claims for packet in claim.packets})[:8]
    evidence.append(f"unasked replies in packets {', '.join(f'{packet:,}' for packet in packets)}")
    return {
        "severity": "high", "summary": "ARP poisoning", "details": details, "src": facts["own"] or mac,
        "top_destinations": told.most_common(10), "ts": first or None, "evidence": evidence, "attack": "T1557.002",
    }


def _contested(read: _Reader, liars: dict[str, dict]) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Addresses that several MACs claim: the rows, and what they mean when
    nobody is proven to lie."""
    rows: list[dict[str, object]] = []
    found: list[dict[str, object]] = []
    by_ip: dict[str, list[_Claim]] = defaultdict(list)
    for claim in read.claims.values():
        by_ip[claim.ip].append(claim)
    for ip, claims in sorted(by_ip.items(), key=lambda kv: _order(kv[0])):
        if len(claims) < 2:
            continue
        claims.sort(key=lambda claim: claim.first or 0.0)
        for claim in claims:
            rows.append({
                "ip": ip, "mac": claim.mac, "poisons": claim.mac in liars and ip in liars[claim.mac]["lies"],
                "requests": claim.requests, "replies": claim.replies, "unasked": claim.unasked, "announced": claim.announced,
                "first_seen": claim.first, "last_seen": claim.last,
            })
        macs = [claim.mac for claim in claims]
        if any(claim.mac in liars and ip in liars[claim.mac]["lies"] for claim in claims) or any(map(_is_virtual, macs)):
            continue
        if all(_one_device(macs[0], mac) for mac in macs[1:]):
            found.append({
                "severity": "info", "summary": "Device answers on several network cards", "src": ip, "ts": claims[1].first,
                "details": f"claimed by {' and '.join(macs)}, numbered like the network cards of one device",
            })
            continue
        again = any(earlier.last is not None and later.first is not None and later.first < earlier.last
                    for earlier, later in zip(claims, claims[1:]))
        if again:
            details = "claimed by " + " and ".join(f"{_named(claim.mac)} {plural(claim.total, 'time')}" for claim in claims[:4])
            found.append({
                "severity": "medium", "summary": "One address used by several devices", "src": ip, "ts": claims[1].first,
                "details": f"{details}, in turns: an address given out twice, or a host that takes another's place",
            })
        else:
            found.append({
                "severity": "low", "summary": "Address moved to another device", "src": ip, "ts": claims[1].first,
                "details": f"{', then '.join(_named(claim.mac) for claim in claims[:4])}: a new lease, new hardware, or a host that "
                           "takes another's place",
            })
    return rows, found


def _keeps_telling(read: _Reader, liars: dict[str, dict]) -> list[dict[str, object]]:
    """Replies that nobody asked for, on a schedule. No operating system sends
    them, but without the other side in the capture the lie isn't proven."""
    found = []
    for claim in read.claims.values():
        if claim.mac in liars or claim.unasked < _KEEPS_TELLING or not claim.insists or claim.ip == read.own_address(claim.mac):
            continue
        times, every, first, last = _rhythm([claim])
        if not 0 < every <= _TELLS_EVERY or times / max(1, len(claim.told)) < _KEEPS_TELLING:
            continue
        found.append({
            "severity": "medium", "summary": "ARP replies nobody asked for", "src": claim.ip,
            "top_destinations": [(host, len(ts)) for host, ts in sorted(claim.told.items(), key=lambda kv: -len(kv[1]))[:10]],
            "details": f"tells {_listed(claim.told, 1) if len(claim.told) == 1 else plural(len(claim.told), 'host')} "
                       f"that it is {claim.ip}, {_spoken(times, every, first, last)}: poisoning tools do this, or the capture lacks the "
                       f"requests; MAC {_named(claim.mac)}",
            "ts": first or None, "attack": "T1557.002",
            "evidence": [f"packets {', '.join(f'{packet:,}' for packet in claim.packets)}"],
        })
    return found


def _sweeps(read: _Reader, gateway: str) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    rows, found = [], []
    for (ip, mac), targets in read.asks.items():
        answered = set(targets) & read.answered.get(ip, set())
        quiet = [ts for target, ts in targets.items() if target not in answered]
        if len(quiet) < _SWEEP:
            continue
        run, fast = _longest_run(targets), _most_within(quiet, 60.0)
        if not (run >= _SWEEP_RUN or fast >= _SWEEP_FAST or (run >= _SWEEP and fast >= _SWEEP)):
            continue
        first, last, span = min(targets.values()), max(targets.values()), _range(targets)
        order = sorted(targets, key=_order)
        rows.append({
            "src": ip, "mac": mac, "targets": len(targets), "answered": len(answered), "requests": read.asking[(ip, mac)],
            "range": span, "first_host": order[0], "last_host": order[-1], "first_seen": first or None, "last_seen": last or None,
        })
        who = ip if ip != _NOBODY else mac
        found.append({
            "severity": "medium", "summary": "ARP sweep", "src": who, "ts": first or None, "attack": "T1018",
            "details": ("the gateway " if ip == gateway else "") + f"asked for {len(targets):,} addresses ({span})"
                       + (f" in {format_duration(last - first)}" if last > first else "")
                       + (f"; {len(answered):,} answered: {_listed(answered, 6)}" if answered else "; no answer seen")
                       + ("; a gateway also asks for hosts that somebody beyond it looks for" if ip == gateway else "")
                       + f"; MAC {_named(mac)}",
        })
    rows.sort(key=lambda row: row["first_seen"] or 0.0)
    return rows, found


def _storm(read: _Reader, sweepers: set[str]) -> Optional[dict[str, object]]:
    seconds: Counter[int] = Counter()
    for (second, _mac), n in read.per_second.items():
        seconds[second] += n
    if not seconds:
        return None
    second, peak = seconds.most_common(1)[0]
    if peak < _STORM:
        return None
    senders = Counter({mac: n for (at, mac), n in read.per_second.items() if at == second})
    loudest, share = senders.most_common(1)[0]
    if loudest in sweepers:
        return None  # its sweep is told of already
    busy = sum(1 for n in seconds.values() if n >= _STORM)
    return {
        "severity": "medium", "summary": "ARP storm", "src": read.own_address(loudest) or loudest, "ts": float(second),
        "details": f"{peak:,} ARP packets in one second, {share:,} of them from {_named(loudest)}; "
                   f"{plural(busy, 'second')} with {_STORM} or more: a network loop, a broken device or a flood",
    }


def _gateway(read: _Reader, liars: dict[str, dict]) -> tuple[str, str]:
    """The address and MAC of the router: its MAC rides on the packets of
    hosts that are not on this network. A poisoner's does too, so its false
    claims are left to the owner."""
    pairs: dict[str, set[str]] = defaultdict(set)
    for key in read.carried:
        for mac, address in ((key[6:12], key[12:16]), (key[:6], key[16:20])):
            pairs[socket.inet_ntoa(address)].add(mac.hex(":"))
    routers = gateway_macs(pairs)
    best: tuple[int, str, str] = (0, "", "")
    for claim in read.claims.values():
        if claim.mac not in routers:
            continue
        lie = claim.mac in liars and claim.ip in liars[claim.mac]["lies"]
        if claim.mac in liars and not lie:
            continue  # a poisoner's own address
        best = max(best, (0 if lie else claim.total, claim.ip, claim.mac))
    return best[1], best[2]


def _hosts(read: _Reader, liars: dict[str, dict]) -> list[dict[str, object]]:
    rows = []
    for claim in read.claims.values():
        if claim.mac in liars and claim.ip in liars[claim.mac]["lies"]:
            continue
        rows.append({
            "ip": claim.ip, "mac": claim.mac, "requests": claim.requests, "replies": claim.replies, "announced": claim.announced,
            "asked_by": sorted((ip for ip in read.requests.get(claim.ip, ()) if ip != _NOBODY), key=_order),
            "first_seen": claim.first, "last_seen": claim.last,
        })
    return sorted(rows, key=lambda row: (-int(row["requests"]) - int(row["replies"]), _order(str(row["ip"]))))  # type: ignore[call-overload]


def _silent(read: _Reader, sweeps: list[dict[str, object]]) -> list[dict[str, object]]:
    """Addresses that hosts ask for and nobody has. The answers may just not be
    in the capture, so it takes a host that gets others there, or one that
    asks again and again."""
    sweepers = {str(row["src"]) for row in sweeps}
    alive = {claim.ip for claim in read.claims.values()}
    rows = []
    for target, askers in read.requests.items():
        if target in alive:
            continue
        window = read.request_window.get(target, [0.0, 0.0])
        seen = {ip: n for ip, n in askers.items() if ip != _NOBODY and ip not in sweepers
                and (read.answered.get(ip) or (n >= _KEEPS_TELLING and window[1] - window[0] <= _ASKS_AGAIN * (n - 1)))}
        if seen:
            rows.append({"ip": target, "asked_by": sorted(seen, key=_order), "requests": sum(seen.values()),
                         "first_seen": window[0] or None, "last_seen": window[1] or None})
    return sorted(rows, key=lambda row: (-int(row["requests"]), _order(str(row["ip"]))))  # type: ignore[call-overload]


@memoize_analysis
def analyze_arp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: object | None = None,
) -> ArpSummary:
    if ARP is None:
        return ArpSummary(path=path, errors=["Scapy unavailable (ARP layer missing)"])

    summary = ArpSummary(path=path)
    read = _Reader()
    skipped = 0
    first_skip = ""

    def _process(pkt: object, number: int) -> None:
        layer = pkt.getlayer(ARP)  # type: ignore[attr-defined]
        if layer is None:
            return
        ends = arp_ends(layer)
        frame = _Frame(int(getattr(layer, "op", 0) or 0), ends[0] or _NOBODY, (ends[1] or _ZERO_MAC).lower(), ends[2] or _NOBODY,
                       (ends[3] or _ZERO_MAC).lower(), time_of(pkt), frame_number(pkt, number))
        sizes = (int(getattr(layer, "hwlen", 6) or 0), int(getattr(layer, "plen", 4) or 0))
        ethernet = int(getattr(layer, "hwtype", 0) or 0) == 1 and int(getattr(layer, "ptype", 0) or 0) == 0x0800
        if ethernet and sizes != (6, 4):
            row = read.lengths.setdefault((frame.src_ip, frame.dst_ip), {"frames": 0, "sizes": sizes, "ts": frame.ts, "packet": frame.packet})
            row["frames"] = int(row["frames"]) + 1  # type: ignore[call-overload]
        _take(frame, bytes(getattr(layer, "payload", b"") or b""))

    def _take(frame: _Frame, trailer: bytes) -> None:
        read.feed(frame, summary)
        texts = _trailer_strings(trailer)
        if texts:
            leak = read.leaks.setdefault((frame.src_ip, frame.src_mac), [0, frame.ts, texts[0]])
            leak[0] = int(leak[0]) + 1  # type: ignore[call-overload]
        for text in texts:
            read.strings[text] += 1
            read.files.update(_FILENAME_RE.findall(text))

    try:
        for number, pkt in enumerate(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True), 1):
            summary.total_packets += 1
            try:
                if type(pkt) is LitePacket:
                    plain = _lite_arp(pkt)
                    if plain is not None:
                        _take(_Frame(*plain[:5], time_of(pkt), frame_number(pkt, number)), plain[5])
                        continue
                    if _lite_no_arp(pkt):
                        read.carry(_carrier(pkt))
                        continue
                    pkt = pkt.materialize()
                read.carry(_carrier(pkt))
                _process(pkt, number)
            except Exception as exc:  # noqa: BLE001 — one malformed frame must not end the pass
                skipped += 1
                first_skip = first_skip or f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        summary.errors.append(f"Error reading pcap: {type(exc).__name__}: {exc}")
    if skipped:
        summary.errors.append(f"{plural(skipped, 'ARP frame')} skipped after a parse error (first: {first_skip}); counts are lower bounds.")
    if read.full:
        summary.errors.append(f"More than {_MAX_ROWS:,} addresses or pairs: the rest is counted but not listed.")

    if summary.first_seen is not None and summary.last_seen is not None:
        summary.duration = summary.last_seen - summary.first_seen
    _judge(read, summary)
    return summary


def _judge(read: _Reader, summary: ArpSummary) -> None:
    liars = read.poisoners()
    summary.gateway_ip, summary.gateway_mac = _gateway(read, liars)
    detections = [_poisoning(read, mac, facts) for mac, facts in liars.items()]
    detections += _keeps_telling(read, liars)
    summary.contested, told = _contested(read, liars)
    detections += told
    summary.sweeps, told = _sweeps(read, summary.gateway_ip)
    detections += told
    storm = _storm(read, {str(row["mac"]) for row in summary.sweeps})
    if storm:
        detections.append(storm)
    for (src, dst), row in read.lengths.items():
        sizes: tuple[int, int] = row["sizes"]  # type: ignore[assignment]
        detections.append({
            "severity": "medium", "summary": "ARP address length mismatch", "src": src, "dst": dst, "ts": row["ts"],
            "details": f"{plural(row['frames'], 'frame')} for IPv4 over Ethernet with address lengths {sizes[0]}/{sizes[1]} instead of 6/4 "
                       f"(first: packet {row['packet']:,}): crafted, or a reply that leaks the sender's memory after its address.",
        })
    for (ip, mac), (frames, ts, text) in read.leaks.items():
        detections.append({
            "severity": "low", "summary": "Text in the padding of ARP frames", "src": ip if ip != _NOBODY else mac, "ts": ts,
            "details": f'{frames:,} of {summary.src_macs[mac]:,} frames of {_named(mac)}, such as "{text}": what an earlier packet left '
                       "in the network driver (Etherleak, CVE-2003-0001), or a hidden message",
        })
    rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    summary.detections = sorted(detections, key=lambda item: (rank[str(item["severity"])], item.get("ts") or 0.0))
    summary.hosts = _hosts(read, liars)
    summary.silent = _silent(read, summary.sweeps)
    summary.conversations = sorted(read.conversations.values(), key=lambda row: (-row.packets, row.first_seen or 0.0))
    seconds: Counter[int] = Counter()
    for (second, _mac), n in read.per_second.items():
        seconds[second] += n
    summary.peak_pps = max(seconds.values(), default=0)
    if read.latencies:
        ordered = sorted(read.latencies)
        summary.reply_latency_summary = {
            "median_s": _median(ordered), "p95_s": ordered[max(0, -(-len(ordered) * 95 // 100) - 1)], "samples": float(len(ordered)),
        }
    summary.plaintext_observed = Counter(dict(read.strings.most_common(25)))
    summary.files_discovered = sorted(read.files)[:50]


def merge_arp_summaries(summaries: Iterable[ArpSummary]) -> ArpSummary:
    """Several captures as one report. Each was judged by itself: a MAC that
    has another address in another capture is no liar."""
    from .rollup import merge_records, rollup_path

    rows = list(summaries)
    merged = ArpSummary(path=rollup_path(len(rows)))
    gateways: Counter[tuple[str, str]] = Counter()
    for item in rows:
        for name in ("total_packets", "arp_packets", "arp_requests", "arp_replies", "unsolicited_replies", "gratuitous_arp", "arp_probes"):
            setattr(merged, name, getattr(merged, name) + getattr(item, name))
        for name in ("operations", "src_ips", "dst_ips", "src_macs", "plaintext_observed"):
            getattr(merged, name).update(getattr(item, name))
        merged.peak_pps = max(merged.peak_pps, item.peak_pps)
        merged.files_discovered = sorted({*merged.files_discovered, *item.files_discovered})
        merged.errors += [error for error in item.errors if error not in merged.errors]
        if item.gateway_ip:
            gateways[(item.gateway_ip, item.gateway_mac)] += item.src_ips.get(item.gateway_ip, 0) + 1
        if item.reply_latency_summary.get("samples", 0) > merged.reply_latency_summary.get("samples", 0):
            merged.reply_latency_summary = dict(item.reply_latency_summary)
    for name in ("hosts", "contested", "sweeps", "silent", "conversations", "detections"):
        setattr(merged, name, merge_records([list(getattr(item, name)) for item in rows]))
    merged.conversations.sort(key=lambda row: (-row.packets, row.first_seen or 0.0))
    starts = [item.first_seen for item in rows if item.first_seen is not None]
    ends = [item.last_seen for item in rows if item.last_seen is not None]
    if starts and ends:
        merged.first_seen, merged.last_seen = min(starts), max(ends)
        merged.duration = merged.last_seen - merged.first_seen
    if gateways:
        merged.gateway_ip, merged.gateway_mac = min(gateways, key=lambda pair: (-gateways[pair], _order(pair[0])))
    return merged
