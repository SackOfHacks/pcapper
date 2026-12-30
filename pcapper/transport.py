"""What the TCP and UDP reports share: which side of a flow is the server,
decided once for every table and counter, and packet size statistics."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Optional

from .services import COMMON_PORTS, is_service_port

# (highest size, label)
SIZE_BUCKETS = ((64, "<=64"), (128, "65-128"), (256, "129-256"), (512, "257-512"), (1024, "513-1024"), (1500, "1025-1500"),
                (9000, "1501-9000"), (1 << 32, ">9000"))


def size_buckets(sizes: Counter[int]) -> Counter[str]:
    """How many packets fall into each size range."""
    out: Counter[str] = Counter()
    for size, count in sizes.items():
        out[next(label for ceiling, label in SIZE_BUCKETS if size <= ceiling)] += count
    return out


def size_stats(sizes: Counter[int]) -> dict[str, float]:
    """Smallest, largest, mean, median and 95th percentile, of every packet."""
    total = sum(sizes.values())
    if not total:
        return {"min": 0.0, "max": 0.0, "avg": 0.0, "p50": 0.0, "p95": 0.0, "count": 0.0}
    ranked = sorted(sizes.items())

    def at(share: float) -> float:
        seen, wanted = 0, round(share * (total - 1))
        for size, count in ranked:
            seen += count
            if seen > wanted:
                return float(size)
        return float(ranked[-1][0])

    return {"min": float(ranked[0][0]), "max": float(ranked[-1][0]), "avg": sum(size * count for size, count in ranked) / total,
            "p50": at(0.5), "p95": at(0.95), "count": float(total)}


_NFS = 2049  # its clients take a port below 1024, which only root may: that isn't a service
_TLS_SERVICES = frozenset({636, 853, 989, 990, 992, 993, 995})


def sender_serves(sport: int, dport: int) -> Optional[bool]:
    """Whether the sender is the server, by the ports alone: a known service
    against any other port, then a registered port against one that a client was
    given. None when the ports do not tell."""
    if (sport == _NFS or dport == _NFS) and 512 <= (other := sport + dport - _NFS) < 1024 and other not in _TLS_SERVICES:
        return sport == _NFS
    for serves in (COMMON_PORTS.__contains__, is_service_port, lambda port: port < 49152):
        if serves(sport) != serves(dport):
            return serves(sport)
    return None


@dataclass
class Exchange:
    """Both directions between two sockets."""

    client: str
    client_port: int
    server: str
    server_port: int
    sent_packets: int = 0
    received_packets: int = 0
    sent: int = 0  # bytes, client to server
    received: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    # TCP only
    syn: int = 0
    syn_ack: int = 0
    rst: int = 0
    fin: int = 0
    refusals: int = 0  # resets, when the server sent nothing else
    finished: bool = False  # the client went on after its SYN

    @property
    def packets(self) -> int:
        return self.sent_packets + self.received_packets

    @property
    def outcome(self) -> str:
        """How the server took a TCP connection: ``answered``, ``refused`` or
        ``silent``; without its SYN ``open before`` or ``one side only``."""
        if self.syn_ack:
            return "answered"
        if not self.syn:
            return "open before" if self.sent and self.received else "one side only"
        return "refused" if self.refusals else "answered" if self.received else "silent"


def searchers(detections: Iterable[dict]) -> set[str]:
    """The hosts that the scan analysis names, among a report's findings."""
    return {str(item.get("src")) for item in detections if item.get("from") == "Scan"}


def _client_sent(row: object, back: Optional[object], searching: set[str]) -> bool:
    """Whether the client sent ``row``: the side that opened the connection,
    else the host that scans (some scan from port 53), else by the ports, else
    whoever spoke first."""
    if getattr(row, "syn", 0) or getattr(back, "syn_ack", 0):
        return True
    if getattr(row, "syn_ack", 0) or getattr(back, "syn", 0):
        return False
    spoke_first = back is None or (row.first_seen or 0.0) <= (back.first_seen or 0.0)  # type: ignore[attr-defined]
    if (row if spoke_first else back).src_ip in searching:  # type: ignore[union-attr]
        return spoke_first
    serves = sender_serves(row.src_port, row.dst_port)  # type: ignore[attr-defined]
    return spoke_first if serves is None else not serves


def exchanges(rows: Iterable[object], searching: set[str] = frozenset()) -> list[Exchange]:  # type: ignore[assignment]
    """The analyzer's one-way conversation rows as exchanges, client and
    server told apart; ``searching`` are hosts known to scan."""
    by_way = {(row.src_ip, row.src_port, row.dst_ip, row.dst_port): row for row in rows}  # type: ignore[attr-defined]
    out: list[Exchange] = []
    done: set[tuple] = set()
    for key, row in by_way.items():
        if key in done:
            continue
        reverse = (key[2], key[3], key[0], key[1])
        back = by_way.get(reverse) if reverse != key else None
        done.update((key, reverse))
        forth, answer = (row, back) if _client_sent(row, back, searching) else (back, row)
        client, client_port, server, server_port = key if forth is row else reverse
        exchange = Exchange(client, client_port, server, server_port)
        if forth is not None:
            exchange.sent_packets, exchange.sent = forth.packets, forth.bytes  # type: ignore[attr-defined]
            exchange.syn = getattr(forth, "syn", 0)
            exchange.finished = bool(getattr(forth, "ack", 0))
        if answer is not None:
            exchange.received_packets, exchange.received = answer.packets, answer.bytes  # type: ignore[attr-defined]
            exchange.syn_ack = getattr(answer, "syn_ack", 0)
            exchange.refusals = answer.packets if getattr(answer, "rst", 0) == answer.packets else 0  # type: ignore[attr-defined]
        for way in filter(None, (forth, answer)):
            exchange.rst += getattr(way, "rst", 0)
            exchange.fin += getattr(way, "fin", 0)
            if way.first_seen is not None:
                exchange.first_seen = way.first_seen if exchange.first_seen is None else min(exchange.first_seen, way.first_seen)
            if way.last_seen is not None:
                exchange.last_seen = way.last_seen if exchange.last_seen is None else max(exchange.last_seen, way.last_seen)
        out.append(exchange)
    return out
