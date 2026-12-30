"""Every place where a text stands in the payloads of a capture, whole also where
it runs on into the next segment, with what stands around it. ASCII, UTF-8 and
the UTF-16 of Windows are searched, whatever protocol carried them."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from .pcap_cache import PcapMeta
from .payloads import Bytes, Part, Payloads
from .utils import env_int, memoize_analysis

MAX_HITS = env_int("PCAPPER_MAX_SEARCH_HITS", 10_000, minimum=1)
_AROUND = 40  # characters on each side
_UNSHOWN_RE = re.compile("[\x00-\x1f\x7f-\x9f]+")


@dataclass(frozen=True)
class SearchHit:
    packet: int  # in which the text begins
    ts: Optional[float]
    src: str
    src_port: int
    dst: str
    dst_port: int
    protocol: str
    from_server: Optional[bool]
    before: str
    text: str  # as it stands there
    after: str


@dataclass(frozen=True)
class SearchSummary:
    path: Path
    query: str
    case_sensitive: bool = False
    total_packets: int = 0
    match_count: int = 0
    packet_count: int = 0  # packets with a match
    hits: list[SearchHit] = field(default_factory=list)  # the first of them
    flows: Counter[tuple[str, str, str]] = field(default_factory=Counter)  # (from, to, protocol): matches
    errors: list[str] = field(default_factory=list)


class _Search:
    """The query in the bytes of each direction. What a part ends with is kept,
    so that a match can begin there and end in the next one."""

    def __init__(self, query: str, case_sensitive: bool) -> None:
        forms = {query.encode("utf-8"): "utf-8", query.encode("utf-16-le"): "utf-16-le"}
        flags = 0 if case_sensitive else re.IGNORECASE
        self.forms = [(re.compile(re.escape(form), flags), len(form), name) for form, name in forms.items()]
        self.longest = max(map(len, forms))
        self.kept: dict[tuple, tuple[bytes, list[tuple[int, int, Optional[float]]]]] = {}  # ends: its last bytes, and where their packets begin

    def take(self, part: Part) -> Iterator[tuple[int, Optional[float], bytes, int, int, str]]:
        """(packet, time, data, from, to, encoding) of the matches that end in a part."""
        before, begins = self.kept.pop(part.ends, (b"", [])) if part.joins else (b"", [])
        data = before + part.data
        begins = [*begins, (len(before), part.packet, part.ts)]
        for pattern, size, encoding in self.forms:
            for found in pattern.finditer(data, max(0, len(before) - size + 1)):
                _at, packet, ts = [begin for begin in begins if begin[0] <= found.start()][-1]
                yield packet, ts, data, found.start(), found.end(), encoding
        if part.ends[4] == "TCP":
            cut = max(0, len(data) - self.longest - 2 * _AROUND)
            self.kept[part.ends] = data[cut:], [(max(0, at - cut), packet, ts) for index, (at, packet, ts) in enumerate(begins)
                                                if index + 1 == len(begins) or begins[index + 1][0] > cut]


def _shown(data: bytes, encoding: str) -> str:
    return _UNSHOWN_RE.sub("·", data.decode(encoding, "replace").replace("\ufffd", "·"))


@memoize_analysis
def analyze_search(
    path: Path,
    query: str,
    *,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
    case_sensitive: bool = False,
) -> SearchSummary:
    if not query:
        return SearchSummary(path, query, case_sensitive, errors=["There is no text to search for."])
    search = _Search(query, case_sensitive)
    payloads = Payloads(path, Bytes, packets=packets, meta=meta, show_status=show_status, everything=True)
    hits: list[SearchHit] = []
    flows: Counter[tuple[str, str, str]] = Counter()
    found_in: set[int] = set()
    errors: list[str] = []
    count = 0
    try:
        for part in payloads:
            for packet, ts, data, start, end, encoding in search.take(part):
                count += 1
                found_in.add(packet)
                src, sport, dst, dport, protocol = part.ends
                flows[src, dst, protocol] += 1
                if len(hits) >= MAX_HITS:
                    continue
                width = 2 if encoding == "utf-16-le" else 1
                hits.append(SearchHit(
                    packet, ts, src, sport, dst, dport, protocol, payloads.from_server(part.ends),
                    _shown(data[max(start % width, start - _AROUND * width) : start], encoding), _shown(data[start:end], encoding),
                    _shown(data[end : end + _AROUND * width], encoding)))
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    if count > len(hits):
        errors.append(f"{count:,} matches: only the first {MAX_HITS:,} are listed (PCAPPER_MAX_SEARCH_HITS).")
    return SearchSummary(
        path=path, query=query, case_sensitive=case_sensitive, total_packets=payloads.packets, match_count=count, packet_count=len(found_in),
        hits=sorted(hits, key=lambda hit: hit.packet), flows=flows, errors=errors + payloads.errors)
