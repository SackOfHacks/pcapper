"""Rendered output for --correlate: the outside addresses, hosts and services that
several captures have in common, and what has another address in another capture."""

from __future__ import annotations

from ..correlation import CommonAddress, CorrelationSummary, Moved
from . import _style as st

ROWS = 15


def _numbers(captures: list[str], order: dict[str, int]) -> str:
    """"1-3, 7": where a thing was, by the numbers of the captures."""
    spans: list[list[int]] = []
    for number in sorted(order[name] for name in captures):
        if spans and spans[-1][1] == number - 1:
            spans[-1][1] = number
        else:
            spans.append([number, number])
    return ", ".join(str(first) if first == last else f"{first}-{last}" if last > first + 1 else f"{first}, {last}" for first, last in spans)


def _places(row: Moved, order: dict[str, int]) -> list[tuple[str, str]]:
    """("10.0.0.5", "1, 2"), ("10.0.0.9", "3")."""
    where: dict[str, list[str]] = {}
    for capture, ips in row.addresses.items():
        where.setdefault(st.listing(ips, 4), []).append(capture)
    return [(ips, _numbers(captures, order)) for ips, captures in where.items()]


def _service(text: str) -> str:
    port, _, name = text.partition(" ")
    return port if name in (f"TCP/{port}", f"UDP/{port}") else text


def _outside(rows: list[CommonAddress], order: dict[str, int]) -> list[str]:
    return st.table(
        ["Address", "Name", "In", "Talked with", "Services", "Traffic"],
        [[row.ip, st.listing(row.names, 1), _numbers(row.captures, order), st.listing(row.peers, 3),
          "no answer" if row.silent else st.listing(map(_service, row.services), 3), st.size(row.bytes)] for row in rows],
        align="lllllr", max_rows=ROWS, noun="address", keep=("Address", "In", "Services"), spare=("Name", "Services"),
    )


def _inside(rows: list[CommonAddress], order: dict[str, int]) -> list[str]:
    return st.table(
        ["Host", "Name", "In", "Machine", "Traffic"],
        [[row.ip, st.listing(row.names, 2), _numbers(row.captures, order), row.machine, st.size(row.bytes)] for row in rows],
        align="llllr", max_rows=ROWS, noun="host", keep=("Host", "In", "Machine"), spare=("Name", "Machine"),
    )


def _machines(rows: list[Moved], order: dict[str, int]) -> list[str]:
    cells = []
    for row in rows if st.verbose() else rows[:ROWS]:
        name = " ".join(filter(None, (row.name, f"({row.mac})" if row.name and row.mac else row.mac)))
        for ips, where in _places(row, order):
            cells.append([name, ips, where])
            name = ""
    lines = st.table(["Machine", "Address", "In"], cells, max_rows=None, noun="machine")
    return lines + ([st.more(len(rows) - ROWS, "machine")] if len(rows) > ROWS and not st.verbose() else [])


def _names(rows: list[Moved], order: dict[str, int]) -> list[str]:
    """One line for the names that moved together, such as those of one site."""
    alike: dict[str, list[str]] = {}
    for row in rows:
        alike.setdefault("; ".join(f"{ips} in {where}" for ips, where in _places(row, order)), []).append(row.name)
    return st.table(["Name", "Addresses"], [[st.listing(names, 2), places] for places, names in alike.items()], max_rows=ROWS, noun="name",
                    keep=("Name",))


def render_correlation_summary(summary: CorrelationSummary, min_count: int = 2, verbose: bool = False) -> str:
    if not summary:
        return ""
    rep = st.Report("Correlation", summary.path)
    order = {capture.name: number for number, capture in enumerate(summary.captures, start=1)}
    outside = [row for row in summary.addresses if row.outside]
    inside = [row for row in summary.addresses if not row.outside]
    same = [row for row in inside if not row.machine.startswith("another one")]
    others = [row for row in inside if row.machine.startswith("another one")]
    local = {row.ip for row in same}
    services = [row for row in summary.services if row.ip in local]
    found = [st.plural(len(rows), noun) for rows, noun in ((outside, "outside address"), (same, "host")) if rows]
    where = f"in at least {summary.min_count} of {st.plural(len(summary.captures), 'capture')}"
    moved = f", {st.plural(len(summary.machines), 'machine')} under another address" if summary.machines else ""
    rep.headline(False, (f"{' and '.join(found)} {where}" if found else f"no host or outside address is {where}") + moved)
    rep.errors(summary.errors)
    rep.section("Outside addresses", _outside(outside, order))
    rep.section("Hosts", _inside(same, order))
    rep.section("Addresses with another machine behind them", _inside(others, order), detail=True)
    rep.section("Services of these hosts", st.table(
        ["Server", "Port", "Service", "Software", "In", "Clients"],
        [[row.ip, f"{row.port}/{row.protocol.lower()}", row.service, st.listing(row.software, 2), _numbers(row.captures, order),
          st.listing(row.clients, 3)] for row in services],
        align="lrllll", max_rows=ROWS, noun="service", keep=("Server", "Port", "In"), spare=("Software",),
    ))
    rep.section("Machines under another address", _machines(summary.machines, order))
    rep.section("Names behind other addresses", _names(summary.names, order))
    rep.section("Captures", st.table(
        ["No.", "Capture", "Hosts", "Time"], [[order[one.name], one.name, st.count(one.hosts), st.ts_range(one.first_seen, one.last_seen)]
                                              for one in summary.captures],
        align="rlrl", max_rows=None, noun="capture",
    ))
    if outside:
        rep.chain((f"--hostdetails -ip {outside[0].ip}", "what each capture shows of the first of them"))
    return rep.render()
