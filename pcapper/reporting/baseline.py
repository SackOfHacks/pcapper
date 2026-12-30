"""Rendered output for --baseline, what was recorded, and --baseline-diff, what
is different: each finding with what is now and what the baseline has."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..baseline import BaselineDelta, BaselineSnapshot, describe_flow
from ..control_loop import number_text
from ..threats import flag_of
from . import _style as st

ROWS = 15


def _sources(paths: list[str]) -> str:
    names = [Path(path).name for path in paths]
    return names[0] + (f" and {len(names) - 1} more" if len(names) > 1 else "") if names else "-"


def _span(capture: dict[str, Any]) -> list[str]:
    return [st.plural(capture.get("packets") or 0, "packet"), st.duration(capture.get("duration_seconds") or 0),
            st.ts_range(capture["first_seen"], capture.get("last_seen")) if capture.get("first_seen") else ""]


def _rhythm(flow: dict[str, Any]) -> str:
    usual, jitter = flow.get("interval_median"), float(flow.get("interval_jitter") or 0.0)
    if not usual or flow.get("category") == "IT" and (float(usual) < 1 or jitter >= 0.1 or flow["interval_samples"] < 10):
        return ""  # ordinary traffic comes as it comes, unless something keeps time
    text = f"every {float(usual) * 1000:.0f} ms" if float(usual) < 1 else f"every {st.duration(usual)}"
    return text + (" (irregular)" if jitter >= 0.3 else "")


def _busiest(flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(flows, key=lambda flow: (-int(flow["packets"]), flow["client"], flow["server"]))


def _conversations(flows: list[dict[str, Any]], most: int | None = ROWS) -> list[str]:
    return st.table(
        ["Client -> server", "Protocol", "Packets", "Size", "Requests come"],
        [[st.flow(flow["client"], flow["server"]), describe_flow(flow), st.count(flow["packets"]), st.size(flow["bytes"]), _rhythm(flow)]
         for flow in _busiest(flows)],
        align="llrrl", max_rows=most, noun="conversation", keep=("Client -> server", "Protocol"), spare=("Requests come",))


def render_baseline_profile(snapshot: BaselineSnapshot, saved_to: object = None) -> str:
    """What --baseline recorded, the industrial part first."""
    if snapshot is None:
        return ""
    rep = st.Report("Baseline", _sources(snapshot.sources) if len(snapshot.sources) == 1 else f"{st.ROLLUP_NAME}_{len(snapshot.sources)}")
    plant = [flow for flow in snapshot.flows if flow["category"] in ("OT", "IoT")]
    ends = {end for flow in plant for end in (flow["client"], flow["server"])} | {end for row in snapshot.pair_commands
                                                                                  for end in (row["src"], row["dst"])}
    beside = [flow for flow in snapshot.flows if flow["category"] == "IT" and (flow["client"] in ends or flow["server"] in ends)]
    others = [flow for flow in snapshot.flows if flow["category"] == "IT" and flow["client"] not in ends and flow["server"] not in ends]
    rep.headline(False, "recorded: " + st.join([
        st.plural(len(snapshot.hosts), "host"), st.plural(len(plant), "OT conversation") if plant else "",
        st.plural(len(snapshot.l2_flows), "layer-2 stream") if snapshot.l2_flows else "",
        st.plural(len(snapshot.flows) - len(plant), "other conversation") if len(snapshot.flows) > len(plant) else "",
        st.plural(len(snapshot.values), "process value") if snapshot.values else ""], ", "), st.join(_span(snapshot.capture)))
    if saved_to:
        rep.scope(f"written to {saved_to}")
    rep.errors(snapshot.notes)
    rep.section("OT and IoT conversations", _conversations(plant))
    rep.section("Asked of devices", st.table(
        ["Client -> device", "Protocol", "Request", "Changes it", "Times"],
        [[st.flow(row["src"], row["dst"]), row["protocol"], row["command"], "yes" if row["write"] else "", st.count(row["count"])]
         for row in sorted(snapshot.pair_commands, key=lambda row: (not row["write"], -row["count"]))],
        align="llllr", max_rows=ROWS, noun="request", keep=("Client -> device",), spare=("Changes it",)))
    rep.section("Layer-2 OT streams", st.table(
        ["Sender -> receiver", "Protocol", "Frames", "They come"],
        [[st.flow(row["src_mac"], row["dst_mac"]), row["protocol"], st.count(row["packets"]), _rhythm(row)]
         for row in sorted(snapshot.l2_flows, key=lambda row: -row["packets"])],
        align="llrl", max_rows=ROWS, noun="stream", spare=("They come",)))
    rep.section("What else OT hosts do", _conversations(beside))
    rep.section("Other conversations", _conversations(others), detail=bool(plant or snapshot.l2_flows))
    rep.section("Process values", st.table(
        ["Device", "Protocol", "Value", "From", "To", "Seen"],
        [[row["device"], row["protocol"], row["place"], number_text(row["min"]), number_text(row["max"]), st.count(row["samples"])]
         for row in snapshot.values],
        align="lllrrr", max_rows=None, noun="value"), detail=True)
    rep.section("MAC addresses", st.table(
        ["Address", "MAC", "Maker"], [[address, one["mac"], one.get("vendor") or "-"] for address, rows in snapshot.ip_macs.items() for one in rows],
        max_rows=None, noun="address"), detail=True)
    rep.section("Services", st.table(
        ["Server", "Port", "Service", "Software", "Clients"],
        [[row["ip"], f"{row['port']}/{row['protocol'].lower()}", row["service"], row["software"] or "-", st.count(len(row["clients"]))]
         for row in snapshot.services],
        align="lrllr", max_rows=None, noun="service", spare=("Software",)), detail=True)
    return rep.render()


def _lowered(title: str) -> str:
    return title[0].lower() + title[1:] if title[1:2].islower() else title


def _by_host(rows: list[dict[str, Any]]) -> list[str]:
    """Who has part in several findings."""
    about: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        about.setdefault(row.get("src") or row.get("dst") or "", []).append(row)
    about.pop("", None)
    cells = []
    for host, own in about.items():
        titles = list(dict.fromkeys(row["summary"] for row in own))
        if len(titles) > 1:
            text = "; ".join(title if at == 0 else _lowered(title) for at, title in enumerate(titles))
            cells.append([host, text, st.ts(min((row["ts"] for row in own if row.get("ts")), default=None))])
    return st.table(["Host", "What is different", "Since"], cells, max_rows=ROWS, noun="host", keep=("Host", "Since"))


def _changes(rows: list[dict[str, Any]]) -> list[str]:
    """Each finding of a group that the findings show one of."""
    def ends(row: dict[str, Any]) -> str:
        many = row.get("top_destinations") or row.get("top_sources") or []
        src = row.get("src") or (f"{len(many)} hosts" if row.get("top_sources") else "")
        dst = row.get("dst") or (f"{len(many)} hosts" if row.get("top_destinations") else "")
        return st.flow(src, dst) if src and dst else src or dst or "-"

    alike: dict[str, int] = {}
    for row in rows:
        alike[row["summary"]] = alike.get(row["summary"], 0) + 1
    several = [row for row in rows if alike[row["summary"]] > 1]
    return st.table(["Finding", "Who", "Now", "Before"], [[row["summary"], ends(row), row["now"], row["before"]] for row in several],
                    max_rows=ROWS, noun="finding", keep=("Finding", "Who"))


def render_baseline_delta(delta: BaselineDelta) -> str:
    if not delta:
        return ""
    rep = st.Report("Baseline diff", delta.path)
    rows = [row for row in delta.detections if st.verbose() or st.sev_rank(row["severity"])]
    quiet = len(delta.detections) - len(rows)
    findings = [st.finding(row) for row in rows]
    if findings:
        first = f"look at {host} first" if (host := next((end for row in rows[:1] for end in (row.get("src"), row.get("dst")) if end),
                                                         "")) else "look at them"
        severity, text = st.verdict(findings, high=first, medium=first, low="small changes")
        if len(findings) == 1:
            text = f"1 finding · {_lowered(findings[0].title)}"
    else:
        severity, text = None, "as in the baseline"
    rep.headline(severity, text)
    for name, about in (("baseline", delta.baseline), ("now", delta.current)):
        rep.scope(st.join([f"{name}: {_sources(about.get('sources') or [])}", *_span(about), f"pcapper {about.get('pcapper_version')}"
                           if name == "baseline" else ""]))
    rep.errors(delta.notes)
    rep.findings(findings)
    rep.section("By host", _by_host([row for row in rows if st.sev_rank(row["severity"])]))
    if not st.verbose():  # there every one is listed above
        rep.section("One by one", _changes(rows))
    if findings and host:
        flag = flag_of(next((str(row["now"]).partition(":")[0] for row in rows if (row.get("src") or row.get("dst")) == host
                             and ":" in str(row["now"])), ""))
        is_address = ":" not in host or "::" in host or host.count(":") > 5
        rep.chain((flag, "what was asked of the devices, and what they answered") if flag else "",
                  (f"--hostdetails -ip {host}", "who that is") if is_address else "", (f"--timeline -ip {host}", "what it did before and after")
                  if is_address else "")
    if quiet:
        rep.omitted(f"what is missing since the baseline ({quiet:,})")
    return rep.render()
