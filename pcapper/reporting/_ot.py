"""The report that the OT/ICS protocols share: the findings and what was
changed at the devices first, then what was asked for and answered, the
devices, and who talked to whom. ``-v`` adds the messages in both directions
and the reference material."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import TYPE_CHECKING, Any, Callable, Iterable, Optional

from ..industrial_helpers import IndustrialAnalysis
from ..ot_acts import OtAction, OtOperation
from ..utils import is_valid_ip, sparkline
from . import _style as st
from ._kv import findings_for

if TYPE_CHECKING:
    from ..coap import CoapAnalysis
    from ..codesys import CodesysAnalysis
    from ..dnp3 import Dnp3Analysis
    from ..ethercat import EthercatAnalysis
    from ..mqtt import MqttAnalysis
    from ..opc import OpcUaAnalysis
    from ..ot_extra import OtAnalyzerSpec
    from ..profinet import ProfinetAnalysis, ProfinetStream
    from ..s7 import S7Analysis
    from ..safety import TriconexAnalysis

CHANGES = {"control": "the device", "write": "values", "setup": "the session", "other": "not known"}
_RANK = {"control": 0, "write": 1, "other": 2, "read": 3, "setup": 4}
# Artifacts that describe a device rather than something that happened.
_DEVICE_KINDS = frozenset({"equipment", "device", "software", "firmware", "system", "identity"})


def changes_section(rep: st.Report, actions: Iterable[OtAction], *, protocols: bool = False) -> None:
    """What was done to the devices, in order of time; ``protocols`` names
    that of each change."""
    actions = list(actions)
    rep.section("Changes to the devices", st.table(
        ["Time", "Packet", "Protocol", "Client", "Device", "What", "Detail", "Outcome"],
        [[st.ts(row.ts), st.count(row.packet), row.protocol if protocols else "-", row.src, row.dst, row.action, row.detail or "-", row.outcome or "-"]
         for row in actions],
        align="lrllllll", noun="change", spare=("Protocol", "Detail", "Outcome"), keep=("What",), below={"Detail": [row.detail for row in actions]},
    ))


def changing_text(changing: Iterable["OtOperation"]) -> str:
    """"1 that changes something"."""
    count = sum(row.request_count for row in changing)
    return f"{count:,} that {'changes' if count == 1 else 'change'} something" if count else ""


def requests_section(rep: st.Report, operations: Iterable[OtOperation], name: str = "Requests", *, protocols: bool = False) -> None:
    """What was asked of the devices; the requests that change them first."""
    rows = sorted(operations, key=lambda row: (_RANK[row.kind], -row.request_count, row.name))
    changing = sum(row.kind in ("control", "write") for row in rows)
    rep.section(name, st.table(
        ["Protocol", "Request", "Changes", "Asked", "Refused", "No answer", "Why refused", "Flow"],
        [[getattr(row, "protocol", "") if protocols else "-",
          (st.bad if row.kind == "control" else st.caution if row.kind == "write" else str)(row.name), CHANGES.get(row.kind, "-"),
          st.count(row.request_count), st.count(row.refused_count) if row.refused_count else "-",
          st.count(row.unanswered_count) if row.unanswered_count else "-", st.several(row.refusals), st.several(row.flows)] for row in rows],
        align="lllrrrll", noun="request", spare=("Protocol", "Changes", "Refused", "No answer", "Why refused"), keep=("Request",),
        below={"Why refused": [f"refused: {_listed(row.refusals)}" if row.refusals else "" for row in rows]},
        max_rows=max(st.DEFAULT_ROWS, changing), tail=0 if changing > st.TOP_ROWS else st.TOP_ROWS,
    ))


def _listed(counted: Counter[str], most: int = 4) -> str:
    """"password failure 53, no access 2"; the number only where there are
    several."""
    if len(counted) == 1:
        return next(iter(counted))
    return ", ".join(f"{name} {st.count(count)}" for name, count in counted.most_common(most)) + (f" +{len(counted) - most}" if len(counted) > most else "")


def timeline_step(summary: Any, host: str, why: str = "the requests among everything else") -> Optional[tuple[str, str]]:
    """--timeline for the host in the findings, else for the only client;
    None where nobody has an IP address."""
    clients = [address for address in summary.client_ips if is_valid_ip(address)]
    host = host or (clients[0] if len(clients) == 1 else "<address>" if clients or any(map(is_valid_ip, summary.server_ips)) else "")
    return (f"--timeline -ip {host}", why) if host else None


def conversations_section(rep: st.Report, summary: IndustrialAnalysis) -> None:
    rep.section("Conversations", st.table(
        ["Client", "Device", "Port", "Packets", "Size", "First", "Last"],
        [[row.client, row.server, f"{row.transport} {row.port}" if row.port else "-", st.count(row.packets), st.size(row.bytes),
          st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.flows],
        align="lllrrll", noun="conversation", spare=("Port",),
    ))


def _sizes(buckets: list) -> str:
    total = sum(bucket.count for bucket in buckets)
    if not total:
        return ""
    mean = sum(bucket.avg * bucket.count for bucket in buckets) / total
    full = [bucket for bucket in buckets if bucket.count]
    return (f"{st.count(min(bucket.min for bucket in full))} to {st.count(max(bucket.max for bucket in full))} bytes, "
            f"{mean:,.1f} on average · {sparkline([bucket.count for bucket in buckets])}")


def ot_report(title: str, summary: IndustrialAnalysis, *, more: Optional[Callable[[st.Report], Any]] = None) -> str:
    """The report of one protocol; ``more`` adds sections of its own behind
    the requests."""
    rep = st.Report(title, summary.path)
    findings = findings_for(summary)
    if not summary.protocol_packets and not st.material(findings):
        return rep.absent(f"{title} traffic", summary.errors)
    changing = [row for row in summary.operations if row.kind in ("control", "write")]
    worst = next((finding.title for finding in findings if st.sev_rank(finding.severity) > st.sev_rank("high")), "")
    severity, text = st.verdict(findings, high=worst or "devices were changed or exposed", medium=f"{title} activity to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.protocol_packets, f"{title} packet"), st.size(summary.protocol_bytes) if summary.protocol_bytes else "",
        st.duration(summary.duration) if summary.duration else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    asked = sum(row.request_count for row in summary.operations)
    refused, silent = (sum(getattr(row, name) for row in summary.operations) for name in ("refused_count", "unanswered_count"))
    unknown = sum(row.request_count for row in summary.operations if row.kind == "other")
    rep.scope(st.join([
        f"{st.plural(len(summary.client_ips), 'client')} -> {st.plural(len(summary.server_ips), 'device')}",
        st.plural(asked, "request") if asked else "",
        changing_text(changing) or ("none that changes anything" if asked > unknown else ""),
        f"{st.count(unknown)} whose effect is not known" if unknown else "",
        f"{st.count(refused)} refused" if refused else "",
        f"{st.count(silent)} without a captured answer" if silent else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    changes_section(rep, summary.actions)
    requests_section(rep, summary.operations)
    if more is not None:
        more(rep)

    devices: Counter[str] = Counter()
    places: dict[str, Counter[str]] = defaultdict(Counter)
    others: Counter[tuple[str, str, str]] = Counter()
    for item in summary.artifacts:
        if item.kind.lower() in _DEVICE_KINDS:
            devices[item.detail] += 1
            places[item.detail][item.src] += 1
        else:
            others[item.kind, item.detail, st.flow(item.src, item.dst)] += 1
    rep.section("Devices", st.table(
        ["Address", "What it says it is"], [[st.several(places[text]), text] for text, _count in devices.most_common()], align="ll", noun="device"))
    conversations_section(rep, summary)

    rep.section("Messages", st.table(
        ["Message", "Count"], [[str(name), st.count(count)] for name, count in summary.commands.most_common()], align="lr", max_rows=None,
    ), detail=True)
    rep.section("Seen in the messages", st.table(
        ["Kind", "What", "Flow", "Times"], [[kind, text, flow, st.count(count)] for (kind, text, flow), count in others.most_common()],
        align="lllr", max_rows=None,
    ), detail=True)
    rep.section("Sizes", st.kv([("packets", _sizes(summary.packet_size_buckets)), ("payloads", _sizes(summary.payload_size_buckets))]), detail=True)

    host = st.focus_host(findings, exclude=summary.server_ips)
    rep.chain(
        (f"--hostdetails -ip {host}", "what else that host did") if host else None,
        ("--creds", "the logons, and what they give away") if any(item.kind == "logon" for item in summary.artifacts) else None,
        ("--ot-commands", "every protocol's commands that change a device") if changing else None,
        timeline_step(summary, host),
        ("--baseline-diff <baseline>", "what changed from a known-good capture") if changing else None,
    )
    return rep.render()


def _report(title: str) -> Callable[[IndustrialAnalysis], str]:
    return lambda summary: ot_report(title, summary)


render_bacnet_summary = _report("BACnet")
render_bsap_summary = _report("BSAP")
render_crimson_summary = _report("Crimson V3")
render_csp_summary = _report("CSP")
render_df1_summary = _report("DF1")
render_fins_summary = _report("FINS")
render_genisys_summary = _report("Genisys")
render_hart_summary = _report("HART-IP")
render_honeywell_summary = _report("Honeywell CDA")
render_iccp_summary = _report("ICCP/TASE.2")
render_iec101_103_summary = _report("IEC-101/103")
render_iec104_summary = _report("IEC-104")
render_melsec_summary = _report("MELSEC")
render_mms_summary = _report("MMS")
render_modicon_summary = _report("Modicon UMAS")
render_niagara_summary = _report("Niagara Fox")
render_pccc_summary = _report("PCCC")
render_pcworx_summary = _report("PCWorx")
render_prconos_summary = _report("ProConOS")
render_srtp_summary = _report("GE SRTP")
render_synchrophasor_summary = _report("C37.118")
render_yokogawa_summary = _report("Yokogawa Vnet/IP")


def render_ot_extra_summary(spec: "OtAnalyzerSpec", summary: IndustrialAnalysis) -> str:
    """The report of an analyzer of :mod:`pcapper.ot_extra`."""
    more = _EXTRA_SECTIONS.get(spec.step)
    return ot_report(spec.label, summary, more=(lambda rep: more(rep, summary)) if more is not None else None)


def _knx_groups(rep: st.Report, summary: Any) -> None:
    several = len({row.interface for row in summary.groups}) > 1
    rep.section("Group addresses", st.table(
        ["Group", "Interface", "Written", "Read", "Reported", "Client", "Stood at"],
        [[row.group, row.interface if several else "-", *(st.count(count) if count else "-" for count in (row.write_count, row.read_count, row.report_count)),
          st.several(row.clients) if row.clients else "-", st.several(row.said) if row.said else "-"] for row in summary.groups],
        align="llrrrll", noun="group address", spare=("Interface", "Written", "Read", "Reported", "Client", "Stood at"), keep=("Group",),
    ))


def _lon_variables(rep: st.Report, summary: Any) -> None:
    rep.section("Network variables", st.table(
        ["Node", "Updates in", "Variable", "Updates", "Stood at"],
        [[row.source, row.destination, row.selector, st.count(row.update_count), st.several(row.said) if row.said else "-"] for row in summary.variables],
        align="lllrl", noun="network variable",
    ))


def _powerlink_nodes(rep: st.Report, summary: Any) -> None:
    rep.section("Nodes", st.table(
        ["Node", "Address", "Role", "Identity", "State", "Frames", "First", "Last"],
        [[row.node, row.address, row.role, row.identity or "-", _listed(row.states) if row.states else "-", st.count(row.frames), st.ts(row.first_seen), st.ts(row.last_seen)]
         for row in summary.nodes],
        align="rllllrll", noun="node", spare=("Identity", "State"), below={"First": (), "Last": ()},
    ))


_EXTRA_SECTIONS: dict[str, Callable[[st.Report, Any], None]] = {"knx": _knx_groups, "lontalk": _lon_variables, "powerlink": _powerlink_nodes}


def render_s7_summary(summary: "S7Analysis") -> str:
    def controllers(rep: st.Report) -> None:
        rep.section("Connections", st.table(
            ["Client", "Controller", "Connects as", "To", "Tried", "Refused", "No answer"],
            [[row.client, row.device, row.role or "-", row.module or "-", st.count(row.attempt_count),
              st.count(row.refused_count) if row.refused_count else "-", st.count(row.unanswered_count) if row.unanswered_count else "-"]
             for row in summary.connections],
            align="llllrrr", noun="connection", spare=("Connects as", "To", "Refused", "No answer"),
        ))
        rep.section("Memory", st.table(
            ["Controller", "Area", "Range", "Read", "Written", "Read by", "Written by"],
            [[row.device, row.area, "-" if row.min_byte is None else f"{row.min_byte}" if row.min_byte == row.max_byte else f"{row.min_byte} to {row.max_byte}",
              st.count(row.read_count) if row.read_count else "-", st.count(row.written_count) if row.written_count else "-",
              st.several(row.readers), st.several(row.writers)] for row in summary.memory],
            align="lllrrll", noun="area", spare=("Range", "Read", "Written", "Read by", "Written by"),
        ))

    return ot_report("S7", summary, more=controllers)


def _protections(names: Iterable[str]) -> str:
    """"none · signed (Basic256) · encrypted (Basic256, Basic256Sha256)"."""
    policies: dict[str, list[str]] = {}
    for name in names:
        how, _space, policy = name.partition(" ")
        policies.setdefault(how, []).append(policy.strip("()"))
    return st.join([f"{how} ({', '.join(filter(None, policies[how]))})" if any(policies[how]) else how
                    for how in sorted(policies, key=lambda how: ("none", "signed", "encrypted", how).index(how))])


def render_opc_summary(summary: "OpcUaAnalysis") -> str:
    def sessions(rep: st.Report) -> None:
        rep.section("Sessions", st.table(
            ["Client", "Server", "Application", "Logged on as", "Security", "Tried", "Refused", "No answer", "First", "Last"],
            [[row.client, row.server, row.application or "-", row.user, (st.caution if row.security == "none" else str)(row.security), st.count(row.attempt_count),
              st.count(row.refused_count) if row.refused_count else "-", st.count(row.unanswered_count) if row.unanswered_count else "-",
              st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.logons],
            align="lllllrrrll", noun="session", spare=("Application", "Refused", "No answer"), below={"First": (), "Last": ()},
        ))
        rep.section("Endpoints offered", st.table(
            ["Server", "URL", "Logons", "Security"],
            [[row.server, row.url, ", ".join(row.logons) or "-", _protections(row.security) or "-"] for row in summary.endpoints],
            align="llll", noun="endpoint", keep=("URL",), below={"Security": [f"security: {_protections(row.security)}" for row in summary.endpoints]},
        ))

    return ot_report("OPC UA", summary, more=sessions)


def _state(row: "ProfinetStream") -> str:
    """"running, stopped 2 times"."""
    said = "running" if row.state["running"] else "stopped" if row.state["stopped"] else "-"
    if row.stop_count:
        said += f", stopped {st.plural(row.stop_count, 'time')}"
    return said + (", reports a problem" if row.problem_count else "")


def render_profinet_summary(summary: "ProfinetAnalysis") -> str:
    def connections(rep: st.Report) -> None:
        rep.section("Connections", st.table(
            ["Client", "Device", "Role", "Name", "Tried", "Refused", "No answer", "First", "Last"],
            [[row.client, row.device, row.role, row.name or "-", st.count(row.attempt_count),
              st.count(row.refused_count) if row.refused_count else "-", st.count(row.unanswered_count) if row.unanswered_count else "-",
              st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.connections],
            align="llllrrrll", noun="connection", spare=("Name", "Refused", "No answer"),
        ))
        rep.section("Cyclic data", st.table(
            ["Sender", "Receiver", "Frame ID", "Frames", "Every", "Size", "State", "Last"],
            [[row.src, row.dst, row.frame_id, st.count(row.frames),
              st.duration(((row.last_seen or 0.0) - (row.first_seen or 0.0)) / (row.frames - 1)) if row.frames > 1 else "-",
              row.size, _state(row), st.ts(row.last_seen)] for row in summary.streams],
            align="lllrrrll", noun="stream",
        ))

    return ot_report("PROFINET", summary, more=connections)


def render_safety_summary(summary: "TriconexAnalysis") -> str:
    def controllers(rep: st.Report) -> None:
        rep.section("Controllers", st.table(
            ["Controller", "Project", "Version", "Loaded", "By", "Key switch", "Program", "Forced"],
            [[row.device, row.project or "-", row.version or "-", row.loaded or "-", row.loaded_by or "-",
              (st.caution if {"PROGRAM", "REMOTE"} & set(row.key_switch) else str)(_listed(row.key_switch) if row.key_switch else "-"),
              _listed(row.states) if row.states else "-", st.count(row.max_disabled) if row.max_disabled else "-"] for row in summary.controllers],
            align="lllllllr", noun="controller", spare=("Project", "Version", "Loaded", "By", "Key switch", "Program", "Forced"),
        ))

    return ot_report("Triconex", summary, more=controllers)


def render_ethercat_summary(summary: "EthercatAnalysis") -> str:
    several = len({row.master for row in summary.slaves}) > 1

    def network(rep: st.Report) -> None:
        rep.section("Slaves", st.table(
            ["Slave", "Place", "Name", "Vendor", "Product", "Revision", "Serial", "Mailbox", "State", "Master"],
            [[row.slave, st.count(row.position) if row.position else "-", row.name or "-", row.vendor or "-", row.product or "-", row.revision or "-",
              row.serial or "-", row.protocols or "-", row.state or "-", row.master if several else "-"] for row in summary.slaves],
            align="lrllllllll", noun="slave", spare=("Place", "Name", "Vendor", "Product", "Revision", "Serial", "Mailbox", "State", "Master"),
        ))
        rep.section("Cyclic data", st.table(
            ["Command", "Address", "Size", "Frames", "Every", "Working counter", "Fell short", "Master"],
            [[row.command, row.address, row.size, st.count(row.frames),
              st.duration(((row.last_seen or 0.0) - (row.first_seen or 0.0)) / (row.frames - 1)) if row.frames > 1 else "-",
              st.count(row.max_counter), st.count(row.low_count) if row.low_count else "-", row.master if several else "-"] for row in summary.cyclic],
            align="lllrrrrl", noun="piece of process data", spare=("Fell short", "Master"),
        ))

    return ot_report("EtherCAT", summary, more=network)


def render_coap_summary(summary: "CoapAnalysis") -> str:
    def resources(rep: st.Report) -> None:
        rep.section("Resources", st.table(
            ["Resource", "Device", "Asked", "Refused", "Reported", "Client", "Says"],
            [[row.resource, row.device, _listed(row.methods), st.count(row.refused_count) if row.refused_count else "-",
              st.count(row.report_count) if row.report_count else "-", st.several(row.clients), st.several(row.said)] for row in summary.resources],
            align="lllrrll", noun="resource", spare=("Refused", "Reported", "Says"), keep=("Resource",),
        ))

    return ot_report("CoAP", summary, more=resources)


def render_codesys_summary(summary: "CodesysAnalysis") -> str:
    def logons(rep: st.Report) -> None:
        rep.section("Logons", st.table(
            ["Client", "Controller", "User", "At", "Tried", "Refused", "No answer", "First", "Last"],
            [[row.client, row.device, row.user or "none", row.at, st.count(row.attempt_count), st.count(row.refused_count) if row.refused_count else "-",
              st.count(row.unanswered_count) if row.unanswered_count else "-", st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.logons],
            align="llllrrrll", noun="logon", spare=("Refused", "No answer"),
        ))

    return ot_report("CODESYS", summary, more=logons)


def render_mqtt_summary(summary: "MqttAnalysis") -> str:
    several = len({row.broker for row in [*summary.clients, *summary.topics, *summary.subscriptions]}) > 1

    def messages(rep: st.Report) -> None:
        def answers(row: Any) -> list[str]:
            return [st.count(row.attempt_count), st.count(row.refused_count) if row.refused_count else "-",
                    st.count(row.unanswered_count) if row.unanswered_count else "-"]

        rep.section("Clients", st.table(
            ["Client", "Broker", "Client ID", "User", "Version", "Will", "Tried", "Refused", "No answer", "First", "Last"],
            [[row.client, row.broker if several else "-", row.client_id or "-", row.user or "-", row.version or "-", row.will or "-", *answers(row),
              st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.clients],
            align="llllllrrrll", noun="client", spare=("Broker", "Client ID", "User", "Will", "Refused", "No answer"),
        ))
        rep.section("Topics", st.table(
            ["Topic", "Broker", "Published by", "Messages", "Size", "Retained", "Received by", "Says"],
            [[row.topic, row.broker if several else "-", st.several(row.publishers) if row.publishers else "-", st.count(row.messages) if row.messages else "-",
              st.size(row.bytes) if row.messages else "-", st.count(row.retained_count) if row.retained_count else "-",
              st.several(row.receivers) if row.receivers else "-", st.several(row.said)] for row in summary.topics],
            align="lllrrrll", noun="topic", spare=("Broker", "Published by", "Messages", "Size", "Retained", "Received by"), keep=("Topic",),
        ))
        rep.section("Subscriptions", st.table(
            ["Client", "Broker", "Subscribed to", "Tried", "Refused", "No answer"],
            [[row.client, row.broker if several else "-", row.topics, *answers(row)] for row in summary.subscriptions],
            align="lllrrr", noun="subscription", spare=("Broker", "Refused", "No answer"), keep=("Subscribed to",),
        ))

    return ot_report("MQTT", summary, more=messages)


def render_dnp3_summary(summary: "Dnp3Analysis") -> str:
    def outstations(rep: st.Report) -> None:
        rep.section("Outstations", st.table(
            ["Outstation", "Address", "Says it is", "Asked", "Refused", "No answer", "Reports", "Told", "Masters"],
            [[row.server, row.address, row.identity or "-", st.count(row.request_count), st.count(row.refused_count) if row.refused_count else "-",
              st.count(row.unanswered_count) if row.unanswered_count else "-", st.count(row.report_count) if row.report_count else "-",
              st.several(row.indications, 3), st.listing(row.masters, 1)] for row in summary.stations],
            align="lrlrrrrll", noun="outstation", spare=("Says it is", "Refused", "No answer", "Reports", "Told"),
        ))
        if summary.secured_count:
            rep.note("Secured", f"{st.plural(summary.secured_count, 'message')} of DNP3 Secure Authentication")

    return ot_report("DNP3", summary, more=outstations)
