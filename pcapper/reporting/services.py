"""Rendered output for --services: the network's own servers with their
software, which of them answer the internet, and what its hosts use outside."""

from __future__ import annotations

from collections import defaultdict

from ..services import ServiceAsset, ServiceSummary, is_outside
from ..utils import ip_object
from . import _style as st
from ._kv import findings_for

_MANY = 4  # ports of one host without a name: more share a row


def _place(asset: ServiceAsset) -> tuple:
    address = ip_object(asset.ip)
    return (address.version, int(address)) if address is not None else (9, asset.ip), asset.port, asset.protocol


def _unnamed(asset: ServiceAsset) -> bool:
    return asset.service_name == f"{asset.protocol}/{asset.port}" and not asset.software


def _service(asset: ServiceAsset) -> str:
    """What a service is called; of RPC also what its clients want there."""
    if _unnamed(asset):
        return "-"
    wanted = [about for about, _count in sorted(asset.calls.items(), key=lambda pair: (-pair[1], pair[0]))
              if about != asset.service_name and about.count("-") != 4 and (asset.service_name == "RPC" or about != "DCOM")]
    return f"{asset.service_name} ({st.listing(wanted, 2)})" if wanted else asset.service_name


def _software(asset: ServiceAsset) -> str:
    return "-" if not asset.banners else ", ".join(asset.banners) if st.verbose() else st.several(asset.banners)


def _seen(asset: ServiceAsset) -> list[str]:
    if not st.verbose():
        return [st.ts(asset.first_seen)]
    return [st.ts(asset.first_seen), st.ts(asset.last_seen), f"{asset.discovery_method}, {'content' if any(asset.heard) else 'port'}"]


def _own(assets: list[ServiceAsset]) -> list[str]:
    """One row for each service; the unnamed ports of a host in one."""
    unnamed: dict[tuple[str, str], list[ServiceAsset]] = defaultdict(list)
    for asset in assets:
        if _unnamed(asset):
            unnamed[(asset.ip, asset.protocol)].append(asset)
    rows = []
    for asset in assets:
        others = unnamed[(asset.ip, asset.protocol)] if _unnamed(asset) else []
        if len(others) > _MANY and not st.verbose():
            if asset is others[0]:
                rows.append([asset.ip, f"{asset.port} +{len(others) - 1}", asset.protocol, "-", "-",
                             st.count(len(set().union(*(one.clients for one in others)))),
                             st.count(sum(one.connections for one in others)), st.size(sum(one.bytes for one in others)), st.ts(
                                 min((one.first_seen for one in others if one.first_seen is not None), default=None))])
            continue
        rows.append([asset.ip, asset.port, asset.protocol, _service(asset), _software(asset),
                     st.count(len(asset.clients)), st.count(asset.connections), st.size(asset.bytes), *_seen(asset)])
    return st.table(
        ["Server", "Port", "Over", "Service", "Software", "Clients", "Flows", "Size", "First"] + (["Last", "Proof"] if st.verbose() else []), rows,
        align="lrlllrrrl" + "ll", max_rows=25, noun="service", spare=("Software",),
    )


def _outside(assets: list[ServiceAsset]) -> list[str]:
    """The services used on the internet, by what they are."""
    kinds: dict[tuple[str, int, str], list[ServiceAsset]] = defaultdict(list)
    for asset in assets:
        kinds[(asset.service_name, asset.port, asset.protocol)].append(asset)
    rows = []
    for (name, port, protocol), found in sorted(kinds.items(), key=lambda kv: (-sum(one.bytes for one in kv[1]), kv[0])):
        largest = max(found, key=lambda one: (one.bytes, one.ip))
        rows.append(["-" if name == f"{protocol}/{port}" else name, port, protocol, st.count(len(found)),
                     st.count(len(set().union(*(one.clients for one in found)))),
                     st.count(sum(one.connections for one in found)), st.size(sum(one.bytes for one in found)), largest.ip, st.size(largest.bytes)])
    return st.table(["Service", "Port", "Over", "Servers", "Clients", "Flows", "Size", "Largest", "Its size"], rows, align="lrlrrrrlr",
                    noun="service")


def render_services_summary(summary: ServiceSummary, verbose: bool = False) -> str:
    rep = st.Report("Services", summary.path)
    findings = findings_for(summary)
    assets = sorted(summary.assets, key=_place)
    if not assets:
        return rep.absent("services that answered", summary.errors)
    own, outside = [one for one in assets if not is_outside(one)], [one for one in assets if is_outside(one)]
    open_ones = [one for one in own if one.guests]
    severity, text = st.verdict(findings, high="a service is open to the internet that should not be", medium="a service needs a look",
                                low="old software only")
    rep.headline(severity, text, st.join([
        st.plural(len(assets), "service") + " answered",
        f"{st.count(len(own))} here on {st.plural(len({one.ip for one in own}), 'host')}" if own else "",
        f"{st.count(len(outside))} on the internet on {st.plural(len({one.ip for one in outside}), 'host')}" if outside else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Servers here", _own(own))
    rep.section("Open to the internet", st.table(
        ["Server", "Port", "Over", "Service", "Software", "Public clients", "Flows", "Who", "Since"],
        [[one.ip, one.port, one.protocol, _service(one), one.software or "-", st.count(len(one.guests)),
          st.count(sum(one.guests.values())), st.several(one.guests, 2), st.ts(one.guests_since)] for one in open_ones],
        align="lrlllrrll", noun="service", spare=("Software",),
    ))
    rep.section("Used on the internet", _outside(outside))
    rep.section("Servers on the internet", st.table(
        ["Server", "Port", "Over", "Service", "Software", "Clients", "Flows", "Size", "First", "Last", "Proof"],
        [[one.ip, one.port, one.protocol, _service(one), _software(one), st.count(len(one.clients)),
          st.count(one.connections), st.size(one.bytes), *_seen(one)] for one in outside], align="lrlllrrrlll", max_rows=None, spare=("Software",),
    ), detail=True)
    host = st.focus_host(findings) or next((one.ip for one in open_ones), "")
    names = {one.service_name for one in assets}
    rep.chain(
        (f"--hostdetails -ip {host}", "the host behind the finding" if findings else "the host that the internet reaches") if host else None,
        ("--tcp", "which services were tried in vain, and how much each talk moved"),
        ("--wmi", "what was done through WMI") if "WMI" in names else None,
        ("--rpc", "which calls the RPC servers got") if "RPC" in names else None,
        ("--tls", "the names and certificates behind the encrypted ones") if names & {"HTTPS", "TLS"} else None,
        ("--creds", "who logged on to them") if names & {"FTP", "Telnet", "HTTP", "POP3", "IMAP", "SMTP", "SMB", "LDAP"} else None,
        ("--health", "how long they took to answer"),
    )
    return rep.render()
