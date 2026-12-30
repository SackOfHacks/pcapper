"""Whose names and addresses are whose: content delivery networks, cloud front
doors, software vendors' own hosts, public resolvers, dynamic DNS and ways
into Tor. The analyzers ask it before they call something odd that is only
big, and what a name belongs to."""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache

# Registered domains of CDNs, cloud front doors and global traffic managers.
# Their names resolve to many short-lived addresses by design -- answer
# rotation that reads as fast flux. Extend from the providers' documentation.
CDN_DOMAINS = frozenset({
    # Akamai
    "akamai.net", "akamaiedge.net", "akamaihd.net", "akamaized.net", "akadns.net", "akamaitechnologies.com",
    "edgekey.net", "edgesuite.net", "akamaistream.net", "akamai.com",
    # Amazon
    "amazonaws.com", "cloudfront.net", "awsglobalaccelerator.com", "aws.dev",
    # Microsoft
    "azureedge.net", "azurefd.net", "trafficmanager.net", "msedge.net", "msecnd.net", "azure.com",
    "windows.net", "office.net", "microsoft.com", "live.com", "office.com", "bing.com", "msn.com",
    "windows.com", "windowsupdate.com", "skype.com", "microsoftonline.com", "msftncsi.com", "msftconnecttest.com",
    # Google
    "googleusercontent.com", "googlevideo.com", "gvt1.com", "gvt2.com", "1e100.net", "google.com",
    "googleapis.com", "gstatic.com", "googlesyndication.com", "doubleclick.net",
    # Yahoo
    "yahoo.com", "yimg.com", "yahooapis.com", "yahoodns.net",
    # Cloudflare, Fastly and other CDNs
    "cloudflare.net", "cloudflare.com", "fastly.net", "fastlylb.net", "edgecastcdn.net", "llnwd.net",
    "llnw.net", "footprint.net", "cdn77.org", "b-cdn.net", "stackpathdns.com", "incapdns.net",
    "impervadns.net", "cdngc.net", "kxcdn.com", "jsdelivr.net", "facebook.com", "fbcdn.net",
})


# Software vendors' own update and download hosts: what they serve is the
# vendor's signed installer (BITS fetches Adobe's and Microsoft's updaters).
# User-content hosting (Dropbox, GitHub, Discord's CDN, OneDrive), which
# attackers do abuse, is deliberately not here.
SOFTWARE_UPDATE_HOSTS = frozenset({
    "ardownload.adobe.com", "ardownload2.adobe.com", "armmf.adobe.com", "download.adobe.com",
    "windowsupdate.com", "update.microsoft.com", "download.windowsupdate.com", "download.microsoft.com",
    "delivery.mp.microsoft.com", "officecdn.microsoft.com", "dl.delivery.mp.microsoft.com",
    "dl.google.com", "edgedl.me.gvt1.com", "download.mozilla.org", "archive.mozilla.org",
    "swcdn.apple.com", "swdist.apple.com", "javadl.oracle.com", "javadl-esd-secure.oracle.com",
    "sdlc-esd.oracle.com",
    "downloads.dell.com", "download.nvidia.com", "download.lenovo.com", "zoom.us",
})


def is_software_update_host(name: str) -> bool:
    """Whether ``name`` is (a subdomain of) a software vendor's update host."""
    labels = [part for part in str(name or "").strip(".").lower().split(":")[0].split(".") if part]
    return any(".".join(labels[i:]) in SOFTWARE_UPDATE_HOSTS for i in range(max(0, len(labels) - 1)))


def is_cdn_domain(name: str) -> bool:
    """Whether ``name`` (any label depth) belongs to a CDN / cloud front door."""
    labels = [part for part in str(name or "").strip(".").lower().split(".") if part]
    return any(".".join(labels[i:]) in CDN_DOMAINS for i in range(max(0, len(labels) - 1)))


# Names of theirs that anyone can rent or fill: they say who owns the machines,
# not who runs what answers there.
_RENTED_DOMAINS = frozenset({
    "amazonaws.com", "cloudfront.net", "awsglobalaccelerator.com", "azureedge.net", "azurefd.net", "trafficmanager.net",
    "azure.com", "windows.net", "googleusercontent.com", "storage.googleapis.com", "firebasestorage.googleapis.com",
    "script.google.com", "onedrive.live.com", "graph.microsoft.com", "fastly.net", "fastlylb.net", "b-cdn.net", "cdn77.org",
    "stackpathdns.com", "kxcdn.com", "jsdelivr.net", "cloudflare.net",
})


def is_vendor_domain(name: str) -> bool:
    """Whether ``name`` belongs to a big software, search or content company
    that answers there itself, or to a vendor's update service."""
    labels = [part for part in str(name or "").strip(".").lower().split(":")[0].split(".") if part]
    ends = {".".join(labels[i:]) for i in range(max(0, len(labels) - 1))}
    return bool(ends & (CDN_DOMAINS | SOFTWARE_UPDATE_HOSTS)) and not ends & _RENTED_DOMAINS


def is_vendor_address(address: str) -> bool:
    """Whether an address belongs to such a company whatever its name: Apple
    has the whole of 17.0.0.0/8 (IANA's registry of IPv4 addresses)."""
    return address.startswith("17.")


# Resolvers that anybody may use, as those who run them publish the addresses.
PUBLIC_RESOLVERS: dict[str, str] = {
    "8.8.8.8": "Google", "8.8.4.4": "Google", "2001:4860:4860::8888": "Google", "2001:4860:4860::8844": "Google",
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "2606:4700:4700::1111": "Cloudflare", "2606:4700:4700::1001": "Cloudflare",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "2620:fe::fe": "Quad9", "2620:fe::9": "Quad9",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS", "2620:119:35::35": "OpenDNS", "2620:119:53::53": "OpenDNS",
    "4.2.2.1": "Level 3", "4.2.2.2": "Level 3", "4.2.2.3": "Level 3", "4.2.2.4": "Level 3", "4.2.2.5": "Level 3", "4.2.2.6": "Level 3",
    "64.6.64.6": "Verisign", "64.6.65.6": "Verisign", "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard",
}

# Domains under which anybody gets a name for the address he has right now: the
# providers of dynamic DNS in the Public Suffix List (version of 2025-04-07).
_DYNAMIC_DNS = frozenset("""
    3utilities.com accesscam.org ath.cx better-than.tv blogdns.com blogdns.net blogdns.org blogsyte.com bounceme.net brasilia.me buyshouses.net
    cable-modem.org camdvr.org casacam.net cechire.com ciscofreak.com collegefan.org couchpotatofries.org damnserver.com ddns.me ddns.net
    ddnsfree.com ddnsgeek.com ddnsking.com ddnss.de ddnss.org dedyn.io ditchyourip.com dnsalias.com dnsalias.net dnsalias.org dnsdojo.com
    dnsdojo.net dnsdojo.org dnsfor.me dnsiskinky.com dnsking.ch dnsup.net does-it.net doesntexist.com doesntexist.org dontexist.com dontexist.net
    dontexist.org duckdns.org dvrcam.info dvrdns.org dy.fi dyn-ip24.de dyn-o-saur.com dyndns-at-home.com dyndns-at-work.com dyndns-blog.com
    dyndns-free.com dyndns-home.com dyndns-ip.com dyndns-mail.com dyndns-office.com dyndns-pics.com dyndns-remote.com dyndns-server.com
    dyndns-web.com dyndns-wiki.com dyndns-work.com dyndns.biz dyndns.info dyndns.org dyndns.tv dyndns.ws dyndns1.de dynns.com dynserv.org
    dynu.net dynv6.net eating-organic.net endofinternet.net endofinternet.org est-a-la-maison.com est-a-la-masion.com est-le-patron.com
    est-mon-blogueur.com fantasyleague.cc firewall-gateway.com firewall-gateway.de firewall-gateway.net forumz.info freeddns.org freeddns.us
    ftpaccess.cc game-host.org game-server.cc geekgalaxy.com getmyip.com giize.com gleeze.com golffan.us gotdns.ch gotdns.com gotdns.org
    health-carereform.com hicam.net home-webserver.de homedns.org homeftp.net homeftp.org homeip.net homelinux.com homelinux.net homelinux.org
    homesecuritymac.com homesecuritypc.com homeunix.com homeunix.net homeunix.org hopto.me hopto.org ilovecollege.info is-a-geek.com
    is-a-geek.net is-a-geek.org isa-geek.com isa-geek.net isa-geek.org kicks-ass.net kicks-ass.org kozow.com loginto.me loseyourip.com
    merseine.nu mine.nu mlbfan.org mmafan.biz my-firewall.org my-gateway.de my-router.de myactivedirectory.com myddns.rocks mydissent.net
    myeffect.net myfirewall.org myftp.biz myftp.org myhome-server.de myiphost.com mymediapc.net myphotos.cc mypi.co mypsx.net
    mysecuritycamera.com mysecuritycamera.net mysecuritycamera.org myvnc.com mywire.org nerdpol.ovh net-freaks.com nflfan.org nhlfan.net
    no-ip.biz no-ip.ca no-ip.co.uk no-ip.info no-ip.net no-ip.org noip.me noip.us now-dns.net now-dns.org nsupdate.info ntdll.top
    office-on-the.net onthewifi.com ooguy.com ownip.net pgafan.net podzone.net podzone.org point2this.com pointto.us privatizehealthinsurance.net
    quicksytes.com read-books.org redirectme.net scrapping.cc securitytactics.com selfip.biz selfip.com selfip.info selfip.net selfip.org
    servebbs.com servebbs.net servebbs.org servebeer.com serveblog.net servecounterstrike.com serveexchange.com serveftp.com serveftp.net
    serveftp.org servegame.com servegame.org servehalflife.com servehttp.com servehumour.com serveirc.com serveminecraft.net servemp3.com
    servep2p.com servepics.com servequake.com servesarcasm.com shacknet.nu soundcast.me spdns.de spdns.eu spdns.org stuff-4-sale.org
    stuff-4-sale.us stufftoread.com sytes.net tcp4.me theworkpc.com thruhere.net tunk.org ufcfan.org unusualperson.com vpndns.net webhop.biz
    webhop.info webhop.me webhop.net webhop.org webredirect.org workisboring.com worse-than.tv x443.pw zapto.org
""".split())
_SECOND_LEVEL = frozenset({"com", "net", "org", "edu", "gov", "co", "ac", "mil", "or", "ne", "go", "gob", "gouv", "nom"})
# A hidden service's address (32 or, today, 56 letters and digits of base32; 16
# until 2021) in front of the name of a website that leads into Tor.
_TOR_GATEWAY = re.compile(r"(?:^|\.)(?=[a-z]*[2-7])(?:[a-z2-7]{56}|[a-z2-7]{16})\.(?=.*(?:(?<![a-z])tor|onion))")


@lru_cache(maxsize=65536)
def dynamic_dns_provider(name: str) -> str:
    """The provider's domain that a dynamic name is under, "" for any other
    name and for the provider's own hosts."""
    labels = name.strip(".").lower().split(".")
    for at in range(1, len(labels)):
        if ".".join(labels[at:]) in _DYNAMIC_DNS:
            return "" if labels[at - 1] in ("www", "checkip", "members", "update") else ".".join(labels[at:])
    return ""


@lru_cache(maxsize=65536)
def registered_domain(name: str) -> str:
    """The part of a name that somebody holds: ``example.co.uk`` for
    ``www.example.co.uk``, ``pc7.ddns.net`` for a dynamic name."""
    labels = name.strip(".").split(".")
    provider = dynamic_dns_provider(name)
    keep = provider.count(".") + 2 if provider else 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 2
    return ".".join(labels[-keep:])


def tor_gateway(name: str) -> bool:
    """Whether ``name`` leads to a Tor hidden service through a website."""
    return bool(_TOR_GATEWAY.search(name))


def _under(name: str, domains: dict[str, str], skip: int = 0) -> str:
    """What ``domains`` say of the one that a name belongs to; ``skip`` labels
    stand in front of it at least."""
    labels = name.strip(".").lower().split(".")
    if labels[0] in ("www", "docs", "blog", "status", "dashboard"):  # the service's own pages
        return ""
    return next((domains[end] for end in (".".join(labels[i:]) for i in range(skip, len(labels) - 1)) if end in domains), "")


TUNNEL_REACHED, TUNNEL_AGENT, TUNNEL_ASKED = "Tunnel service reached", "Tunnel agent calls its service", "Tunnel service looked up"
# Services that give a host behind a firewall a name on the internet, by the
# domains that their program or their visitors ask for: the project "Living Off
# The Tunnels" (lottunnels.github.io) and the Public Suffix List, as of 2026.
_TUNNELS = {
    **dict.fromkeys(("trycloudflare.com", "cfargotunnel.com", "cftunnel.com", "argotunnel.com"), "Cloudflare Tunnel"),
    **dict.fromkeys(("ngrok-agent.com", "ngrok-cname.com", "ngrok.io", "ngrok.app", "ngrok.dev", "ngrok.pizza", "ngrok.pro", "ngrok-free.app",
                     "ngrok-free.dev"), "ngrok"),
    **dict.fromkeys(("devtunnels.ms", "tunnels.api.visualstudio.com"), "Microsoft dev tunnels"),
    **dict.fromkeys(("loca.lt", "localtunnel.me"), "localtunnel"), **dict.fromkeys(("localhost.run", "lhr.life"), "localhost.run"),
    **dict.fromkeys(("localto.net", "localtonet.com"), "LocaltoNet"), **dict.fromkeys(("localxpose.io", "loclx.io"), "LocalXpose"),
    **dict.fromkeys(("pagekite.me", "pagekite.net"), "PageKite"), **dict.fromkeys(("pinggy.io", "pinggy.link"), "Pinggy"),
    **dict.fromkeys(("playit.gg", "ply.gg", "playit.plus"), "playit.gg"), **dict.fromkeys(("portmap.io", "portmap.host"), "Portmap.io"),
    **dict.fromkeys(("packetriot.net", "pktriot.net"), "Packetriot"), **dict.fromkeys(("telebit.io", "telebit.app", "telebit.cloud"), "Telebit"),
    **dict.fromkeys(("cpolar.cn", "cpolar.top"), "cpolar"), **dict.fromkeys(("btunnel.in", "btunnel.co.in"), "BTunnel"),
    "serveo.net": "Serveo", "bore.pub": "bore", "tunnelmole.net": "Tunnelmole", "tunnelto.dev": "tunnelto", "zrok.io": "zrok", "jprq.io": "jprq",
    "loophole.site": "Loophole", "natappfree.cc": "NATAPP", "opentunnel.xyz": "OpenTunnel", "sharedwithexpose.com": "Expose",
    "staqlab-tunnel.com": "StaqLab Tunnel", "pitunnel.com": "PiTunnel", "gsocket.io": "Global Socket", "sshx.io": "sshx", "tmate.io": "tmate",
    "upterm.dev": "upterm", "ssh-j.com": "SSH-J",
}
# Where anybody puts pages and files under a name of his own, for nothing: from
# the same list.
_FREE_SITES = {
    "pages.dev": "Cloudflare Pages", "workers.dev": "Cloudflare Workers", "r2.dev": "Cloudflare R2", "github.io": "GitHub Pages",
    "githubusercontent.com": "GitHub", "gitlab.io": "GitLab Pages", "netlify.app": "Netlify", "vercel.app": "Vercel", "web.app": "Firebase",
    "firebaseapp.com": "Firebase", "herokuapp.com": "Heroku", "onrender.com": "Render", "repl.co": "Replit", "replit.app": "Replit",
    "replit.dev": "Replit", "surge.sh": "Surge", "deno.dev": "Deno", "fly.dev": "Fly.io", "up.railway.app": "Railway", "webflow.io": "Webflow",
    "bitbucket.io": "Bitbucket", "pythonanywhere.com": "PythonAnywhere", "blogspot.com": "Blogger", "wixsite.com": "Wix",
    "azurewebsites.net": "Azure", "azurestaticapps.net": "Azure", "hf.space": "Hugging Face",
}


# What only the program asks for that keeps such a tunnel open.
_NGROK_AGENT = re.compile(r"^(?:tunnel|connect)\.(?:[a-z]{2}\.)?ngrok\.com$")
_AGENT = re.compile(rf"(?:^|\.)(?:argotunnel\.com|cftunnel\.com|ngrok-agent\.com|tunnels\.api\.visualstudio\.com)$|{_NGROK_AGENT.pattern}")


@lru_cache(maxsize=65536)
def tunnel_service(name: str) -> str:
    """The service through which ``name`` leads to a host behind a firewall, ""
    for any other name."""
    return _under(name, _TUNNELS) or ("ngrok" if _NGROK_AGENT.match(name.lower()) else "")


def tunnel_finding(names: Iterable[str], reached: bool, amount: str) -> tuple[str, str, str]:
    """(severity, title, text) of a host that asked for names of one tunnel
    service. The agent of a tunnel keeps a connection to its service, through
    which strangers come in; anybody else visits a host behind such a tunnel."""
    asked = list(dict.fromkeys(names))
    service = tunnel_service(asked[0])
    shown = ", ".join(asked[:3]) + (f" +{len(asked) - 3:,}" if len(asked) > 3 else "")
    if any(_AGENT.search(name.lower()) for name in asked):
        return ("high" if reached else "warning"), TUNNEL_AGENT, f"{service} brings the visitors of a public name to this host: {shown}; {amount}"
    return ("warning" if reached else "low"), TUNNEL_REACHED, f"{shown}, by which {service} leads to a host behind a firewall; {amount}"


def tunnels_in(row: dict[str, object]) -> set[str]:
    """The tunnel services that a finding names."""
    details = str(row.get("details") or "")
    return {service for service in {*_TUNNELS.values()} if service in details}


def anybodys_site(name: str) -> str:
    """The service at which anybody gets a name like this one within a minute:
    a tunnel, or free space for pages and files. "" for any other name."""
    return tunnel_service(name) or _under(name, _FREE_SITES, 1)


# Services that ATT&CK names for data left with them (T1567.002, .003 and .004,
# versions of 2026): cloud storage, text storage sites and webhooks.
_DROP_SITES = {
    **dict.fromkeys(("dropbox.com", "dropboxapi.com", "drive.google.com", "docs.google.com", "onedrive.live.com", "1drv.com", "1drv.ms", "mega.nz",
                     "mega.co.nz", "s3.amazonaws.com", "aliyuncs.com", "wasabisys.com", "pcloud.com", "4shared.com", "huggingface.co"), "T1567.002"),
    "pastebin.com": "T1567.003",
    **dict.fromkeys(("hooks.slack.com", "discord.com", "discordapp.com", "webhook.site"), "T1567.004"),
}
_S3_REGION = re.compile(r"(?:^|\.)s3[.-][a-z0-9-]+\.amazonaws\.com$")


def drop_site(name: str) -> str:
    """The technique of leaving data with ``name``, a service where anybody can
    do so; "" for any other."""
    labels = name.strip(".").lower().split(".")
    found = next((_DROP_SITES[end] for end in (".".join(labels[i:]) for i in range(len(labels))) if end in _DROP_SITES), "")
    return found or ("T1567.002" if _S3_REGION.search(name.lower()) else "")
