```text
 ██████╗  ██████╗  █████╗ ██████╗ ██████╗ ███████╗██████╗
 ██╔══██╗██╔════╝ ██╔══██╗██╔══██╗██╔══██╗██╔════╝██╔══██╗
 ██████╔╝██║      ███████║██████╔╝██████╔╝█████╗  ██████╔╝
 ██╔═══╝ ██║      ██╔══██║██╔═══╝ ██╔═══╝ ██╔══╝  ██╔══██╗
 ██║     ╚██████╗ ██║  ██║██║     ██║     ███████╗██║  ██║
 ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝ ICS/OT
```

# Pcapper: point it at a PCAP, get the story

![CI](https://github.com/SackOfHacks/pcapper/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-0B7285)
![License](https://img.shields.io/badge/license-MIT-6C757D)
![OT/ICS](https://img.shields.io/badge/ot%2Fics-ready-3D5A80)

Somebody hands you a capture and wants to know what happened. You could open it in Wireshark and start scrolling. Or you could do this:

```bash
pcapper capture.pcap --overview
```

Pcapper reads the file, tells you how bad it is, shows you why and hands you the next command to run. There are 125 reports in the box, for the office network **and** the plant floor. It knows Kerberos and Cobalt Strike certificates. It also knows what it means when some random workstation forces a coil on your PLC.

## See it work

This is a real infection, a public sample from malware-traffic-analysis.net. Hancitor, Ficker Stealer and Cobalt Strike, all in one 15,105 packet capture. One command, and this is the top of the report:

```text
OVERVIEW · 2021-05-13-Hancitor-traffic-with-Ficker-Stealer-and-Cobalt-Strike.pcap
════════════════════════════════════════════════════════════════════════════════
  CRITICAL  10 findings · all name 10.0.0.101
            IT/enterprise capture · 15,105 packets · 9.91 MB · 19m 21s · 86 hosts (3 internal, 83 public)
            2021-05-13T21:55:36Z → 22:14:56Z
  DC        domain controller 10.0.0.2 stands in 1 finding

What happened ──────────────────────────────────────────────────────────────────
  Hosts: 10.0.0.101 (desktop-ugsxclb.local, Windows 10 or 11), 10.0.0.2 (battleax-dc.sunbattleaxes.com), 1 other of the
  network that hardly speaks and 83 public ones.
  The largest part of the data: 3.32 MB from 104.117.244.34 (bcbolt446c5271-a.akamaihd.net) to 10.0.0.101 over HTTPS.
  21:56:29Z  10.0.0.101 got a file from 99.192.178.36 (dev.springbreaklife.com): file hidden by encoding, an Office
             document with a macro as Base64 in grudging.php of…
  21:57:29Z  10.0.0.101 asked 54.235.83.248 (api.ipify.org) for its own address
  21:57:29Z  10.0.0.101 called 4 hosts: program poses as a browser, 10.0.0.101 names Windows 7 to api.ipify.org,
             chnicallimigue.com
  21:57:33Z  10.0.0.101 called 95.47.161.162 (chnicallimigue.com): regular HTTP check-ins with a public host (every
             120.4 s, 9 times in 16m 05s), computer name sent to a public web server
  21:57:34Z  10.0.0.101 called 103.207.42.11: certificate of an attack tool (Cobalt Strike's default certificate),
             regular HTTP check-ins with a public host, regular TLS check-ins with a public host
  21:57:35Z  10.0.0.101 got a file from 8.211.5.232 (57umant.ru): executable received from a public host, 6huy67tgk.exe
             (EXE/DLL program, HTTP, 57umant.ru)
  21:57:36Z  10.0.0.101 called 92.62.115.177 (sweyblidian.com): regular attempts to reach a public host, every 14.4 s,
             73 times in 17m 17s: refused on TCP/80, sweyblidian.com
  10.0.0.101 looks infected.
  Encrypted: 76% of the data (HTTPS, QUIC) and 58% of the RPC calls. Only who, when and how much can be seen of it.
```

The poisoned document, the malware asking for its own address, the C2 server with its heartbeat, the Cobalt Strike certificate, the stealer it pulls in. In order, with the time and the hosts. Right below it come the findings, each with its proof. Want everything that one machine did? `--timeline -ip 10.0.0.101`. Go get a coffee, you've earned it.

## Now do the plant floor

Most PCAP tools see port 502 and tell you "Modbus". Great, thanks. Pcapper tells you who wrote what to which PLC, and whether the PLC took it:

```text
MODBUS · modbus.pcap
════════════════════════════════════════════════════════════════════════════════
  MEDIUM    1 finding · writes or probing to check
            6 Modbus packets · 50.0 ms · 2021-01-01T00:00:00Z
            1 client -> 1 device · 3 requests · 1 write

Findings ───────────────────────────────────────────────────────────────────────
  MEDIUM    Coils written over Modbus  192.168.10.50 -> 192.168.10.10  T1692.001 Unauthorized Message: Command Message
            2021-01-01T00:00:00Z  coil 3: on, unit 1; accepted
```

That one is from `tests/data/modbus.pcap` in this repo, so you can run it yourself (I cut the report off after the findings).

It speaks Modbus, DNP3, IEC-104, S7, CIP and EtherNet/IP, PROFINET, IEC 61850 (MMS, GOOSE, SV), BACnet, OPC UA, OPC Classic, FINS, MELSEC, HART-IP, C37.118 and a pile of others, 45 plant protocols in all. And it knows the TRITON malware when it sees it talk to a safety controller. Someone moved S7 to port 10203? It checks the busy ports for that and tells you.

## Get it

```bash
git clone https://github.com/SackOfHacks/pcapper.git
cd pcapper
pip install .            # or: pipx install .
```

You need Python 3.9 or newer. Runs on Windows, Linux and macOS.

Some extras are worth having around: `tshark` for `--decrypt`, `suricata` for `--suricata`, and Npcap (Windows) or libpcap for `--bpf`. `pcapper --self-check` tells you what's there.

## The good stuff

**Hunt.** Beacons, exfil, scans, tunnels, lateral movement, leaked credentials, malware behind an encoding, JA3/JA4 fingerprints. Every finding says who did what to whom, when, and whether it worked, with the ATT&CK technique where one fits.

**Learn what normal looks like.** Run `--baseline` on a quiet day. It records who talks to who, how often they poll and which commands they send. Run `--baseline-diff` on a bad day and get a list of everything that changed.

**Take things out.** Carve files, decrypt TLS and SSH with a key log, pull credentials, or turn a VoIP call back into a WAV you can listen to (G.711 calls).

**Throw a folder at it.** `-summarize` turns a stack of captures into one report. Something that shows up in five files is listed once.

**Go big.** Pcapper reads the capture once, no matter how many analyses you ask for, and on Linux and macOS it spreads the work over your CPU cores. Millions of packets are fine. Add `-v` and it tells you up front how long the read will take.

**Hand it over.** Export to JSON, CSV or SQLite, or build a case directory that records who ran what, when, on which file, with all the hashes.

## Pick your weapon

| You want to... | Run |
| --- | --- |
| Know what you're looking at | `--overview` |
| Find out how bad it is | `--threats --compromised` |
| Hunt C2 and beacons | `--beacon --dns --tls --quic` |
| Find malware and what it brought | `--malware --files --obfuscation` |
| Catch tunnels and proxies | `--vpn --socks --dns --icmp` |
| Find what left the building | `--exfil --files --ftp --http --aim --email` |
| See whose credentials got burned | `--creds --kerberos --ldap --ntlm --domain` |
| Follow one host around | `--timeline -ip 10.0.0.5` |
| Track lateral movement | `--smb --rpc --wmi --winrm --rdp` |
| Check who's been touching the PLCs | `--ot-commands --control-loop --safety` |
| Look at building automation and meters | `--knx --lontalk --bacnet --dlms --c1222` |
| Compare today with a good day | `--baseline`, then `--baseline-diff X.baseline.json` |
| Listen in on phone calls | `--voip` (`--voip-out DIR` saves the audio) |
| Map it to ATT&CK | `--mitre` |
| Get a second opinion from an IDS | `--suricata` |
| Build an evidence pack | `--json --csv --sqlite --case-dir` |

Mix them however you like:

```bash
pcapper capture.pcap --threats --timeline -ip 10.0.0.5
pcapper -summarize day1.pcap day2.pcap day3.pcap --overview
pcapper plant.pcap --modbus --s7 --ot-commands --safety -v
pcapper capture.pcap --threats --json out/results.json --case-dir case-001
```

A target can be a file, a folder (`-r` goes through the subfolders too) or a wildcard. Add `-v` when you want every row, every timestamp and all the evidence.

## Can you put it in a report?

Yes. I care a lot about that part. A tool that makes things up is worse than no tool, so these rules have tests behind them:

- **Clients are clients and servers are servers.** Roles come from who opened the connection. A server's reply won't turn it into a "client".
- **No scores, no "confidence".** A finding is something that happened, and the proof is on the next line. What was refused says so.
- **Times are per protocol.** One minute of Kerberos in an eight hour capture is reported as one minute.
- **Padding isn't data.** An empty ACK counts as zero bytes, even when Ethernet pads it.
- **Same capture, same report.** Run it again next year, on another machine, with the same version and options. You get the same bytes.

**Your evidence stays with you.** Online lookups (`-vt`, `--ip-geo`) only happen when you ask for them. They send public addresses, and `-vt` also hostnames and whole URLs, so think twice when the case is sensitive. Pcapper won't load a config file somebody planted in the evidence folder either.

**Heads up:** recovered passwords and tokens are printed in full, because finding them is the job. Use `--redact` if you're sharing your screen, and treat a case directory like the evidence it is.

## Read more

- **[Reference](docs/reference.md)**: every flag, [how to read a report](docs/reference.md#reading-a-report), [baselines](docs/reference.md#baselines), [large captures](docs/reference.md#large-captures), [files, streams and decryption](docs/reference.md#files-streams-and-decryption), [your own indicators and rules](docs/reference.md#your-own-indicators-and-rules), [exports and cases](docs/reference.md#exports-and-cases), [configuration and plugins](docs/reference.md#configuration-logging-plugins), and [what a capture can't show](docs/reference.md#what-a-capture-cant-show)
- **[Changelog](CHANGELOG.md)**: what's new
- **[Security](SECURITY.md)**: how to report a vulnerability

## Development

```bash
pip install -e ".[dev]"
ruff check --select F pcapper tests
pytest -q
```

Found a bug, or a capture that trips it up? [Open an issue](https://github.com/SackOfHacks/pcapper/issues). Please don't attach captures from a real network. Want to send a fix? Start with [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE). Happy hunting!
