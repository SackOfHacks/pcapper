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

Pcapper reads the file, tells you how bad it is, shows you why and hands you the next command to run. There are 120+ analyses in the box, for the office network **and** the plant floor. It knows Kerberos and Cobalt Strike certificates. It also knows what it means when some random workstation forces a coil on your PLC.

## See it work

This is a real infection, a public sample from malware-traffic-analysis.net. Hancitor, Ficker Stealer and Cobalt Strike, all in one 15,105 packet capture. One command, and this is the whole report:

```text
OVERVIEW · 2021-05-13-Hancitor-traffic-with-Ficker-Stealer-and-Cobalt-Strike.pcap
════════════════════════════════════════════════════════════════════════════════
  HIGH      active threat indicators: prioritize investigation now
            IT/enterprise capture · 15,105 packets · 19m 21s · 93 hosts (4 internal, 84 public)
            2021-05-13T21:55:36Z → 22:14:56Z
            why: 3 critical/high threat detections

Findings ───────────────────────────────────────────────────────────────────────
  CRITICAL  Known-malicious TLS certificate observed           103.207.42.11 -> 10.0.0.101
            Certificates · high confidence · Certificate(s) matching a known-malicious IOC: Cobalt Strike default…
  HIGH      Periodic HTTP check-in behavior                    10.0.0.101 -> 103.207.42.11  T1071.001 Web Protocols
            HTTP · high confidence · 10.0.0.101->103.207.42.11 GET /ca count=18 period=60.3s score=1.0…
  HIGH      Executable payload downloaded                      8.211.5.232 -> 10.0.0.101
            Malware · high confidence · EXE/DLL executable delivered over HTTP from 8.211.5.232
  MEDIUM    3 beacon-like flows detected                       10.0.0.101 -> 92.62.115.177
            Beacon · high confidence · Periodic communication patterns may indicate C2 or scheduled tasks. Top flows…
  MEDIUM    High-entropy payloads on non-encrypted ports       99.192.178.36 -> 10.0.0.101
            Obfuscation · high confidence · 110 hit(s) across 25 suspicious session(s); 1275370 suspicious payload…
  MEDIUM    Connections retried to a closed or silent service  10.0.0.101 -> 92.62.115.177
            TCP · high confidence · 10.0.0.101 -> 92.62.115.177:80 (363 SYN, refused with 287 RST, over 17m): a dead…

Deep dives (auto-run) ──────────────────────────────────────────────────────────
  MODULE   RESULT                                      TOP FINDING
  threats  7 detections · 3 critical/high              Certificates: Known-malicious TLS certificate observed
  files    8 detections · 16 artifacts · 2 executable  File artifacts=16 across protocols: HTTP(16).

Traffic ────────────────────────────────────────────────────────────────────────
  Protocols:  HTTPS 67%, HTTP 20%, LDAP 2%, SMB 2%, DNS 2%, Kerberos 2%, ARP 1%, RPC <1%, +5 more
  Services:   HTTPS (73 hosts), HTTP (8 hosts), DHCP (1 host), DNS (1 host), Kerberos (1 host), LDAP (1 host), +5 more

Next ───────────────────────────────────────────────────────────────────────────
  pcapper <capture> --threats                     every detection, ranked, with its evidence
  pcapper <capture> --hostdetails -ip 10.0.0.101  the host the findings name most
  pcapper <capture> --timeline -ip 10.0.0.101     its activity in time order

  -v adds  threat hunt highlights · forensics highlights · recommended actions · likely benign · hosts · +6 more
```

The C2 server, the malware download, the infected machine and where to dig next. Go get a coffee, you've earned it.

## Now do the plant floor

Most PCAP tools see port 502 and tell you "Modbus". Great, thanks. Pcapper tells you who wrote what to which PLC:

```text
MODBUS · modbus.pcap
════════════════════════════════════════════════════════════════════════════════
  HIGH      1 finding · state-changing commands: confirm an authorized master and change window
            6 Modbus packets · 396 B · 0.05s
            1 master -> 1 server · unit 1 · 2 reads / 1 write / 0 exceptions

Findings ───────────────────────────────────────────────────────────────────────
  HIGH      Modbus Coil Force (output manipulation)  192.168.10.50 -> 192.168.10.10  T0831 Manipulation of Control
            2021-01-01T00:00:00Z  Write Single Coil to unit 1: 1 accepted [coil[3] value=0xff00]
```

That one is from `tests/data/modbus.pcap` in this repo, so you can run it yourself (I cut the report off after the findings).

It speaks Modbus, DNP3, IEC-104, S7, CIP and EtherNet/IP, PROFINET, IEC 61850 (MMS, GOOSE, SV), BACnet, OPC UA, OPC Classic, FINS, MELSEC, HART-IP, C37.118 and a pile of others. Someone moved S7 to port 10203? It checks the busy ports for that and tells you.

## Get it

```bash
git clone https://github.com/SackOfHacks/pcapper.git
cd pcapper
pip install .            # or: pipx install .
```

You need Python 3.9 or newer. Runs on Windows, Linux and macOS.

Some extras are worth having around: `tshark` for `--decrypt`, `suricata` for `--suricata`, and Npcap (Windows) or libpcap for `--bpf`.

## The good stuff

**Hunt.** Beacons, exfil, scans, tunnels, leaked credentials, obfuscated payloads, JA3/JA4 fingerprints. Findings carry their evidence, with the ATT&CK technique where one fits.

**Learn what normal looks like.** Run `--baseline` on a quiet day. It records who talks to who, how often they poll and which commands they send. Run `--baseline-diff` on a bad day and get a list of everything that changed.

**Take things out.** Carve files, decrypt TLS with a key log, pull credentials, or turn a VoIP call back into a WAV you can listen to (G.711 calls).

**Throw a folder at it.** `-summarize` turns a stack of captures into one report. Something that shows up in five files is listed once.

**Go big.** Pcapper reads the capture once, no matter how many analyses you ask for, and spreads the work over your CPU cores. Millions of packets are fine. It tells you up front how long the read will take.

**Hand it over.** Export to JSON, CSV or SQLite, or build a case directory with the provenance in it.

## Pick your weapon

| You want to... | Run |
| --- | --- |
| Know what you're looking at | `--overview` |
| Find out how bad it is | `--threats --ips --health` |
| Hunt C2 and beacons | `--beacon --dns --tls --quic` |
| Catch tunnels and proxies | `--vpn --socks` |
| Find what left the building | `--exfil --files --ftp --http --aim --email` |
| See whose credentials got burned | `--creds --kerberos --ldap --ntlm --domain` |
| Follow one host around | `--timeline -ip 10.0.0.5` |
| Track lateral movement | `--hostnames --services --smb --rdp --winrm` |
| Check who's been touching the PLCs | `--modbus --dnp3 --iec104 --s7 --ot-commands --safety` |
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

- **Clients are clients and servers are servers.** Roles come from the service port. A server's reply won't turn it into a "client".
- **Times are per protocol.** One minute of Kerberos in an eight hour capture is reported as one minute.
- **Padding isn't data.** An empty ACK counts as zero bytes, even when Ethernet pads it.
- **Same capture, same report.** Run it again next year, on another machine, with the same version and options. You get the same bytes.

**Your evidence stays with you.** Online lookups (`-vt`, `--ip-geo`) only happen when you ask for them, and only public addresses and hostnames get looked up. Pcapper won't load a config file somebody planted in the evidence folder either.

**Heads up:** recovered passwords and tokens are printed in full, because finding them is the job. Use `--redact` if you're sharing your screen, and treat a case directory like the evidence it is.

## Read more

- **[Reference](docs/reference.md)**: every flag, with details on [baselines](docs/reference.md#baselines), [large captures](docs/reference.md#large-captures), [decryption](docs/reference.md#decryption), [carving](docs/reference.md#stream-carving), [VoIP](docs/reference.md#phone-over-ip-voip), [IOC lists](docs/reference.md#ioc-enrichment), [configuration](docs/reference.md#configuration) and [plugins](docs/reference.md#plugins)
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
