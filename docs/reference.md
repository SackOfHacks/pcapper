# pcapper reference

What pcapper does and how to install it is in the [README](../README.md). This page is for looking things up: how to read a
report, how to choose what is read, what each report shows, and every limit there is.

- [Reading a report](#reading-a-report)
- [Choosing what is read](#choosing-what-is-read)
- [The reports](#the-reports): [enterprise](#enterprise-reports), [plant](#plant-reports), [notes on single reports](#notes-on-single-reports)
- [Several captures](#several-captures)
- [Large captures](#large-captures)
- [Plant protocols on other ports](#plant-protocols-on-other-ports)
- [Baselines](#baselines)
- [Your own indicators and rules](#your-own-indicators-and-rules)
- [Files, streams and decryption](#files-streams-and-decryption)
- [Exports and cases](#exports-and-cases)
- [Configuration, logging, plugins](#configuration-logging-plugins)
- [General flags](#general-flags)
- [Limits and other variables](#limits-and-other-variables)
- [What a capture can't show](#what-a-capture-cant-show)
- [What leaves your machine](#what-leaves-your-machine)

## Reading a report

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

- **The line under the title** has the grade of the worst finding and what it means. `OK` stands for no finding, `•` for a report
  that lists and doesn't judge, `–` for a capture without this protocol.
- **A finding** says what happened, `who did it -> to whom`, how often (`×3`) and which [ATT&CK](https://attack.mitre.org/)
  technique that is; beneath it when, and the proof. A weakness that nobody used, such as an old protocol version, has no technique.
- **Outcomes** are told apart: accepted, refused (and why), or no answer captured. What was refused is graded one step lower.
- **Each thing is told once.** Passwords are findings of `--creds`, files of `--files`, scans of `--scan`, check-ins of `--beacon`; the report
  on the protocol that carried them mentions them without counting them again. `--threats` lists the findings of all reports.
- **Tables** show the rows that matter most and say how many more there are. `-v` shows every row, every section, the evidence, and
  times to the microsecond.
- **Next** has the commands that lead on from here.
- Times are UTC. Packet numbers are those of Wireshark, also when only a part of the capture is read.
- The *client* is the end that opened the connection or asked, the *server* or *device* the end that answers, whichever way a packet
  travels.
- *Public* are the addresses of the internet, and those set aside for documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which stand
  for them in captures made for a lesson or with replaced addresses. No online service is asked about the latter.
- **Behind a web proxy** every connection ends at the proxy, inside the network. What a client is up to is judged by the site that it asks the proxy for, in clear HTTP and
  behind `CONNECT`: check-ins, certificates, files, passwords, uploads. The finding goes from the client to the proxy and names the site; the proxy itself, which only
  passes things on, isn't held responsible for them.

| Grade | When |
| --- | --- |
| CRITICAL | proven compromise, or damage done: malicious code in a safety controller, a device reset to factory settings |
| HIGH | a step of an attack that worked, or that has no innocent reading |
| MEDIUM | worth a look by itself: a value written to a controller, a script fetched from the internet |
| LOW | a weakness, or something small that failed |
| INFO | facts to know, only with `-v` |

Work on controllers is reported, whoever does it: pcapper can't know whose maintenance window it is. That is what
[baselines](#baselines) are for.

## Choosing what is read

| Flag | Limits every report to |
| --- | --- |
| `-ip ADDRESS` | the packets from, to or about an address: also inside a tunnel, in ARP, and in the DHCP messages that deal with it |
| `--bpf EXPR` | the packets that a capture filter lets through, as in tcpdump |
| `--time-start TIME`, `--time-end TIME` | a window of time (epoch seconds or ISO 8601) |

They can be combined, and the title of each report says what it is limited to: `HTTP · capture.pcap · only 10.0.0.5`. So does the
JSON export, under `limited_to`. For `--timeline`, `--hostdetails`, `--hostnames`, `--ip`, `--mac` and `--packet` the address is a question
instead, answered from the whole capture. `--pcapmeta`, `--suricata` and `--decrypt` always read the whole file and say so.

`-port`, `-name` and `-search` narrow the reports named in their help. `--packet N` shows one packet in hex.

## The reports

Without any flag pcapper prints what the capture is: packets, time span, interfaces, hashes and protocols. Every other report has a flag;
flags can be combined, and the capture is read once for all of them.

### Enterprise reports

| Flag | What it shows |
| --- | --- |
| `--aim` | AIM and ICQ: who wrote what to whom, logons, files sent. |
| `--arp` | ARP: which card answers for which address, poisoning, sweeps, addresses that nobody has. |
| `--beacon` | Beacons: regular check-ins with hosts outside, by HTTP, TLS, DNS or any port, with their rhythm. |
| `--certificates` | TLS certificates: who showed which to whom, and what is wrong with them. |
| `--compromised` | Hosts that look compromised and what speaks for it, in order of time, with the servers behind it, file hashes and accounts. |
| `--creds` | Credentials in clear text or open to guessing, from every protocol pcapper reads, with the server's answer to them. |
| `--ctf` | CTF flags: candidates in payloads and files, decoded through the usual encodings. |
| `--dhcp` | DHCP: who got which address, name and settings from which server, and what abuses it. |
| `--dns` | DNS: who asked whom for what, answers and failures, zone transfers, tunnels, poisoned answers. |
| `--dnsqueries` | Every DNS lookup (DNS, LLMNR, mDNS) with its answer: client, server, name, type, answers or error, each once with its count; -v lists every query with packet number, ID and response time. Works with -ip, -summarize, -vt and the exports. |
| `--domain` | Active Directory: domains, controllers, computers, accounts and their logons, policies fetched. |
| `--email` | Mail over SMTP, POP3 and IMAP: messages and whether the server took them, files with hashes, links, logons, forged senders. |
| `--encrypted-dns` | DNS over HTTPS, TLS and QUIC: who asks which server past the network's own. |
| `--exfil` | Data that left: large transfers to hosts outside, over what, how fast, and what they carried. |
| `--files` | Files carried by HTTP, SMB, FTP, TFTP, mail, NFS and OT protocols, with type, size and hash (filters: -ip, -name, -port, -search, -exe; actions: -extract, -view, -hash, -raw). |
| `--ftp` | FTP: sessions with account and outcome, transfers, commands and what the server made of them. |
| `--health` | Health of the network: segments lost and on which side, waiting times of the servers, full buffers, cycles of plant traffic, forged segments. |
| `--hostdetails` | All about one host (-ip or -name): identity, addresses, what it serves and uses, findings, files, fingerprints; filters -port and -search. |
| `--hostnames` | Host names and their addresses, from DNS, DHCP, NetBIOS, TLS, HTTP, SMB, OT protocols and others (filters: -ip, -name, -port, -search). |
| `--http` | HTTP: sites, programs, answers, uploads and downloads, attacks on web servers (filters: -ip, -name, -port, -search). |
| `--http2` | HTTP/2 in clear text: connections, upgrades, requests. |
| `--icmp` | ICMP: pings, routes traced, errors by cause, redirects, sweeps, tunnels. |
| `--ioc` | Your own indicators (--ioc-file) in the capture: addresses, names, links, hashes; who, when, how often. |
| `--ip` | The IP addresses seen with a MAC address (-mac; without it, every pair). |
| `--ips` | IP addresses: roles, names, systems, who talks to whom and how much (--ip-geo adds country and network). |
| `--kerberos` | Kerberos: which account asked which controller for which ticket and got it, failures, encryption, roasting, guessing. |
| `--ldap` | LDAP: logons with their outcome, what was searched for in the directory and what was changed. |
| `--mac` | The MAC addresses seen with an IP address (-ip; without it, every pair). |
| `--malware` | Malware: programs and scripts that came in, hidden ones among them, commands, gates of exploit kits. |
| `--mitre` | The findings of all reports by ATT&CK tactic and technique (Enterprise and ICS), with who did it and to whom. |
| `--netbios` | NetBIOS: names, groups and roles of Windows hosts, name conflicts, answers for names of others. |
| `--nfs` | NFS: exports, mounts and files with the server's answer, and who claims to be whom. |
| `--ntlm` | NTLM: who logged on where, with which account, version and outcome. |
| `--ntp` | NTP: time servers with stratum and source, clocks that are off, monlist and other abuse. |
| `--obfuscation` | Encoded and hidden data: what was decoded out of which message, and payloads that are no known protocol. |
| `--overview` | The capture at a glance: what it is, its hosts and their roles, the gravest findings, where to look next. |
| `--pcapmeta` | The capture file itself: hashes, damage, drops, cut packets, times, how it was made, interfaces, session keys. |
| `--powershell` | PowerShell: scripts and command lines the traffic carried, and remoting sessions. |
| `--protocols` | Protocols by packets, bytes and hosts, who speaks which to whom, and the report that reads each. |
| `--qos` | QoS: which DSCP, VLAN and Wi-Fi priorities are in use, by whom, and whether the network changes them. |
| `--quic` | QUIC: connections with version, server name and application. |
| `--rdp` | Remote Desktop: sessions with client, account, security and outcome. |
| `--routing` | Routing protocols (OSPF, IS-IS, BGP, RIP, EIGRP, VRRP, HSRP): routers, neighbours, routes, who is the gateway. |
| `--rpc` | DCE/RPC: who called which interface, services and tasks created, replication, forced logons. |
| `--scan` | Scans: who looked for hosts, ports or systems, how, and what was found open. |
| `--secrets` | Web tokens, forged ones among them, private keys, and texts behind Base64, hex or URL encoding. |
| `--services` | Services: which ports answered, with product and clients, and which are open to the internet. |
| `--sip` | Same as --voip. |
| `--sizes` | Packet sizes: their distribution by direction and protocol. |
| `--smb` | SMB: sessions, shares and files with the server's answer, signing, old versions, exploits. |
| `--snmp` | SNMP: agents and what they say they are, what was read and set by whom, traps, versions. |
| `--socks` | SOCKS: proxies and their clients, each connection with its target and outcome, hosts that dialled out to serve as a proxy. |
| `--ssdp` | SSDP/UPnP: devices and what they are, who searches for what, and its abuse. |
| `--ssh` | SSH: sessions with versions, algorithms and host keys, logon attempts, volume. |
| `--streams` | TCP streams: ends, state, duration, volume (-id N: one packet by packet; -established, -view, -port, -search). |
| `--strings` | Readable text in the traffic, by conversation: names, links, paths, addresses, messages. |
| `--suricata` | Run a local Suricata over the capture and show its alerts among the findings. |
| `--suricata-config PATH` | With --suricata: path of suricata.yaml. |
| `--suricata-eve-types LIST` | With --suricata: which kinds of eve events to read, separated by commas (alert,dns,http,tls,fileinfo,anomaly). |
| `--suricata-only-sid LIST` | With --suricata: only these signature numbers, separated by commas. |
| `--suricata-rules PATH` | With --suricata: path of a rules file. |
| `--suricata-strict` | With --suricata: end with an error when Suricata does. |
| `--suricata-suppress-sid LIST` | With --suricata: without these signature numbers, separated by commas. |
| `--syslog` | Syslog: devices, their messages by severity and program, logons they report. |
| `--tcp` | TCP: who connects to whom on which port, refused and unanswered connections. |
| `--teamviewer` | TeamViewer: hosts that run it, its servers, sessions. |
| `--telnet` | Telnet, rlogin, rsh and rexec: sessions with logon and outcome, commands typed, banners. |
| `--threats` | The findings of all reports in one list, worst first. |
| `--timeline` | What one host did and what was done to it, in time order, with the findings that name it (needs -ip). |
| `--tls` | TLS: server names, versions, ciphers, fingerprints, sessions refused (also --tlsm; filters: -ip, -name, -port, -search). |
| `--udp` | UDP: who sends what to whom on which port, services without an answer, amplification. |
| `--vlan` | VLANs: who sends in which, trunks, tags within tags. |
| `--vnc` | VNC: sessions with security type, outcome, desktop name; repeaters. |
| `--voip` | Calls over IP (SIP, Skinny, MGCP, MEGACO, IAX2, H.323; also --sip): who called whom and how it ended, registrations, sound, keys pressed, guessed extensions and passwords. |
| `--vpn` | VPNs and tunnels: IPsec, OpenVPN, WireGuard, PPTP, L2TP, GRE and others; who to whom, encrypted or not. |
| `--webrequests` | Web requests with their answers: an overview, or with -ip those of one host in full (-host: headers and body; filters: -post, -high, -search). |
| `--winrm` | WinRM: sessions with account, client, server and outcome, and commands where they are in clear. |
| `--wlan` | Wi-Fi: networks and their protection, stations, handshakes, refused logons, deauthentication, twins of an access point. |
| `--wmi` | WMI: programs started on other computers with command, result and what followed; services, registry, event subscriptions; what was asked for (also --wmic). |
| `--wmic` | Same as --wmi. |
| `--tlsm` | Same as --tls. |

### Plant reports

| Flag | What it shows |
| --- | --- |
| `--ads` | Beckhoff TwinCAT (ADS/AMS): devices, values read and written, state changes, routes added. |
| `--bacnet` | BACnet (building automation) over IP, Ethernet, MS/TP and ARCNET: devices, values written, devices restarted or silenced, programs and files. |
| `--bsap` | BSAP (Bristol, Emerson): signals read and written, programs loaded, with the answers. |
| `--c1222` | ANSI C12.22 smart meters: logons, tables read and written, procedures run, with the meter's answer. |
| `--cip` | CIP (Rockwell and others): tags written, programs loaded, mode changes and restarts, with the controller's answer. |
| `--coap` | CoAP: devices with their resources, who read, wrote or observed them, with values and refusals. |
| `--codesys` | CODESYS controllers: logons, programs loaded, start, stop and reset, values written, with the answer. |
| `--control-loop` | How the values of the process moved: who wrote which, where each stood before, writes far outside its range. |
| `--crimson` | Red Lion Crimson V3: devices with their model, who asked for it, and who sent them data. |
| `--csp` | Allen-Bradley CSP (AB/Ethernet, TCP 2222): who talks to whom; its messages are not public. |
| `--df1` | Allen-Bradley DF1 frames: PCCC commands to older controllers. |
| `--dlms` | DLMS/COSEM smart meters, also behind a gateway for their serial framing (HDLC): associations, objects read and written, supply disconnected, firmware, with the meter's answer. |
| `--dnp3` | DNP3: commands to outstations with their answer, restarts, files, clocks, reports turned off. |
| `--enip` | EtherNet/IP: devices and what they say they are, sessions, connections, I/O data. |
| `--ethercat` | EtherCAT: the slaves, what their master had them do (states, settings, files), and whether they took it. |
| `--fins` | Omron FINS: memory read and written, controllers stopped, programs, files, access rights. |
| `--genisys` | Genisys (rail signalling): controls sent to stations and what they indicate. |
| `--goose` | IEC 61850 GOOSE: publishers and their messages, changes of state, two senders for one message. |
| `--hart` | HART-IP: field devices with tag and type, commands that change them, with the answer. |
| `--honeywell` | Honeywell CDA: which hosts use its port; its messages are not public. |
| `--iccp` | ICCP/TASE.2 between control centres: commands to each other's points, tags, transfer sets, what each end says it is. |
| `--iec101-103` | IEC 60870-5-101/103 over IP: commands, setpoints and clock settings, by station. |
| `--iec104` | IEC 60870-5-104: commands and setpoints with the station's answer, interrogations, resets. |
| `--knx` | KNXnet/IP (building automation): group addresses with their values and who wrote them, devices programmed or restarted, scans of the bus and of devices, floods. |
| `--lldp` | LLDP, CDP and PROFINET DCP: devices with name, model, address and the port they are at. |
| `--lontalk` | LonTalk over IP (building automation): network variables and which nodes update them, nodes programmed or restarted. |
| `--melsec` | Mitsubishi MELSEC (MC protocol, MELSOFT): devices read and written, controllers started and stopped. |
| `--mms` | MMS, spoken by IEC 61850 substations: commands, settings and files with the device's answer, its reports, what it says it is. |
| `--modbus` | Modbus over TCP and UDP: registers and coils read and written by unit, with the answer; ranges polled, response times. |
| `--modicon` | Schneider UMAS (Modbus function 0x5A): programs, start and stop, reservations, values written. |
| `--mqtt` | MQTT: clients with their accounts, topics with who published and who received them, Sparkplug commands, what the broker refused. |
| `--niagara` | Niagara Fox (building automation): who speaks to which station, what each station is, what was changed. |
| `--opc` | OPC UA: servers with endpoints and security, sessions, values written, methods called. |
| `--opc-classic` | OPC Classic (DCOM): client programs and their servers, items read and written, with the server's answer. |
| `--ot-commands` | What changed a device, over all OT protocols: who, which device, what, and whether it was accepted. |
| `--ot-commands-config OT_COMMANDS_CONFIG` | With --ot-commands: JSON or YAML file with words of your own that make a request a change. |
| `--ot-commands-fast` | Like --ot-commands, but only for the most common control protocols. |
| `--ot-commands-sessions OT_COMMANDS_SESSIONS` | With --ot-commands: how many pairs of client and device are listed (default: 10). |
| `--pccc` | PCCC, the commands of older Allen-Bradley controllers, over CIP or DF1: values written, mode changes. |
| `--pcworx` | Phoenix Contact PC WORX: controllers with type, firmware and project, started and stopped. |
| `--powerlink` | Ethernet POWERLINK: nodes, cycles, states ordered, objects written, a second managing node. |
| `--prconos` | ProConOS (KW-Software, Phoenix Contact): controllers with type and project, started, stopped or loaded. |
| `--profinet` | PROFINET: controllers and devices, names and addresses set, records written, alarms, cyclic data. |
| `--ptp` | IEEE 1588 (PTP) time: clocks with their rank, who is master, masters that take over, jumps of the time. |
| `--rocplus` | Emerson ROC Plus: logons, parameters written, outputs switched, restarts, files, with the device's answer. |
| `--s7` | Siemens S7 (S7comm and S7comm-plus): what was read, written, started, stopped and loaded, and what the controllers answered. |
| `--safety` | Triconex safety controllers (TriStation, TSAA): what was read, written, started, stopped and loaded, what they answered, code of the TRITON malware. |
| `--srtp` | GE SRTP: memory read and written, programs loaded, modes changed, with the controller's answer. |
| `--sv` | IEC 61850 Sampled Values: streams with their rate, lost samples, samples that the merging unit didn't send. |
| `--synchrophasor` | Synchrophasors (IEEE C37.118): measuring devices, who receives their data, who turns it off. |
| `--xgt` | LS ELECTRIC XGT FEnet: variables read and written, with the values and the answer. |
| `--yokogawa` | Yokogawa Vnet/IP: which hosts use its port; its messages are not public. |

### Notes on single reports

What isn't obvious from the report itself:

**`--overview`** is the place to start: what kind of capture it is, what happened in it, the gravest findings, its hosts with their roles, and which report
to open next. "What happened" goes by time. Each step is one or more findings of MEDIUM or worse that say that somebody did something, in the words of the
report that proved them; the verb says who did it to whom, and nothing about intent: an administrator "runs something on" a computer as an intruder does. The
default view keeps the eight gravest steps, `-v` all. Which hosts look infected, attacked or like the attacker is judged as `--compromised` judges it. Without
a finding it says so, and that this doesn't prove that nothing happened.

**`--threats`** has the findings of all reports, worst first; within a grade, what touches a domain controller comes first.

**`--malware`** knows a session of Metasploit's Meterpreter by the header of its packets, over TCP or HTTP and also when the capture begins in the middle: key,
length and kind have to fit. Who sends the answers is the controlled computer. The content is encrypted. Two implants of Sliver that join as a pivot are known by
the signed keys they greet each other with, BPFDoor by the packet that wakes it.

**`--compromised`** calls a host compromised when one HIGH finding or two different MEDIUM ones accuse it, each showing an attacker's technique. It
tells hosts apart that are *infected*, that were *attacked*, and that *attack*. A password in clear text or an open service accuses nobody.
Neither does work on a controller, unless it is CRITICAL or comes from the internet. Hosts with a single sign are listed apart.

**`--mitre`** sorts those findings by tactic and technique. A technique is there because a report showed it, never because a word matched.

**`--timeline -ip ADDRESS`** puts together what the other reports know about one host: its lease, connections by peer and port, lookups, web
requests, files, logons, command lines, shares, changes to devices, and the findings that name it. `->` is what it did to a peer, `<-` what
came from there, `!` marks a peer that stands in a HIGH finding. The default view has the 60 events that say most, `-v` all of them.
`-categories "File Transfer,DNS"` picks kinds of events, `-not` leaves them out, `-categories false` lists them.

**`--beacon`** needs at least five check-ins over 40 seconds, two seconds or more apart and more regular than chance would make them.
Software that is known to call home regularly is named as such. Each capture is judged by itself.

**`--scan`** tells a port scan from 15 ports of one host that were tried in vain, a sweep from 10 hosts tried in vain on one port, and
probes with flags that no connection has (NULL, FIN, Xmas) from five ports on. A slower or smaller scan isn't told.

**`--arp`** calls it poisoning when a card insists on an address that belongs to another, or tells two hosts in turn that it is the other one.
Routers that answer for many addresses, clusters and virtual addresses are not.

**`--creds`** shows what a protocol sent in clear, with the server's answer: a password that worked is graded higher than one that was refused, one
of a privileged account or one that crossed the internet highest. Hashes that can be guessed offline (NTLM, Kerberos, SIP, SNMPv3 and others) come as
lines that hashcat reads, where the capture holds all of it. HTTP/2 in clear text, gRPC among it, is read like HTTP/1.1, and tokens of well-known services
(GitHub, GitLab, Slack, Discord, Telegram, Stripe, SendGrid, npm, AWS) are known by their form. Secrets are shown; `--redact` masks them.

**`--files`** names a file by its bytes, not by its name: a program called `.jpg`, one encoded in Base64 or XOR, or a script without an extension is a
finding. It looks into ZIP archives for programs and scripts, and says when a program is damaged, so that Windows doesn't run it as it is; malware has a loader for that.
What comes from a tunnel service or from free space for pages, where anybody gets a name within a minute, weighs more. What a proxy of the network
fetched counts as coming from the site that it was asked for.

**`--http`** looks at what a program tells web servers outside: the computer's own name, the output of `systeminfo`, the same data to one website after
another, raw bytes or a single field of hex digits where a browser sends a form. Malware does that, and now and then a careless program: MEDIUM means look at it.
A host that gets web requests back over a connection which it opened itself, and then makes them, serves somebody outside as a proxy.
"Share on a public web server opened" is Windows itself, by WebDAV: somebody opened a path like `\\host@80\folder`, or a shortcut to it.

**`--http`, `--tls`, `--hostnames`** read messages over as many packets as they take. JA3 and JA4 are fingerprints of client programs, not proof of
one.

**`--hostnames`** weighs its sources: a name that a host gives itself, as over DHCP or NetBIOS, counts more than one that others use for it.

**`--ot-commands`** has everything that changed a device over any plant protocol: who, which device, what, and whether it was accepted. With
`--ot-commands-config FILE` words of your own make a request a change:

```json
{"write_markers": ["calibrate"], "protocol_markers": {"MODBUS": ["Diagnostics"]}}
```

**`--control-loop`** needs to have seen a value ten times before it says that a write lies far outside its range.

**`--bacnet`** writes devices behind a router as `net 3/108`: station 108 of network 3.

**`--cip`** finds program downloads in the services of the controller's project: it shows the project's name, what was created, and for how long the
controller stood.

**`--ethercat`**: "no slave took it" means that the frame came back with a working counter of zero.

**`--safety`** reads TriStation as Triconex tools speak it, and knows the code of the TRITON malware by its instructions.


**`--icmp`** tells a tunnel by answers that hold what no request sent. The shell of the backdoor BPFDoor it reads: the orders are in clear, what they printed is
under a key that is known.

**`--socks`** knows a proxy by its handshake, on any port. One that called its user itself hands its network on, as a hacked computer does. EarthWorm has a
greeting of its own for that, so it is named even when nobody used it while the capture ran.

**`--dns`, `--dnsqueries`** answer who asked whom for what, and what came back. Findings of `--dns`: data tunnelled through names and answers (iodine and
dnscat2 by their protocol, however little goes through),
domains made up by an algorithm, fast flux, script code in TXT records, forged answers, hosts that pose as any name over LLMNR or mDNS, zone
transfers with their outcome, other protocols on port 53, name servers on another port (over UDP, once a question and its answer prove one). `--dnsqueries` lists each lookup once with its count and the address it led to; `-v`
lists every query with packet number, ID and the wait. `no response` means that none was captured, `(no query)` that the question is not in the capture.

**`--encrypted-dns`** knows a resolver by the application the client names, by port 853, or by its public name or address. A private server under an
ordinary name can't be told from a website.

**`--quic`** proves a connection by its first packet, whose key anyone can derive, on any port. What comes after stays sealed.

**`--exfil`** weighs what a host sends to a server outside: uploads from 50 KB on, at least three times what came back. The grade follows what is unusual
about it: no known protocol, an address instead of a name, a service where anybody can leave files, the size, its share of all the host sends.
Tunnels through DNS and ICMP are told by `--dns` and `--icmp`, uploads over FTP by `--ftp`.

**`--obfuscation`** looks for code behind an encoding (Base64, hexadecimal, percent and character codes, GZIP, one inside the other) in every text that was
transferred, and says what comes out without printing it. High entropy alone is no finding: pictures and archives have it too.

**`--email`** has each mail with its outcome, files and links, and looks into the files: a macro in a document, a program in an archive, a script in a
OneNote file. A mail is forged when a server's check failed or two hints agree. Of mail inside TLS it tells the connections.

**`--voip`** tells calls with how they ended and whether a logon was asked for. `--voip-out` writes the sound of G.711 calls; other codecs are named.

**`--kerberos`** has the account's name from the domain controller's answer. A ticket itself names nobody: it is known again by its first bytes, so its
account is empty when the capture lacks the answer that handed it out.

**`--ntlm`** finds logons in SMB, RPC, LDAP, HTTP, mail and SQL Server, on any port. "Passed on to another server" needs both connections in the capture.

**`--ldap`** follows each connection: logons, searches with how much came back, changes with the server's answer. Signed messages are read, sealed ones and
those in TLS are only counted.

**`--ssh`, `--rdp`**: a logon is encrypted, but the size and number of the server's answers show how it went. Where they don't, the report says `not
readable`. `--telnet` and `--vnc` list what was typed, except for passwords.

**`--winrm`, `--powershell`** show sessions, scripts and commands, as far as they weren't sealed. An administrator's sealed session is no finding.
The order of the headers shows whose client it is: Windows' own, or a library that evil-winrm, Metasploit or Python programs use. Ansible is a Python program, too;
one that calls itself Windows' client is a finding.

**`--wmi`** reads the calls of WMI over DCOM, and requests for WMI objects over WinRM where they are in clear. Windows seals most calls today. Of a sealed one
there remain the operation, its size and the account, and what the two hosts do next: a client that reads a file from an administrative share, which it never
put there, and deletes it, or one with the name that Impacket's wmiexec gives, fetches the output of a program it has started. A pipe is named when the command
names it; a connection that the computer opens within ten seconds when it was never there before. That is what came next, not proof of a cause. The client's
process number is the one that the target's event log has as ClientProcessId.

**`--rpc`** tells what a remote call did: a service, a task, the registry, accounts, replication, with account and answer. Calls that are sealed show
only their number and size, and the report says so.

**`--syslog`** reads what devices log, by the whole form of a message, never by a single word.

**`--health`** says on which side of the capture point a segment got lost: before it, the receiver asks again for what the capture never saw; behind it, the
capture has the segment twice. A cycle counts as interrupted after more than three missed ones, as a PROFINET watchdog counts.

**`--routing`** calls a role taken over only when the router that had it was still there. A standby that steps in is no finding.

**`--protocols`** names a connection by its server's port, unless its messages prove another protocol. On a port that other software uses as well, such as UDP 443, UDP 20000 or TCP 4000, the content has to fit. WMI and OPC Classic are made up of RPC calls and have no
port of their own: they are named by the calls, and stand under RPC in "What is carried in what".

**`--services`** lists only what answered, by what it speaks: a port 443 whose server begins with something else is `not HTTPS`. A service "answers the internet" when a
public client got an answer from a server of your network.

**`--domain`** puts together what the reports on Kerberos, NTLM, LDAP, NetBIOS, RPC, SMB and DNS know about the domains, their controllers, accounts and computers.
Findings are told there.

**`--pcapmeta`** looks at the file as evidence: complete or not, packets dropped or cut short while capturing, times that can't be, session keys in it. It reads the
whole file, whatever filter is set.

**`--qos`, `--sizes`, `--strings`, `--webrequests`** list and don't judge.

**`--secrets`** decodes what was only encoded: web tokens, private keys, texts under Base64 or hex. It never prints a token; `--creds` has the credentials.

**`--ctf`** looks for `flag{...}`, `HTB{...}`, `THM{...}`, `...CTF{...}` and the like in payloads, names, header fields, padding, comments and carried files, under several
encodings.

**`--decode TEXT`** needs no capture: it names the encoding that makes a text readable, also several on top of each other, and finds the key of a Caesar or
one-byte XOR cipher by itself.

## Several captures

Name several files, a wildcard or a folder (`-r` for the folders below) and each capture gets its own reports. `-summarize` makes one report
over all of them:

```bash
pcapper captures/ -r -summarize --threats
pcapper 'plant-*.pcap' -summarize --modbus --dnp3
```

- Counts are added, first and last times are the earliest and the latest, and what several captures hold (a host, a conversation, a finding) is
  one row. An event at the same moment in two captures is one event, so a file given twice changes nothing but the counts.
- The order in which the captures are named doesn't matter: they are merged by the time of their first packet.
- Medians and percentiles over several captures are estimates and marked with `≈`.
- `--beacon`, `--arp`, `--dhcp` and `--scan` judge each capture by itself. For a ring buffer of small files, join them first with
  `mergecap`.
- `--pcapmeta` describes each file.

The parts of a split capture (`X.pcap.part000.pcap`, `X.pcap.part001.pcap` ...) found together are read as one capture;
`--no-join-parts` reads them one by one.

`--correlate` compares captures: which outside addresses, hosts and services turn up in at least two of them (`--correlate-min N` for more), which
machines have another address in another capture, and which names lead to other addresses.

## Large captures

A capture that fits is held in memory (by default up to a quarter of the free memory), a larger one is read from disk, once for all reports of
a run. What makes a run faster:

- **Fewer packets.** `-ip`, `--bpf` and a window of time limit the work. `editcap -A/-B` and `tcpdump -r IN -w OUT 'tcp port 502'` make
  smaller files for good.
- **More memory.** `--cache-mb 1024` lets a larger capture be held; a packet in memory takes about 1 KB besides its own bytes, and 6 KB
  more where only a full dissection will do (tunnels, NTP).
- **More processes.** The analyses of a long run are spread over several processes by themselves; `--jobs N` says how many, `--jobs 1` none.
  The report stays the same.
- **Windows of time.** `--split N` cuts the capture into N windows of equally many packets and reports on each by itself. What crosses a
  border is seen in parts.

With `-v` pcapper says how long one read takes and what would help. A limit that a capture reaches is named in the report, with the variable
that raises it: see [Limits](#limits-and-other-variables).

## Plant protocols on other ports

Plant protocols are looked for on their registered ports. In addition the busiest server ports among the first 50,000 packets are
checked, and a port is read as a protocol when at least 60% of its payloads frame exactly as that protocol does and three or more carry
content of it. Each such port is named in the report and by `--threats`, and counts for its capture only. `--no-auto-decode` turns this
off, `--decode-as` names a port yourself:

```bash
pcapper plc.pcap --s7 --decode-as tcp/10203=s7
pcapper plc.pcap --s7 --decode-as 'tcp.port==10203,s7comm'   # as with tshark -d
```

## Baselines

`--baseline` writes down what is normal in a capture, `--baseline-diff` compares another capture with it. This pays off most in a plant, where the same devices talk about the same things all day: whatever is new there is worth a look.

```bash
pcapper normal-day.pcap --baseline                       # writes normal-day.baseline.json beside the capture
pcapper normal-day.pcap --baseline plant.json            # ... or where you say
pcapper today.pcap --baseline-diff plant.json
pcapper monday.pcap tuesday.pcap -summarize --baseline week.json
```

Take a baseline of a time that you know to be clean, long enough for everything that happens in a day or a shift. The file can be read by its owner only.

### What a baseline holds

| Section | What it holds |
| --- | --- |
| `capture`, `sources`, `created_at`, `pcapper_version` | which captures, how many packets, from when to when; `duration_seconds` is the sum of the captures' spans, without the time between them |
| `hosts` | address, MAC addresses, names, system. Private addresses, and public ones whose own MAC address is known |
| `services` | of these hosts: port, protocol, service, software, clients |
| `flows` | each conversation: client, server, transport, port, protocol, class (`OT`, `IoT`, `IT`), packets, bytes, requests, whether the server answered or refused, first and last time, median time between requests with its jitter. The client is who opened the connection; where that isn't in the capture the ports tell (`certain: false` when they don't). Broadcast and multicast are kept for OT and IoT only |
| `l2_flows` | GOOSE, Sampled Values, PROFINET RT, EtherCAT, POWERLINK, SERCOS III, LLDP and PTP between MAC addresses, with their rhythm |
| `ip_macs` | from which MAC addresses each address sent, with maker, frames, first and last time (IP and ARP) |
| `pair_commands` | what each client asked of each device, over all protocols of `--ot-commands`: whether it changes the device, how often, whether all of it was refused |
| `control_targets` | what was written to: "10.0.0.5 unit 1 holding register 40" |
| `values` | lowest and highest value of each Modbus register, and of the points of the other protocols of `--control-loop` that moved or were written |

`--baseline-fast` reads commands for the most common control protocols only, and values for Modbus only.

### What counts as a change

Every finding says what is now and what was before. An *OT host* is one that spoke an OT or IoT protocol in the baseline, or answers one now.

| Grade | Finding | When |
| --- | --- | --- |
| HIGH | First command to a device | the client changed something there and never did before; MEDIUM when it read from the device before |
| HIGH | New client of an OT device | it never was a client of an OT device; MEDIUM "New host calls for OT devices" when it only asks all |
| HIGH | Flood of packets to an OT device | at least 100 packets a second and five times what the device had, from one sender or many |
| HIGH | Address taken over by another host | an address also, or now, sent from the MAC address of another host |
| HIGH | Remote access to an OT host | SSH, Telnet, RDP, VNC, WinRM, FTP, TFTP, r-commands, SMB, RPC that weren't there; MEDIUM for SMB and RPC between hosts of the baseline, and for "Remote access from an OT host" |
| HIGH | OT host reached from the internet | MEDIUM "OT host in touch with the internet" the other way round |
| HIGH | New sender of layer-2 OT frames | from a MAC address the baseline doesn't have; else MEDIUM; LOW for LLDP and PTP |
| MEDIUM | New command to a device; New points written; Device commanded more often | a known writer: another command, another register or point, three times as often |
| MEDIUM | New OT conversation; New client of an IoT service | the client is known, the device or protocol is new for it |
| MEDIUM | Device polled faster / slower | the median time between requests changed by a factor of 1.5 and 50 ms (10 intervals on both sides) |
| MEDIUM | Device polled irregularly | jitter up to 10 % before, 30 % or more now |
| MEDIUM | Far more / Far less OT traffic | packets a minute, by a factor of 3 (both captures at least 30 s) |
| MEDIUM | OT conversation missing; Layer-2 OT stream missing | although three of its polls were due |
| MEDIUM | Constant value changed; Value far beyond its range | five samples on both sides; far: by more than the whole range. LOW "Value beyond its range" from 10 % of the range on |
| MEDIUM | Address with another MAC address; New service; Service with other software; New host | of an OT host (New host: it talks with one); LOW elsewhere |
| LOW | New conversation, New IoT conversation, New request to a device, New registers in use, New hosts behind one MAC address, Host with another system, Host under another name, Far more data than before | of an OT host, where it says nothing else |
| INFO (`-v`) | Conversation, host or requests missing; new conversations with servers of the internet | |

An attempt without an answer is one grade lower and says so. A scan is one finding, not one for each port. Routers and the virtual addresses of VRRP and HSRP may change.

### Files of earlier versions

Files of the format before this one (`schema_version` 2, since pcapper 3.0) are read: hosts, services, conversations, layer 2, MAC addresses and Modbus registers are compared, of the commands only who writes over Modbus and never did, because the others have other names now. The report says so and asks you to write the baseline anew. Of files up to version 2 only hosts and services can be compared.

## Your own indicators and rules

### Indicators

`--ioc --ioc-file LIST` looks for your indicators and says who had to do with each: contacted it, looked it up, opened it, carried it; when, how often, and
whether anything came back. `--mitre --ioc-file LIST` adds the techniques that the list names. A list may be

- plain text, one indicator a line, `#` begins a comment; or CSV, of which the first field that is an indicator counts,
- JSON: strings, or objects with `value` and, as far as you have them, `source`, `confidence`, `tags`, `mitre`; an export of MISP works too,
- STIX 2.

```json
{"indicators": [{"value": "192.0.2.7", "source": "Vendor X", "confidence": 80, "mitre": ["T1071.001"], "tags": ["c2"]}]}
```

Known are addresses (`192.0.2.7`, `192.0.2.7:8443`), networks, domains with everything below them, links, MD5, SHA-1 and SHA-256 of files that the traffic
carried, mail addresses, JA3 and JA4. `hxxp`, `[.]` and the like are undone. What is none of these is named in the report. A link that begins with `https` can only
be matched by its host, and the report says so.

### Rules

`--rules PACK` applies rules of your own to the findings of the reports in the run; run it with `--threats` to have all of them. A pack is JSON, or YAML
if PyYAML is installed: a list of rules.

```json
[{"id": "OT_WRITE", "title": "Written to a controller from the office", "severity": "high",
  "match": {"all": [{"field": "source", "op": "in", "value": ["Modbus", "S7", "CIP"]},
                    {"field": "src", "op": "eq", "value": "10.1.0.0/16"}],
            "any": [{"field": "title", "op": "regex", "value": "written|stopped"},
                    {"field": "severity", "op": "gte", "value": "high"}]}}]
```

A rule matches when every condition of `all` and, if there is an `any`, one of `any` holds.

| Field | What it holds |
| --- | --- |
| `source` | the report: its name in `--threats` (`Modbus`), its flag, or its key in the exports |
| `severity` | the grade |
| `title`, `details`, `evidence` | the texts of the finding |
| `src`, `dst`, `host` | who did it, to whom, either of them |
| `attack` | the technique |
| any other name | the field of that name in the finding, as `--json` shows it |

| `op` | Holds when |
| --- | --- |
| `eq`, `in` | one of the values is the same, whatever the case; an address lies in a network; a technique is the same or stands below it |
| `neq` | none of the values is |
| `contains` (when `op` is left out) | the text holds one of the values, whatever the case |
| `regex` | a regular expression of Python matches somewhere, whatever the case |
| `gt`, `gte`, `lt`, `lte` | numbers and grades compare that way |

A rule that can't be read is left out and named with the reason; so is a field that no finding of the run has.

`--hypothesis REGEX` marks the findings that bear on an assumption of yours, in every report, without hiding any.

## Files, streams and decryption

- `--files` lists what HTTP, SMB, FTP, TFTP, mail, NFS and plant protocols carried. `-extract NAME` writes a file into `./files`, `-view NAME` shows it,
  `-hash` adds the hashes. Treat what you extract as hostile.
- `--carve` cuts files out of every TCP stream by their signature, whatever the protocol, and writes them into `--carve-out` (default `./carved`), named by packet
  and flow. Where a file ends is read from its own structure; one that isn't whole says why.
- `--streams` lists TCP streams under the numbers that Wireshark gives them; `-id N` shows what both sides said in turn, `-search` finds a text across segments. It
  writes nothing.
- `--strings`, `--search TEXT` read every conversation in the order it was sent. Sealed connections and sound are passed over by `--strings`.
- `--decrypt` opens TLS with a key log (`--tls-keylog`, the `SSLKEYLOGFILE` of a browser or curl) and SSH with the secrets of its key exchanges (`--ssh-keylog`, lines
  as Wireshark takes them: `<cookie> SHARED_SECRET <key>`). tshark does it and must be installed. Each connection goes into a text file in `--decrypt-out`, what TLS carried
  also into `tls/decrypted.pcap`, which every other report can read: `pcapper decrypted/tls/decrypted.pcap --http --files --creds`. Of an SSH session you see the account, the
  commands, the terminal and the connections passed on. A connection without a key is listed with the reason. QUIC isn't decrypted.

Whatever pcapper writes out of a capture is readable by you only (mode 0600 where the system has modes).

## Exports and cases

| Flag | Writes |
| --- | --- |
| `--json PATH` | everything the reports of the run know, one entry for each under `summaries` |
| `--csv PATH` | the findings, one a row, into PATH; files, changes to devices, a host's timeline, other artifacts and hosts into `PATH_files.csv`, `PATH_changes.csv`, `PATH_events.csv`, `PATH_artifacts.csv` and `PATH_hosts.csv`, as far as there are any |
| `--sqlite PATH` | the same tables (`detections`, `files`, `changes`, `events`, `artifacts`, `hosts`) in one database |

The columns of a table don't depend on the capture. Times are ISO 8601 in UTC, several values in a cell are separated by ` | `, and a text
that a spreadsheet would take for a formula gets an apostrophe in front. With several captures and no `-summarize`, each gets its own file.
`--redact` masks secrets in exports, too.

`--case-dir DIR` collects exports and extracted files in one folder with a `case.json`. Every run is added to it: who worked on the case, when, with which
options, on which captures with which hashes, and the files it wrote, with theirs.

## Configuration, logging, plugins

Options you always use can stand in a TOML file: `--config PATH`, else `$PCAPPER_CONFIG`, else `~/.pcapper.toml`, else
`~/.config/pcapper/config.toml`. A `pcapper.toml` in the current folder is **not** read: pcapper is often run inside an evidence folder, and a file
planted there could send lookups to the internet. The names are those of the long flags with underscores; the command line wins.

```toml
[defaults]
no_color = true
timeline_bins = 48
log_file = "pcapper.log"
```

When a configuration is used, pcapper says so on stderr, names keys it doesn't know, and points out those that allow lookups. One that can't be
read is an error (exit code 2).

`--log-file PATH` writes a log of the run, `--log-json` as JSON lines.

A plugin is an entry point in the group `pcapper.plugins` that returns one or more `PluginSpec`; it is loaded only with `--enable-plugins`, since its code
runs inside pcapper:

```python
from pcapper.plugins import PluginSpec

def register():
    return PluginSpec(name="my_analyzer", flag="--my-analyzer", help="What it shows", group="it", title="MY ANALYZER",
                      analyze=analyze_my_analyzer, render=render_my_analyzer, merge=merge_my_analyzer)
```

A plugin without a `render` gets a report made of its findings and counters. One that fails is named, and the other reports go on.

`--self-check` says which parts are there, and what doesn't work without the others.

Exit codes: 0 done, 1 a report or plugin failed (the others are there), 2 wrong options or a file that is no capture, 130 stopped with Ctrl-C.

## General flags

**Options**

| Flag | What it does |
| --- | --- |
| `-h`, `--help` | show this help message and exit |

**General flags**

| Flag | What it does |
| --- | --- |
| `--config PATH` | TOML configuration file (default: ~/.pcapper.toml, then ~/.config/pcapper/config.toml; never one of the current directory). |
| `--self-check` | Check the dependencies and the environment, then exit. |
| `--list-plugins` | List the plugins found, then exit. |
| `--enable-plugins` | Load third-party plugins (pcapper.plugins entry points). Their code runs in this process, so it is off unless asked for. |
| `--network NETWORK` | Which lookups may leave this machine: 'enrichment' allows those asked for by another flag, 'offline' and 'off' none. |
| `--redact` | Mask passwords, tokens and keys in reports and exports. |
| `--full-secrets` | Show and export secrets in full, even where PCAPPER_REDACT is set. |
| `--log-file PATH` | Write a log of the run to PATH. |
| `--log-json` | Write that log as JSON lines instead of key=value. |
| `--base` | Print the summary of the capture before the reports asked for. |
| `-extract FILENAME` | With --files: write the file of this name into ./files. |
| `-ip TIMELINE_IP` | Only the traffic of this address, in most reports. --timeline needs it, --hostnames shows the names of that address, --mac looks it up. |
| `-mac LOOKUP_MAC` | With --ip: the MAC address to look up (aa:bb:cc:dd:ee:ff). |
| `-post` | With --webrequests: only POST requests, each in full. |
| `-high` | With --webrequests: only the requests with something to look at (an attack, a scanner, a password in clear, a program, a bare address), each in full. |
| `-host` | With --webrequests: each request in full, with headers and body. |
| `-port STREAM_PORT` | Only this port, of either side, in --streams, --hostnames, --hostdetails, --http, --tls and --files; goes together with -ip. |
| `-established` | With --streams: only connections whose handshake is complete. |
| `-search TERM` | Only what contains this text, in --streams, --webrequests (all requests, whatever -ip, -post and -high say), --hostnames, --hostdetails, --http, --tls and --files. |
| `-name HOSTNAME` | Only this host name, in --hostnames, --hostdetails, --http, --tls and --files. |
| `-exe` | With --files: only programs, in full detail. |
| `-l LIMIT_PROTOCOLS`, `--limit-protocols LIMIT_PROTOCOLS` | How many protocols the summary of the capture lists. |
| `--no-color` | No colors. |
| `--no-status` | No progress bar, and with -v no status lines. |
| `--quiet`, `-q` | For other programs that read the output: no banner, no footers, no warnings of libraries. Implies --no-color and --no-status; the reports hold the same facts, -v still shows them whole. |
| `--oui` | Has no effect any more: the maker of a network card stands beside every MAC address. |
| `--cache-mb MB` | Memory for captures held between analyses, in megabytes, in all and per file. Default 256 and 64 (PCAPPER_CACHE_MAX_BYTES, PCAPPER_CACHE_FILE_MAX_BYTES); 0 or PCAPPER_CACHE_ENABLED=0 holds none. |
| `--profile` | Measure pcapper itself and print where the time went to stderr. |
| `--profile-out PATH` | With --profile: write the measurements (cProfile) to PATH. |
| `--search STRING` | List the packets whose payload contains a text, in upper or lower case. |
| `--decode INPUT` | Decode a text of yours: the usual encodings, several of them deep, simple ciphers and XOR with one byte; needs no capture. |
| `-xor KEY` | With --decode: also try repeating-key XOR with this key. |
| `-aes KEY` | With --decode: also try AES with this key (text, hex or base64). |
| `-rsa KEY_OR_@PATH` | With --decode: also try RSA with this private key (PEM or DER as text, hex or base64, or @path). |
| `--packet N` | Show packet N, counted from 1, in hex and ASCII. |
| `-case` | With --search: upper and lower case differ. |
| `-r`, `--recursive` | Look for captures in the folders below, too. |
| `--decode-as SPEC` | Read a port as a protocol, like tshark -d: tcp/PORT=PROTO (tcp/10203=s7), tcp.port==PORT,PROTO, or PORT=PROTO for TCP and UDP. PROTO is a protocol flag of pcapper or a dissector name of tshark (s7, tpkt, modbus, dnp3, iec104, enip, mms, opcua, knx, xgt, roc, ads ...). Repeatable. |
| `--no-auto-decode` | Don't look for OT protocols on other ports than their own. By default the first 50,000 packets are checked, and a port is read as a protocol when at least 60% of its payloads frame exactly as that protocol does and three or more carry content of it. Each such port is named, for its capture only. |
| `--no-join-parts` | Read the parts of a split capture (X.pcap.part000.pcap, X.pcap.part001.pcap ...) one by one. By default parts found together are read as one capture, so nothing is cut at a border; a part named alone is always read alone. |
| `--jobs N`, `-j N` | Run the analyses of a capture in N processes (0 = one per CPU, 1 = a single one). The report stays the same, since every analysis sees the whole capture, which is still read once; what gets faster is a run of many reports (--threats, --overview, --ot-commands ...). Default: one per usable CPU, at most 16, when the run is large enough to gain, and no more than half the free memory allows. On Windows, where a process takes two seconds to start, only long runs get any, at most 12. |
| `--split N` | Read a large capture as N windows of time side by side, each with a report of its own (0 = one per CPU), as after editcap -c. What crosses the border of a window is seen in parts. Packet filters, exports, -summarize, --packet, --streams, --carve and -extract read the capture whole. |
| `-summarize` | One report over all captures given, instead of one for each (a single dash: -summarize). |
| `-v`, `--verbose` | Every section and every row, with evidence, exact times and the state of the work. |
| `-vt`, `--vt` | Ask VirusTotal about what --dns, --dnsqueries, --http, --tls, --threats, --webrequests, --timeline and --compromised find (needs VT_API_KEY). This sends domains, addresses and whole URLs, with whatever a query string holds, to VirusTotal. |
| `--ip-geo` | With --ips: country, network and owner of public addresses. Asks ip-api.com over plain HTTP, so it needs PCAPPER_ALLOW_PLAINTEXT_EGRESS=1. |
| `-view FILENAME` | With --files: show the file of this name in hex and ASCII. With --streams, without a name: the content of the streams shown. |
| `-hash FILENAME` | With --files: MD5 and SHA-256 of every file; with a name also the import hash of that program. |
| `-raw` | With -view and --packet: as plain text, without hex. |
| `--bpf EXPR` | Only packets that match this capture filter (BPF, as in tcpdump). |
| `--timeline-bins TIMELINE_BINS` | With --timeline: how many bars its line of activity has (default: 24). |
| `--timeline-storyline-off` | Has no effect any more; accepted so that older scripts go on working. |
| `-categories LIST`, `--timeline-categories LIST` | With --timeline: only these kinds of events and findings, separated by commas (-categories false lists them). |
| `-not` | With -categories: all kinds but these. |
| `--time-start TIME` | Only packets from this time on (epoch seconds or ISO 8601). |
| `--time-end TIME` | Only packets up to this time (epoch seconds or ISO 8601). |
| `--baseline PATH` | Write what is normal here (hosts, services, conversations with their rhythm, commands and values of plant protocols, layer-2 streams, MAC addresses) as JSON: X.pcap -> X.baseline.json beside the capture, or PATH; with -summarize one for all captures. |
| `--baseline-diff REF` | Compare each capture, or with -summarize all together, with REF (a .baseline.json or another capture) and report what differs. |
| `--baseline-save PATH` | Same as --baseline PATH. |
| `--baseline-compare REF` | Same as --baseline-diff REF. |
| `--baseline-fast` | Read only the most common control protocols for the baseline, as --ot-commands-fast does. |
| `--rules PATH` | Apply your own rules (JSON or YAML) to the findings of the reports in this run, such as --threats. |
| `--tls-keylog PATH` | Keys of TLS sessions (SSLKEYLOGFILE) for --decrypt. |
| `--ssh-keylog PATH` | Keys of SSH sessions for --decrypt. |
| `--decrypt` | Decrypt TLS and SSH with those keys through tshark: each stream as text, and what TLS held as a capture for the other reports. |
| `--decrypt-out DIR` | Folder for decrypted streams (default: ./decrypted or the case folder). |
| `--decrypt-limit DECRYPT_LIMIT` | Decrypted streams per protocol, at most (default: 50). |
| `--strict` | Judge regular check-ins on the pages of plant management products (Rockwell AssetCentre, aspenONE, PI Web API ...) like any others; without it they are LOW. |
| `--hypothesis REGEX` | Mark the findings that bear on your hypothesis, in every report: [relevant] when this case-insensitive regular expression matches a finding's title, detail, evidence, hosts or ATT&CK technique (id or name), [adjacent] when it shows a technique of the same tactic as one named here by id. Marked findings come first within their severity; none is hidden. JSON exports carry it as hypothesis_relevance. Example: --hypothesis 'referrer\|SNI\|T1071' |
| `--json PATH` | Write the results to PATH as JSON. |
| `--csv PATH` | Write the results to PATH as CSV. |
| `--sqlite PATH` | Write the results to PATH as an SQLite database. |
| `--case-dir DIR` | Write exports and extracted files into this case folder. |
| `--case-name NAME` | Name of the case's folder. |
| `--case-id ID` | Number of the case, for its record. |
| `--case-analyst NAME` | Who worked on the case, for its record (or PCAPPER_ANALYST). |
| `--case-notes TEXT` | Notes for the case's record. |
| `-id N` | With --streams: the stream with this number (Wireshark's tcp.stream), packet by packet, and what both sides said. |
| `--streams-full` | With --streams: every stream, not only the largest. |
| `--carve` | Carve files out of the TCP streams by their signatures, whatever protocol carried them, and write them to --carve-out. |
| `--voip-out DIR` | With --voip: write the sound of calls (G.711) into this folder as WAV, readable by you only; other codecs are named, not decoded. |
| `--carve-out DIR` | Folder for carved files (default: ./carved or the case folder). |
| `--carve-limit CARVE_LIMIT` | Carved files per run, at most (default: 100). |
| `--carve-max-bytes CARVE_MAX_BYTES` | Bytes per carved file, at most (default: 2097152). |
| `--carve-stream-bytes CARVE_STREAM_BYTES` | Bytes put together per TCP stream, at most (default: 8388608). |
| `--ioc-file PATH` | The list of indicators for --ioc and --mitre. |
| `--correlate` | Which outside addresses, hosts and services several captures have in common, and which machines have another address in another. |
| `--correlate-min CORRELATE_MIN` | With --correlate: in how many captures at least (default: 2). |

## Limits and other variables

pcapper keeps as much as an analysis needs, but never without a limit: a hostile capture must not fill your memory. When a limit is
reached, the report says so under "Errors" and names the variable. Set a variable higher for one run:

```bash
PCAPPER_MAX_TCP_FLOWS=500000 pcapper big.pcap --tcp                       # Linux, macOS
$env:PCAPPER_MAX_TCP_FLOWS = 500000; pcapper big.pcap --tcp                 # PowerShell
```

**What a run may keep in memory**

| Variable | Default | What it sets |
| --- | --- | --- |
| `PCAPPER_CACHE_ENABLED` | 1 | `0`: hold no capture in memory |
| `PCAPPER_CACHE_MAX_BYTES` | 268,435,456 | bytes of all captures held in memory (as `--cache-mb`) |
| `PCAPPER_CACHE_FILE_MAX_BYTES` | 67,108,864 | bytes of one capture held in memory |
| `PCAPPER_CACHE_MAX_PACKETS` | - | packets of a capture held in memory; without it a quarter of the free memory, 100,000 to 4 million |
| `PCAPPER_MAX_COUNTER_KEYS` | 100,000 | different values that one counter keeps |
| `PCAPPER_MAX_SET_ITEMS` | 50,000 | different values that one list keeps |
| `PCAPPER_FILES_TOTAL_STREAM_BYTES` | 512 MiB | bytes of TCP streams put together at one time for `--files` |
| `PCAPPER_STREAM_TOTAL_MAX_BYTES` | 512 MiB | bytes of TCP streams put together at one time for `--streams` |
| `PCAPPER_MAX_DECOMPRESSED_BYTES` | 10,485,760 | bytes that one compressed body may unpack to |
| `PCAPPER_FILES_TOTAL_INFLATED_BYTES` | 1,024 MiB | bytes that all compressed bodies of a capture may unpack to for `--files`; 30 times the streams where that is less, but 128 MiB in any case |
| `PCAPPER_PRIME_MAX_BYTES` | 64 MiB | bytes of the first packets kept between the look at the ports and the read |
| `PCAPPER_TEE_BUFFER_BYTES` | 64 MiB | bytes that a slower reader of the same capture may be behind |

**How many rows a report keeps**

| Variable | Default | What it sets |
| --- | --- | --- |
| `PCAPPER_MAX_BASELINE_FLOWS` | 200,000 | `--baseline`: conversations |
| `PCAPPER_MAX_BASELINE_VALUES` | 20,000 | `--baseline`: process values, those seen most often |
| `PCAPPER_MAX_BEACON_CONNECTIONS` | 250,000 | `--beacon`: connections compared |
| `PCAPPER_CARVE_TOTAL_MAX_BYTES` | 512 MiB | `--carve`: bytes of all streams held at one time |
| `PCAPPER_CARVE_MAX_BYTES` | 2 MiB | `--carve`: bytes of one file (as `--carve-max-bytes`) |
| `PCAPPER_CARVE_STREAM_MAX_BYTES` | 8 MiB | `--carve`: bytes of one stream (as `--carve-stream-bytes`) |
| `PCAPPER_CARVE_LIMIT` | 100 | `--carve`: files (as `--carve-limit`) |
| `PCAPPER_MAX_CERTIFICATES` | 10,000 | `--certificates`: certificates |
| `PCAPPER_MAX_CIP_ROWS` | 20,000 | `--cip`, `--enip`: rows of each table |
| `PCAPPER_MAX_COAP_RESOURCES` | 20,000 | `--coap`: resources |
| `PCAPPER_MAX_VALUE_CHANGES` | 20,000 | `--control-loop`: values followed |
| `PCAPPER_MAX_DNS_UNIQUE` | 200,000 | `--dns`: different names and domains |
| `PCAPPER_MAX_DNS_QUERY_RECORDS` | 200,000 | `--dnsqueries`: lookups |
| `PCAPPER_MAX_MAIL_BYTES` | 256 MiB | `--email`: bytes of mail held at one time |
| `PCAPPER_MAX_MAILS` | 50,000 | `--email`: mails |
| `PCAPPER_MAX_DATA_FLOWS` | 200,000 | `--exfil`, `--obfuscation`: connections with data told apart |
| `PCAPPER_MAX_FTP_DATA_CONNECTIONS` | 100,000 | `--ftp`: data connections matched with their commands |
| `PCAPPER_MAX_GOOSE_CHANGES` | 20,000 | `--goose`: changed values |
| `PCAPPER_MAX_OT_CYCLES` | 20,000 | `--health`: control cycles followed |
| `PCAPPER_MAX_HOSTNAMES` | 200,000 | `--hostnames`: names |
| `PCAPPER_MAX_HTTP2_CONNECTIONS` | 50,000 | `--http2`: connections |
| `PCAPPER_MAX_HTTP2_REQUESTS` | 50,000 | `--http2`: requests |
| `PCAPPER_MAX_HTTP_CONVERSATIONS` | 50,000 | `--http`: conversations |
| `PCAPPER_MAX_HTTP_UNIQUE` | 50,000 | `--http`: different values of a kind (sites, pages, programs ...) |
| `PCAPPER_MAX_IOC_SIGHTINGS` | 50,000 | `--ioc`: sightings |
| `PCAPPER_MAX_CONVERSATIONS` | 50,000 | `--ips`: conversations |
| `PCAPPER_MAX_UNIQUE_IPS` | 200,000 | `--ips`: different addresses counted |
| `PCAPPER_MAX_ENDPOINTS` | 20,000 | `--ips`: hosts |
| `PCAPPER_MAX_SET_VALUES` | 2,000 | `--ips`: protocols, peers and ports of one host |
| `PCAPPER_MAX_KERBEROS_EXCHANGES` | 20,000 | `--kerberos`: requests listed one by one (all are counted) |
| `PCAPPER_MAX_KNX_GROUPS` | 20,000 | `--knx`: group addresses |
| `PCAPPER_MAX_LDAP_ROWS` | 20,000 | `--ldap`: different searches and changes |
| `PCAPPER_MAX_LOGONS` | 100,000 | logons with NTLM or a Kerberos ticket, over any protocol |
| `PCAPPER_MAX_LON_VARIABLES` | 20,000 | `--lontalk`: network variables |
| `PCAPPER_MAX_MODBUS_ROWS` | 20,000 | `--modbus`: rows of each table |
| `PCAPPER_MAX_MQTT_TOPICS` | 20,000 | `--mqtt`: topics |
| `PCAPPER_MAX_NETBIOS_HOSTS` | 20,000 | `--netbios`: hosts |
| `PCAPPER_MAX_NETBIOS_NAMES` | 50,000 | `--netbios`: names looked up |
| `PCAPPER_MAX_NFS_ROWS` | 50,000 | `--nfs`: rows of each table |
| `PCAPPER_MAX_NTP_SERVERS` | 20,000 | `--ntp`: servers |
| `PCAPPER_MAX_OPC_ITEMS` | 20,000 | `--opc-classic`: items |
| `PCAPPER_MAX_PROTOCOL_FLOWS` | 200,000 | `--protocols`: flows |
| `PCAPPER_MAX_QOS_TALKS` | 100,000 | `--qos`: flows |
| `PCAPPER_MAX_QUIC_FLOWS` | 50,000 | `--quic`: connections |
| `PCAPPER_MAX_RDP_SESSIONS` | 50,000 | `--rdp`: connections |
| `PCAPPER_MAX_REMOTE_SESSIONS` | 50,000 | remote sessions in `--timeline` and `--threats` |
| `PCAPPER_MAX_ROUTING_ROWS` | 20,000 | `--routing`: routers, networks and changes |
| `PCAPPER_MAX_RPC_CONNECTIONS` | 20,000 | `--rpc`: connections followed at one time |
| `PCAPPER_MAX_RPC_ACTS` | 5,000 | `--rpc`: things that calls did |
| `PCAPPER_SCAN_MAX_TRIES` | 500,000 | `--scan`: connection attempts compared |
| `PCAPPER_MAX_SEARCH_HITS` | 10,000 | `--search`: matches |
| `PCAPPER_MAX_SECRETS` | 20,000 | `--secrets`: encoded values |
| `PCAPPER_MAX_SERVICE_TALKS` | 200,000 | `--services`: pairs of client and service |
| `PCAPPER_MAX_SMB_CONVERSATIONS` | 50,000 | `--smb`: conversations |
| `PCAPPER_MAX_SMB_UNIQUE` | 50,000 | `--smb`: different values of a kind |
| `PCAPPER_MAX_SMB_FILES` | 50,000 | `--smb`: file operations |
| `PCAPPER_MAX_SMB_FILE_IDS` | 100,000 | `--smb`: files open at one time |
| `PCAPPER_MAX_SMB_ANOMALIES` | 2,000 | `--smb`: findings |
| `PCAPPER_MAX_SMB_PENDING` | 50,000 | `--smb`: requests that wait for their answer |
| `PCAPPER_MAX_SMB_SESSIONS` | 20,000 | `--smb`: sessions |
| `PCAPPER_MAX_SMB_SHARES` | 20,000 | `--smb`: shares |
| `PCAPPER_MAX_SMB_TREES` | 50,000 | `--smb`: shares open at one time |
| `PCAPPER_MAX_SNMP_ROWS` | 20,000 | `--snmp`: rows of each table |
| `PCAPPER_MAX_SOCKS_CONNECTIONS` | 50,000 | `--socks`: connections |
| `PCAPPER_MAX_SSDP_HOSTS` | 20,000 | `--ssdp`: hosts |
| `PCAPPER_MAX_SSH_SESSIONS` | 50,000 | `--ssh`: connections |
| `PCAPPER_MAX_STRINGS` | 200,000 | `--strings`: different texts |
| `PCAPPER_MAX_SYSLOG_MESSAGES` | 5,000 | `--syslog`: messages kept whole (all are judged) |
| `PCAPPER_MAX_SYSLOG_ROWS` | 20,000 | `--syslog`: rows of each table |
| `PCAPPER_MAX_TCP_FLOWS` | 50,000 | `--tcp`: one-way flows |
| `PCAPPER_MAX_TEAMVIEWER_SESSIONS` | 20,000 | `--teamviewer`: sessions |
| `PCAPPER_MAX_TELNET_COMMANDS` | 20,000 | `--telnet`: commands |
| `PCAPPER_MAX_TELNET_SESSIONS` | 50,000 | `--telnet`: sessions |
| `PCAPPER_TLS_MAX_SESSIONS` | 100,000 | `--tls`: sessions |
| `PCAPPER_MAX_UDP_FLOWS` | 50,000 | `--udp`: one-way flows |
| `PCAPPER_MAX_VNC_TYPED_LINES` | 10,000 | `--vnc`: lines typed at desktops |
| `PCAPPER_MAX_VNC_SESSIONS` | 50,000 | `--vnc`: sessions |
| `PCAPPER_VOIP_MAX_AUDIO_BYTES` | 16 MiB | `--voip-out`: bytes of sound held |
| `PCAPPER_VOIP_MAX_CALLS` | 5,000 | `--voip`: calls |
| `PCAPPER_VOIP_MAX_CREDENTIALS` | 2,000 | `--voip`: logons |
| `PCAPPER_VOIP_MAX_RTP_STREAMS` | 5,000 | `--voip`: streams of sound |
| `PCAPPER_MAX_VPN_TUNNELS` | 20,000 | `--vpn`: tunnels |
| `PCAPPER_MAX_WEB_REQUEST_BODY` | 1 MiB | `--webrequests`: bytes of a request's body |
| `PCAPPER_MAX_WEB_REQUESTS` | 50,000 | `--webrequests`: requests |
| `PCAPPER_MAX_WINRM_COMMANDS` | 5,000 | `--winrm`: commands |
| `PCAPPER_MAX_WINRM_CONNECTIONS` | 50,000 | `--winrm`: connections followed at one time |
| `PCAPPER_MAX_WEP_IVS` | 1,000,000 | `--wlan`: WEP packets counted by their initialization vector |
| `PCAPPER_MAX_WLAN_DEVICES` | 50,000 | `--wlan`: devices |
| `PCAPPER_MAX_WMI_CALLS` | 5,000 | `--wmi`: calls |

**Lookups**

| Variable | Default | What it sets |
| --- | --- | --- |
| `VT_API_KEY` | - | key for VirusTotal |
| `PCAPPER_VT_KEY` | - | the same key, under its former name |
| `PCAPPER_VT_MAX_LOOKUPS` | 500 | VirusTotal: lookups in one run |
| `PCAPPER_VT_BUDGET_SECONDS` | 120 | VirusTotal: seconds a run may spend |
| `PCAPPER_VT_TIMEOUT` | 8 | VirusTotal: seconds to wait for one answer |
| `PCAPPER_VT_CACHE_SIZE` | 2,048 | VirusTotal: answers remembered in a run |
| `PCAPPER_INTEL_OPT_IN` | 0 | `1`: let `--ips` ask the reputation services whose keys are set |
| `PCAPPER_IP_INTEL_LIMIT` | 10 | how many addresses `--ips` asks them about |
| `PCAPPER_ABUSEIPDB_KEY` | - | key for AbuseIPDB |
| `PCAPPER_OTX_KEY` | - | key for AlienVault OTX |
| `PCAPPER_GEOIP_CITY_DB` | - | path of a MaxMind city database, asked offline |
| `PCAPPER_GEOIP_ASN_DB` | - | path of a MaxMind network database, asked offline |
| `PCAPPER_ALLOW_PLAINTEXT_EGRESS` | - | `1`: allow `--ip-geo`, which asks ip-api.com over plain HTTP |
| `PCAPPER_NETWORK` | enrichment | as `--network` |

**Other programs**

| Variable | Default | What it sets |
| --- | --- | --- |
| `PCAPPER_TSHARK_BIN` | - | path of tshark |
| `PCAPPER_TSHARK_TIMEOUT` | 120 | seconds one call of tshark may take |
| `PCAPPER_TSHARK_FEED` | 1 | `0`: let tshark read the capture itself instead of a copy of pcapper's read |
| `PCAPPER_SURICATA_BIN` | - | path of Suricata |
| `PCAPPER_SURICATA_FEED` | 0 | `1`: feed Suricata a copy of pcapper's read (its alerts may then depend on the pace) |
| `PCAPPER_SURICATA_SCAN_TIMEOUT` | - | seconds Suricata may take |
| `PCAPPER_SURICATA_VERSION_TIMEOUT` | - | seconds to wait for its version |
| `PCAPPER_SURICATA_EVE_MAX_LINES` | 1,000,000 | events of Suricata read |
| `PCAPPER_SURICATA_EVE_MAX_LINE_BYTES` | 1,000,000 | bytes of one event read |

**The program**

| Variable | Default | What it sets |
| --- | --- | --- |
| `PCAPPER_CONFIG` | - | path of the configuration file |
| `PCAPPER_ENABLE_PLUGINS` | - | `1`: as `--enable-plugins` |
| `PCAPPER_ANALYST` | - | as `--case-analyst` |
| `PCAPPER_REDACT` | - | `1`: as `--redact` |
| `PCAPPER_QUIET` | - | `1`: no warnings of libraries while pcapper starts |
| `PCAPPER_QUOTE` | - | the line under the banner |
| `PCAPPER_QUOTE_SEED` | - | a number that fixes which line that is |
| `PCAPPER_LARGE_CAPTURE_PACKETS` | _LARGE_CAPTURE_PACKETS | from how many packets on `-v` gives advice for large captures |

**For those who work on pcapper**

| Variable | Default | What it sets |
| --- | --- | --- |
| `PCAPPER_DETERMINISTIC` | 1 | `0`: ties in counters stay in the order they came in |
| `PCAPPER_ANALYSIS_MEMO` | 1 | `0`: run an analysis again each time another one asks for it |
| `PCAPPER_ANALYSIS_MEMO_COPY` | 0 | `1`: hand out copies of the results |
| `PCAPPER_RAW_READER` | 1 | `0`: let scapy take every packet apart |
| `PCAPPER_LITE_STREAM` | - | `1`: never load a capture for reports that need no scapy packets, `0`: always |
| `PCAPPER_SHARED_PASS` | 1 | `0`: let each analysis read the capture itself |
| `PCAPPER_SHARED_PASS_DEBUG` | - | `1`: print each read and which analyses it served |
| `PCAPPER_SHARED_PASS_DEBUG_ALL` | - | `1`: the same with every record counted |

## What a capture can't show

- **What was encrypted.** From TLS, SSH, SMB 3 or a VPN pcapper reads names, versions, fingerprints, sizes and times, not the content, unless
  you have the keys. TLS 1.3 hides certificates.
- **What wasn't captured.** "No answer captured" is not "no answer". A capture that starts late lacks the start of connections, and a snaplen
  cuts packets short; pcapper counts such packets and says so. A damaged file is read up to the damage, and the summary, `--overview`, `--threats` and `--pcapmeta` say
  from which packet on the rest is lost.
- **Traffic in some wrappers.** VLAN tags, the tags of rings (HSR, FRER), MACsec that only signs, PPPoE, MPLS, IP in IP, Ethernet in IP, GRE, ERSPAN, VXLAN, Geneve,
  GTP-U, Teredo, L2TPv3 and IPsec's authentication header are opened; so are the records of taps that keep the preamble, netANALYZER, Cisco HDLC, Frame Relay, pflog, enc, NFLOG and pktap. Token Ring, FDDI,
  most of ATM, and Wi-Fi inside CAPWAP or a sniffer's own transport are not. Of a tunnel or a mirrored network every report tells of the hosts inside, `--vpn` of the tunnel itself, `--sizes` and `--qos` of the
  packets as they crossed the wire; `--ioc` holds the list against both.
- **Where a proxy went.** Between a client and its proxy the capture has the site's name, or the address that was asked for, not the server that the name led to. What goes
  through a SOCKS proxy only `--socks` follows to its target; the other reports take that proxy for the server.
- **What is missing of a datagram in fragments.** IP's fragments are put together, inside a tunnel too, and the one that completes the datagram stands for all
  of it, as in Wireshark. If a fragment is missing, the datagram is read as far as its first fragment.
- **Protocols without a public description.** For some plant protocols only the ends of the conversation are shown; their report says so.
- **Intent.** A program download can be maintenance or sabotage. pcapper says who did it, when, to which device and what came back.

## What leaves your machine

Nothing, unless you ask for a lookup:

| Lookup | Needs | Sends |
| --- | --- | --- |
| VirusTotal | `-vt` and the key in `VT_API_KEY` | public domains, addresses and whole links, with what a query string holds |
| Address reputation in `--ips` | `PCAPPER_INTEL_OPT_IN=1` and the keys `PCAPPER_ABUSEIPDB_KEY`, `PCAPPER_OTX_KEY`, `VT_API_KEY`, as far as you have them | public addresses |
| Location of addresses | `--ip-geo` and `PCAPPER_ALLOW_PLAINTEXT_EGRESS=1`; ip-api.com answers over plain HTTP | public addresses |

`PCAPPER_GEOIP_CITY_DB` and `PCAPPER_GEOIP_ASN_DB` name MaxMind databases on your disk, which are asked without the internet. `--network off` forbids every
lookup, whatever else is set.
