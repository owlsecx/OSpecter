<h1 align="center">🦉 OSpecter</h1>

<p align="center"><b>Tactical Port Scanner & Service Fingerprinter</b><br/>
SYN · Connect · UDP · NULL · FIN · XMAS · SSL/TLS audit · CVE hints · Risk scoring</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSpecter/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Scan only hosts and networks you own or have explicit written permission to test. Unauthorised scanning is illegal.

---

## 📌 Overview

> 🔓 **OSpecter is fully open source.** The complete source code is published in
> this repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

OSpecter is an interactive command-line port scanner for authorised network
reconnaissance. It offers several scan modes, fingerprints services from their
banners, guesses the operating system from TTL and TCP-window heuristics,
audits SSL/TLS endpoints, detects WAF/CDN layers, runs scripted service probes,
sweeps a CIDR range, draws a traceroute, scores the host's risk and exports
dark-themed HTML, JSON and CSV reports — all from a single menu.

---

## 💭 Why I built this

On a network assessment I usually want one tool that goes from "what's open on
this host" to "what does it run, is the TLS any good, and how exposed is it"
without stitching several utilities together. I wanted the scan modes, the
banner and service fingerprinting, the SSL checks and a readable report in one
place. That is OSpecter.

— Khaled.s.Haddad

---

## ✨ Features

- **Scan modes:** SYN (stealth, root), Connect, UDP, NULL, FIN, XMAS
- **OS detection** from TTL heuristics and TCP-window fingerprinting
- **Protocol-aware banner grabbing** (HTTP, FTP, SSH, SMTP, Redis and more)
- **SSL/TLS audit:** certificate expiry, weak ciphers, deprecated protocol versions
- **WAF / CDN detection** from HTTP response headers
- **Service version detection** via banner parsing
- **CVE hints** for 70+ services with curated references
- **Risk score:** weighted open-port / CVE / dangerous-service rating
- **HTTP security headers** audit (HSTS, CSP, X-Frame-Options, X-Content-Type-Options…)
- **Scan diff:** compare two JSON reports for added/removed/changed ports
- **Network sweep:** ICMP/ARP ping across a CIDR range, with MAC OUI vendor lookup
- **Traceroute:** hop-by-hop path to a target
- **Scripted probes:** HTTP methods, anonymous FTP, Redis ping, SMB null session
- **Reports:** HTML, JSON and CSV, with a live progress bar while scanning
- Fully threaded with a configurable worker pool

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+ (standard library). Raw-socket scan modes
  (SYN/UDP/NULL/FIN/XMAS), network sweep and traceroute additionally need
  [scapy](https://scapy.net) and root; without them OSpecter falls back to a
  TCP connect scan.

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OSpecter` from the
[v1.0 release](https://github.com/owlsecx/OSpecter/releases/tag/v1.0):

```bash
chmod +x OSpecter
./OSpecter
```

**From source:**

```bash
git clone https://github.com/owlsecx/OSpecter.git
cd OSpecter
pip install .            # installs the `OSpecter` command
pip install ".[raw]"     # also install scapy for raw-socket scan modes
# or run it without installing:
python3 -m ospecter
```

---

## 🚀 Usage

OSpecter is menu-driven. Launch it and pick an action:

```
[1]  New Scan          Configure & launch a port scan
[2]  Network Sweep     ICMP/ARP ping a CIDR range
[3]  Traceroute        Hop-by-hop path to target
[4]  SSL/TLS Audit     Certificate & cipher inspection
[5]  Scripted Probes   HTTP methods, FTP anon, Redis, SMB
[6]  HTTP Headers      Security header presence audit
[7]  Scan Diff         Compare two JSON scan reports
[H]  Help              Reference & usage guide
[0]  Exit
```

Raw-socket scan modes need root:

```bash
sudo ./OSpecter          # or: sudo python3 -m ospecter
```

---

## 🗂️ Project layout

```
ospecter/
  cli.py            entry point
  menu.py           interactive menu
  modules.py        menu actions
  scanengines.py    SYN/Connect/UDP/NULL/FIN/XMAS engines
  scanrunner.py     threaded scan runner
  osfinger.py       OS fingerprinting
  bannergrab.py     protocol-aware banner grabbing
  sslaudit.py       SSL/TLS auditor
  wafdetect.py      WAF/CDN detection
  probes.py         scripted service probes
  sweep.py          network sweep
  traceroute.py     traceroute
  riskscore.py      risk scoring
  httpheaders.py    HTTP security headers
  macoui.py         MAC OUI vendor lookup
  scandiff.py       scan report diff
  portparser.py     port specification parser
  servicedata.py    service map & CVE hints
  report.py         HTML / CSV reports
  banner.py         banner art
  palette.py        terminal colours
  helpers.py        prompt helpers
  helptext.py       help screen
  scapy_compat.py   optional scapy import shim
```

---

## 🔍 Transparency

OSpecter is fully open source: the complete code is in this repository, so you
can read exactly what it does. **No telemetry, no analytics, no licence
check-in.** OSpecter only talks to the hosts you point it at. Verify it yourself:

```bash
sudo strace -f -e trace=network ./OSpecter   # watch every network call
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OSpecter/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OSpecter is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0](LICENSE).

This tool uses Scapy (GPL-2.0), so the tool as a whole is distributed
under GPL-2.0.
