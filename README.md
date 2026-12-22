<h1 align="center">🦉 OChanHop</h1>

<p align="center"><b>Offline Wi-Fi Channel Planner & Survey Analyzer</b><br/>
co-channel / adjacent interference scoring · regulatory-domain & DFS compliance · cleaner-plan advice</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.21%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.21+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OChanHop/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — OChanHop analyses a survey you already captured; it never keys a radio or transmits. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OChanHop is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OChanHop reads a Wi-Fi site-survey CSV and turns it into a channel plan. It
scores co-channel and adjacent-channel interference across 2.4 / 5 / 6 GHz,
flags channels not allowed in the chosen regulatory domain (and DFS channels),
and recommends a cleaner assignment — all offline.

---

## 💭 Why I built this

Picking Wi-Fi channels by eyeballing a scanner is how you end up with three APs
fighting over channel 6 and someone running a 5 GHz channel that's illegal in
their country. The real analysis — co-channel vs adjacent overlap, which
channels the regulatory domain actually permits, which are DFS — is mechanical
but tedious. I wanted a tool that takes the survey I already captured and just
tells me the interference score and a compliant, cleaner plan, without ever
touching the radio. That is OChanHop.

---

## ✨ Features

- **Interference scoring** — co-channel and adjacent-channel overlap
- **Regulatory-domain compliance** (US / EU / JP / …) and **DFS** flagging
- 2.4 / 5 / 6 GHz **channel maps** and a **regulatory-domain reference**
- Cleaner channel-plan recommendation with a grade
- Synthetic survey generator / `--demo`
- Reports: TXT / JSON / Markdown / CSV / SARIF; interactive menu + CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no dependencies
- From source: Go 1.21 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OChanHop` from the
[v1.0 release](https://github.com/owlsecx/OChanHop/releases/tag/v1.0):

```bash
chmod +x OChanHop
./OChanHop --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OChanHop.git
cd OChanHop
go build -o OChanHop .
./OChanHop --help
```

---

## 🚀 Usage

```bash
OChanHop                               # interactive menu
OChanHop --demo
OChanHop --analyze survey.csv --domain US --json
OChanHop --channels
OChanHop --regdomains
OChanHop --version            # print version and exit
```

`--help` lists every option.

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
LICENSE
README.md
go.mod
.gitignore
OChanHop.desktop
app.go
banner_ansi_shadow_block_font.go
cli_mode.go
config_history.go
doc.go
engreport_core_report.go
formatting_stats.go
help_box.go
input_cancellation.go
interactive_modules.go
main_menu_entry_point.go
reference_modules_channel_maps_regulatory_domains.go
settings_tool_items_common_items.go
ui_primitives.go
```

---

## 🔍 Transparency

OChanHop is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Go standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OChanHop/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
