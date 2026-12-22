<h1 align="center">🦉 OHarborX</h1>

<p align="center"><b>Harbor Container Registry Server Configuration Auditor</b><br/>
harbor.yml · common/config · docker-compose · TLS · Auth (DB/LDAP/OIDC) · Trivy · robots · projects · proxy-cache · /data/secret</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHarborX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit Harbor configurations only on registries you own or are permitted to assess. OHarborX is read-only and never connects to a running Harbor instance. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OHarborX audits **Harbor** container-registry server configuration **off disk**.
Stdlib **YAML-lite / env / nginx.conf / JSON** parsers build a document model
from **harbor.yml** (and `.tmpl`), **common/config** per-service files, the
**docker-compose** stack and API **JSON exports**, then a catalogue of checks
covers admin & database **secrets**, **external_url** / **HTTPS** / **internal
TLS**, authentication (**DB / LDAP / OIDC / UAA**, `verify_cert`,
self-registration), **Trivy** policy, **robot accounts**, **projects &
members**, registry **proxy-cache** upstreams, and an offline **/data** &
**/data/secret** permission walk. Findings map to **CWE** and **MITRE ATT&CK**,
carry a score and an A–F grade, and come with hardened templates. Reports export
to TXT, Markdown, JSON, CSV and SARIF.

## 💭 Why I built this

Harbor fronts the images your whole platform runs, and a shipped
`Harbor12345` admin password, an `http://` external URL, `internal_tls`
disabled, or an LDAP/OIDC config with `verify_cert: false` quietly turns the
registry into an open door. The configuration is spread across harbor.yml, the
compose stack, per-service `config.yml`/`env` files, nginx and the API exports —
each with its own footguns. I wanted one offline tool that parses them the way
Harbor does, knows the full checklist, masks secrets, maps each gap to
CWE/ATT&CK, grades it, hands back a hardened template, and emits SARIF for CI —
without ever touching a live registry.

## ✨ Features

- **Parsers** — stdlib YAML-lite · env · nginx.conf · JSON → document model
- **Secrets** — admin / DB / Redis / CSRF / internal-service secrets, masked
- **Transport** — `external_url` HTTPS, HTTP ports, `internal_tls`, weak ciphers / legacy protocols
- **Auth** — DB auth, LDAP / OIDC / UAA `verify_cert`, self-registration, project-creation restriction
- **Trivy** — `ignore_unfixed`, `skip_update`, `insecure` policy review
- **Compose** — exposed internal ports, `privileged`, `docker.sock`, secrets
- **JSON exports** — projects, members, **robot accounts**, registries & proxy-cache upstreams
- **Permissions** — offline `/data` and `/data/secret` world/group access walk
- `--root` offline discovery, **CWE + MITRE ATT&CK** mapping, score, A–F grade, hardened templates
- Export: **TXT · Markdown · JSON · CSV · SARIF**
- Interactive menu TUI and a full non-interactive CLI, `--demo` self-test

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OHarborX.git
cd OHarborX
pip install .          # installs the `OHarborX` command
# or: python3 -m oharborx
```

## 🚀 Usage

```bash
OHarborX                                              # interactive menu
OHarborX /opt/harbor                                  # audit an installation dir
OHarborX --harbor /opt/harbor/harbor.yml              # audit one harbor.yml
OHarborX /opt/harbor --data /data                     # add the /data permission walk
OHarborX --export robots.json --export projects.json  # audit API exports (JSON)
OHarborX --root /mnt/image                            # discover & audit an offline tree
OHarborX --scan                                       # discover Harbor installs on this host
OHarborX /opt/harbor --sarif -o oharborx.sarif --min-severity medium --fail-on high
OHarborX --demo --format json                         # self-test on built-in samples
OHarborX --list-rules                                 # show the rule catalogue
```

## 🗂️ Project layout

A Python package (`oharborx/`): `colour_design_system`, `ui_primitives`,
`identity_constants`, `config`, `finding_model`, `rule_catalogue`,
`knowledge_base`, `path_helpers`, `parsers`, `value_helpers`, `document_model`,
`auth_checks`, `json_exports`, `target_audit`, `discovery`, `rendering`,
`exports`, `save_clipboard`, `demo`, `hardened_templates`, `interactive_modules`,
`menu`, `cli_mode` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHarborX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
