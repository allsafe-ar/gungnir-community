[![Español](https://img.shields.io/badge/lang-es-blue)](README.es.md)

<div align="center">
  <img src="logo.png" alt="Gungnir Logo" width="600"/>

  # Gungnir Community - Offensive Security Manager

  **Full-lifecycle pentest management platform - free and open source**

  *Powered by [AllSafe Security Solutions](https://www.allsafe.com.ar)*

  ![Node.js](https://img.shields.io/badge/Node.js-24_LTS-339933?style=flat-square&logo=node.js&logoColor=white)
  ![React](https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react&logoColor=black)
  ![MySQL](https://img.shields.io/badge/MySQL-8.4_LTS-4479A1?style=flat-square&logo=mysql&logoColor=white)
  ![License](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)
  ![Version](https://img.shields.io/badge/Version-1.5.3-blue?style=flat-square)

  [![Website](https://img.shields.io/badge/Website-allsafe.com.ar%2Fen%2Fgungnir--community-ff3131?style=for-the-badge&labelColor=1e324d)](https://allsafe.com.ar/en/gungnir-community/)
</div>

---

Gungnir Community is a free, open-source pentest management platform that covers the entire engagement lifecycle - from client intake to PDF report delivery.

> The name comes from Gungnir - Odin's spear in Norse mythology. Forged by the dwarves of Nidavellir, it never misses its target. A symbol of precision and unstoppable force.

---

## 🤝 Community Engagements

Gungnir has a built-in engagement exchange: **export any engagement as a ZIP and import it on any instance in one click** - findings, phases, operation logs, scope and evidence files included.

The community shares walkthroughs, CTF write-ups and methodology templates in the [`community-engagements/`](community-engagements/) folder of this repository. Download one, import it, and you have a fully-documented engagement ready to explore.

Browse the full list in [`community-engagements/`](community-engagements/) - CTF walkthroughs (HTB, VulnHub), training scenarios and methodology templates, growing with each community contribution.

**How to import:** Engagements → **Import** → select the `.zip`. Everything is recreated automatically with new IDs.

**How to share yours:**
1. Open any engagement → **Export ZIP** in the sidebar
2. Review the ZIP - no real credentials, client PII, or production IPs
3. Open a Pull Request adding your `.zip` to `community-engagements/` with a short description

> ⚠️ Always inspect third-party ZIPs before importing. The `engagement.json` inside is plain text - open it in any editor.

---

## What is Gungnir Community?

Gungnir Community includes everything a pentest team needs to run professional engagements:

- **Full engagement lifecycle** - clients, phases (Planning → Recon → Scanning → Exploitation → Post-Exploitation → Reporting), or **custom mode** with fully custom phases (free-form name, work plan, document uploads and progress updates); operation logs, scope management, evidence uploads per phase (with count badge), MITRE ATT&CK mapping
- **Export/Import engagements (ZIP)** - full-fidelity export: findings (CVSS, MITRE, CWE, status), operation logs (timestamps preserved), scope with ports/OS/pwned, techniques, phase metadata, evidence files; import on any instance with one click
- **Finding editor** with CVSS 3.1 visual calculator, CWE + OWASP classification, status tracking, and **Markdown** in description / steps / recommendation (with live preview)
- **CSV export of findings** per engagement (Excel-friendly), alongside the ZIP export
- **CVE auto-populate** - enter a CVE ID and Gungnir auto-fills CVSS vector, score, description and CWE from the NVD API
- **PDF pentest report** - professional output with executive and technical sections
- **XML import** - import findings from Nessus (.nessus), Burp Suite (.xml), OpenVAS (.xml) and Nmap (-oX .xml) directly into any engagement phase
- **Vulnerability management per client** - continuous tracking of periodic scans (Nessus, OpenVAS, Nmap, ZAP, Burp) and of code and image analysis (SARIF 2.1.0, Trivy, Nuclei) on a single asset inventory, with deduplication, automatic close and reopen, history, free EPSS and CISA KEV updated daily, calculated priority and due dates by severity; a vulnerability can be taken to an engagement as a finding
- **Command arsenal** - 2,300+ searchable pentest commands (Recon, Web, Network, Active Directory, Post-Exploitation, Evasion and more) - including OWASP ZAP, tshark, searchsploit, smbmap, wes-ng, Windows SysNative techniques and more
- **Finding templates** - 22 built-in templates including web (SQLi, XSS, CSRF, SSRF, XXE, RCE, path traversal, etc.), **Active Directory** (Kerberoasting, AS-REP Roasting, LLMNR/NBT-NS poisoning), **IoT** (default credentials, unencrypted firmware) and **Mobile** (insecure data storage, missing certificate pinning) + custom library
- **Per-user dark/light theme** persisted in the database (follows you across devices), the product version visible in the app, and a notice to reload when a new version is published
- **OSINT / Recon** - Shodan, VirusTotal, Censys, crt.sh, RDAP, DNS using your own API keys (no vendor lock-in)
- **Notes** - personal markdown notes with tag system, pin support and note sharing between users
- **Research Papers** - structured vulnerability research editor (Black Hat / academic / technical templates) with direct Exploit-DB integration - search, preview and save papers to your local library
- **Auth** - JWT (12h), TOTP 2FA (RFC 6238), account lockout, role-based access
- **AI assistant (Forseti)** - opens from any screen, knows where you are and does the engagement work: looks up and works engagements, findings and vulnerabilities with the permissions of whoever uses it; every change waits for approval and goes to the audit log, and it never does administration. **Local AI only** (Ollama or a compatible server on your network), so no engagement data leaves your infrastructure. Minimum `qwen2.5:7b`, recommended `qwen2.5:14b`
- **Internationalization** - Spanish (default) and English, switchable per user

> Looking for **Team Engagements** (multi-user collaboration per engagement with restricted-by-default visibility, phase assignment, activity feed and **real-time presence/sync over WebSocket**), **live Nessus/OpenVAS scanner feeds**, **AllSafe CRM sync**, the **executive Operations dashboard**, **saved & shareable writeups**, **paid AI providers** for the assistant with multi-key and per-organization config (Community runs the assistant on **local AI only**), or **multi-tenant SaaS hosting with per-client licensing**? Those features are available in [Gungnir Pro](https://www.allsafe.com.ar).

---

## Community vs Pro

| Feature | Community | Pro |
|---|:---:|:---:|
| Client management | ✅ | ✅ |
| Engagement lifecycle (phases, logs, scope, evidence per phase) | ✅ | ✅ |
| Custom engagement mode (fully custom phases) | ✅ | ✅ |
| Export/Import engagements (ZIP) | ✅ | ✅ |
| Community engagement repository | ✅ | ✅ |
| Finding editor (CVSS 3.1, CWE, OWASP, MITRE) | ✅ | ✅ |
| PDF pentest report | ✅ | ✅ |
| XML import (Nessus, Burp, OpenVAS, Nmap) | ✅ | ✅ |
| Asset inventory per client (single inventory, duplicates review, expiries) | ✅ | ✅ |
| Vulnerability management: manual import (Nessus, OpenVAS, Nmap, ZAP, Burp, SARIF 2.1.0, Trivy, Nuclei), deduplication, close and reopen, history | ✅ | ✅ |
| Take a vulnerability to an engagement (from the sheet or in bulk, never duplicated) | ✅ | ✅ |
| EPSS and CISA KEV (daily), calculated priority, due dates by severity and metrics | ✅ | ✅ |
| Scheduled vulnerability connectors (Wazuh, OpenVAS) and import API for CI/CD | ❌ | ✅ |
| Command arsenal (2,300+ commands, incl. OWASP ZAP) | ✅ | ✅ |
| Finding templates (22 built-in incl. AD / IoT / Mobile + custom) | ✅ | ✅ |
| Notes with sharing | ✅ | ✅ |
| CSV export of findings | ✅ | ✅ |
| Markdown in findings (description / steps / recommendation) | ✅ | ✅ |
| Per-user dark/light theme (persisted) | ✅ | ✅ |
| OSINT / Recon (Shodan, VirusTotal, Censys, crt.sh, DNS) | ✅ | ✅ |
| CVE auto-populate (NVD) | ✅ | ✅ |
| TOTP 2FA + account lockout | ✅ | ✅ |
| Roles: admin / auditor / pentester | ✅ | ✅ |
| i18n: Spanish + English | ✅ | ✅ |
| Audit log | ✅ | ✅ |
| Attack Map (interactive network topology canvas) | ✅ | ✅ |
| Research Papers (structured editor + Exploit-DB integration) | ✅ | ✅ |
| Remediation / retest tracking (due date, severity diff, risk acceptance) | ✅ | ✅ |
| Time tracking per phase and operator | ✅ | ✅ |
| Methodology coverage (WSTG v4.2 + PTES checklist, coverage %) | ✅ | ✅ |
| MITRE ATT&CK Navigator layer export (interoperable with Gjallarhorn) | ✅ | ✅ |
| Evidence annotations (screenshot markup) | ✅ | ✅ |
| Finding alerts by email / webhook | ✅ | ✅ |
| **Team Engagements** - membership per engagement + restricted-by-default visibility | ❌ | ✅ |
| **Team Engagements** - phase assignment + per-engagement activity feed | ❌ | ✅ |
| **Real-time collaboration** - live presence + auto-sync (WebSocket) | ❌ | ✅ |
| Saved & shareable **writeups** (Community writeups are a local generator) | ❌ | ✅ |
| Nessus live scan feed | ❌ | ✅ |
| OpenVAS live task feed | ❌ | ✅ |
| AllSafe CRM sync | ❌ | ✅ |
| Operations dashboard (exec metrics, charts) | ❌ | ✅ |
| Custom PDF branding + org logo | ❌ | ✅ |
| **Purple bridge** (compare engagement techniques against the SOC detection layer) | ❌ | ✅ |
| **Client portal** read-only (tokenized link, sanitized view) | ❌ | ✅ |
| **Credential vault** for captured creds, AES-256-GCM encrypted | ❌ | ✅ |
| **Recurring-findings KB** per client | ❌ | ✅ |
| **Multi-tenant / SaaS hosting** (isolated per-client instances, staff drill-down) | ❌ | ✅ |
| **Licensing** (serial, plan, user limit, expiry, read-only on expiry) | ❌ | ✅ |
| **AI assistant (Forseti)** - does the engagement work with your permissions, every change waits for approval, audited | ✅ *(local AI only)* | ✅ |
| AI assistant: **paid providers** (Anthropic, OpenAI, DeepSeek, Grok, Gemini), multi-key & **per-organization** config | ❌ | ✅ |

> **Upgrade path**: Pro's database schema is a **superset** of Community's, so your data ports over cleanly. Self-hosting Pro applies additive schema migrations automatically on first start. Moving to AllSafe's hosted SaaS imports your data and assigns it to your organization (tenant). Either way you keep all your data.

---

## Screenshots

<div align="center">

**Dashboard**
<br/>
<img src="screenshots/1-dashboard.png" alt="Dashboard" width="900"/>

<br/><br/>

| **Finding Editor** | **PDF Report** |
|:---:|:---:|
| <img src="screenshots/2-editor-hallazgos.png" alt="Finding Editor" width="440"/> | <img src="screenshots/4-reportes.png" alt="PDF Report" width="440"/> |

<br/>

| **Command Arsenal (2,300+ commands)** | **Techniques Browser** |
|:---:|:---:|
| <img src="screenshots/3-arsenal-comandos.png" alt="Command Arsenal" width="440"/> | <img src="screenshots/5-tecnicas.png" alt="Techniques Browser" width="440"/> |

<br/>

| **OSINT / Recon** | **Notes** |
|:---:|:---:|
| <img src="screenshots/8-OSINT.png" alt="OSINT Recon" width="440"/> | <img src="screenshots/9-notas.png" alt="Notes" width="440"/> |

<br/>

| **Research Papers - Exploit-DB Integration** | **Research Papers - Structured Editor** |
|:---:|:---:|
| <img src="screenshots/10-explot-db.png" alt="Exploit-DB Integration" width="440"/> | <img src="screenshots/7-papers.png" alt="Research Papers Editor" width="440"/> |

<br/>

| **Scripts Library** | **Attack Map** |
|:---:|:---:|
| <img src="screenshots/6-scripts.png" alt="Scripts Library" width="440"/> | <img src="screenshots/11-attackmap.png" alt="Attack Map" width="440"/> |

<br/>

**Engagement Workspace**
<br/>
<img src="screenshots/12-engagement.png" alt="Engagement Workspace" width="900"/>

<br/><br/>

**PDF Report**
<br/>
<img src="screenshots/13-pdf.png" alt="PDF Report" width="900"/>

</div>

---

## Key Features

### Engagement Lifecycle
- **Client management** - company, industry, contact, engagement history
- **Engagements** - full lifecycle with structured phases: Planning → Recon → Scanning → Exploitation → Post-Exploitation → Reporting; or **custom mode** - create engagements with fully custom phases (free-form name, work plan, document uploads and progress updates)
- **Operation logs** - timestamped command/tool logs per phase, with target, tool, command, notes and outcome; **Scope sync** - one-click import of all unique targets from logs into the scope sheet with inferred ports and OS
- **Scope management** - in/out-of-scope assets with OS type, port list, pwned flag, and vulnerability summary
- **Evidence uploads** - file attachments **per phase** (one evidence panel per phase); sidebar shows evidence count (`ev.`) and the button highlights with a badge when files are attached; included in ZIP export/import
- **MITRE ATT&CK mapping** - techniques linked directly to the engagement
- **i18n** - full English/Spanish interface, switchable at runtime

### Findings
- **Full finding editor** with severity (Critical/High/Medium/Low/Info), status tracking, affected asset, description, steps to reproduce, and executive summary
- **CVSS 3.1 visual calculator** - interactive vector builder (AV/AC/PR/UI/S/C/I/A), score computed in real time
- **CWE + OWASP mapping** - per finding classification
- **MITRE tactic + technique** - mapped at the finding level
- **Business risk + exploitability** assessment fields
- **CVE auto-populate** - enter a CVE ID, Gungnir queries the NVD API and auto-fills CVSS vector, score, description, and CWE
- **Finding templates** - 22 built-in templates + custom library

### Reports
- **PDF generation** - pentest report with executive and technical sections
- **Per-operator logo** - uploadable from profile settings

### Arsenal & Reference
- **Command library** - 2,300+ categorized, searchable pentest commands including OWASP ZAP (passive scan, active scan, API/OpenAPI scan, proxy mode, HTML/JSON report), Burp Suite, tshark, searchsploit, smbmap, wes-ng and more
- **Script manager** - store and organize custom scripts
- **Library** - reference resources and documentation
- **Writeups** - vulnerability writeup management
- **Techniques browser** - searchable MITRE-style technique reference
- **Notes** - personal markdown notes with tag system, pin support, and read-only formatted viewer; optionally linked to a specific engagement; shareable with other users

### AI assistant (Forseti)
- **Works inside the system** - opens from any screen, knows where the person is and does the work: looks up and works engagements, findings, the vulnerability inventory and the command arsenal
- **With the permissions of whoever uses it** - every tool is the system's own API called with the person's session: it can do what that role (admin / pentester) can and nothing more, and never administration (users, roles, settings, credentials, audit)
- **Nothing changes without approval** - every write stays proposed until the person approves it, and what was done goes to the audit log
- **Local AI only** - runs on Ollama or an OpenAI-compatible server on your own network; a provider that would send data off your machine is refused. For data-privacy reasons no engagement data leaves your infrastructure. Set it in `.env` (`ASISTENTE_PROVEEDOR=ollama`). Recommended models: minimum `qwen2.5:7b` (~5 GB, 8 GB GPU), recommended `qwen2.5:14b` (~9 GB) for better multi-step reasoning
- Paid providers (Anthropic, OpenAI, DeepSeek, Grok, Gemini), loading several keys at once and per-organization configuration are **Pro** only

### Engagement Export/Import
- **Export ZIP** - export any engagement as a portable ZIP from the engagement sidebar; full fidelity: findings (CVSS, MITRE, CWE, original status), operation logs (timestamps preserved), scope with ports/OS/pwned, techniques, phase metadata and notes; filename uses engagement title
- **Import ZIP** - import an engagement ZIP on any Gungnir instance; all data is re-created with new IDs; clients are matched by name or created automatically; compatible with v1.0 and v2.0 ZIP format
- **Community repository** - share and download engagement templates via [`community-engagements/`](community-engagements/); ideal for CTF walkthroughs, training scenarios and methodology examples

### Scanner XML Import
Import findings from scanner output files directly into any engagement phase:

| Scanner | Format | Severity mapping |
|---------|--------|-----------------|
| Nessus | `.nessus` (XML) | Plugin severity 0-4 → info/low/medium/high/critical |
| Burp Suite | `.xml` | Issue severity string → mapped |
| OpenVAS | `.xml` | CVSS base score → severity bucket |
| Nmap | `-oX .xml` | Per-port heuristic → info default |

### Vulnerability Management
Continuous tracking per client, separate from engagements: an engagement has a start and an end, while periodic scans show the state of the client's infrastructure over time.
- **Single asset inventory per client** - every vulnerability belongs to an asset. Scans add the hosts they find; an IP alone never merges two assets, it is left for a person to review
- **Manual import** of Nessus, OpenVAS, Nmap, ZAP and Burp files, and of code and image analysis in SARIF 2.1.0, Trivy JSON and Nuclei JSONL. Code and image findings hang from the repository (`repo:host/org/app`) or the image without its tag (`imagen:registry/app`) as software assets. Re-importing the same scan does not duplicate anything: the same CVE (or scanner rule) on the same asset and port is one vulnerability, even if two tools report it
- **Close and reopen** - a vulnerability closes on its own only when a scan from the same tool covered its asset and did not find it again; if it comes back, it reopens. Accepted risk and false positive are decisions of a person and no import changes them
- **History** of every change and every import, with what was new, closed, reopened or unchanged, and a vulnerabilities tab in each asset
- **Take to an engagement** - from the vulnerability sheet or in bulk from the list, a vulnerability becomes a finding of an engagement of the same client, never duplicated, with history on both sides. A passed retest shows up in the sheet with a shortcut to close the vulnerability manually; it does not close it by itself
- **Priority and due dates** - EPSS (FIRST) and the KEV catalog (CISA) are downloaded once a day, free of charge. Priority combines severity, EPSS and KEV; due dates by severity (7/30/90/120 days by default, per client if needed), at most 15 days for anything in KEV. Metrics: overdue, due soon, in KEV, MTTR, age and 12-week trend
- Set `VULN_FUENTES_EXTERNAS=0` on installations without internet access: everything works with what is already stored
- Scheduled connectors (Wazuh, OpenVAS) and the import API for CI/CD are part of Gungnir Pro. The database schema is the same, so moving to Pro keeps the full history

### OSINT / Recon
- **Shodan** - IP intelligence, open ports, CVEs, geolocation
- **VirusTotal** - domain/IP reputation and threat intel
- **Censys** - certificate and infrastructure data
- **crt.sh** - certificate transparency subdomain enumeration
- **RDAP** - domain registration and ownership data
- **DNS** - A, MX, NS, TXT, CNAME resolution

### Security & Auth

Security is a first-class feature here - the same hardening baseline as the commercial AllSafe suite:

- **JWT** - 12h expiry with `token_version` revocation on password change or user disable
- **TOTP 2FA** - RFC 6238, setup via QR code, disable with confirmation
- **Account lockout** - 5 failed attempts → 15-minute lockout, **persisted in the database** (survives restarts)
- **bcrypt** password hashing (per-user salt)
- **Security headers** (Helmet) + **HTTP rate limiting** on the API (1000 req/15 min, the panel files do not count); sign-in has its own limit of 30 attempts per 15 minutes per address, on top of the per-account lockout
- **Role-based access control** - `admin` / `auditor` / `pentester` with fine-grained route guards
- **Audit log** - all create/update/delete/import actions logged with user, IP, and timestamp
- **100% parameterized SQL** - no string-built queries, no injection vectors (OWASP Top 10 2021)
- **Fail-fast startup** - the backend refuses to boot with a missing, example or shorter than 32 characters `JWT_SECRET`
- **CORS** locked to the configured origin (no wildcard)

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Node.js 24 LTS + Express (single-file, fast startup) |
| Frontend | React 19 + Vite + TanStack Router |
| UI | shadcn/ui + Tailwind CSS v4 |
| State | Zustand (auth) + TanStack Query (server state) |
| Charts | Recharts |
| Database | MySQL 8.4 LTS (8.0+) / MariaDB 10.11+ |
| Auth | JWT + bcryptjs + pure-JS TOTP (RFC 6238) |
| PDF | jsPDF + html2canvas |
| File upload | multer (evidence, scanner XML, logos) |
| i18n | react-i18next |

---

## Requirements

| Component | Version |
|---|---|
| Node.js | **24 LTS, 24.22.1 or later**. That release carries the October 2026 security fixes. Node.js 20 reached end of life and no longer gets patches, so it is not supported |
| MySQL | 8.4 LTS recommended (8.0 or later works). MariaDB 10.11+ is also supported |
| Docker (option B) | Docker Engine 24+ with Compose v2. The images are `node:24-alpine` and `mysql:8.4` |
| Operating system (option A) | Ubuntu 22.04 / 24.04 or Debian 12, with security updates applied |

Every release is checked with `npm audit` on backend and frontend, and ships with **0 known vulnerabilities** in its dependencies. Keep Node.js on the latest 24.x patch and rebuild the Docker image (`docker compose build --pull`) when a new one comes out.

## Installation

After installing, try importing a community engagement to explore all features: go to **Engagements → Import** and select a `.zip` from [`community-engagements/`](community-engagements/).

### Option A - Install script (recommended for Linux servers)

```bash
git clone https://github.com/allsafe-ar/gungnir-community.git
cd gungnir-community
chmod +x install.sh && sudo ./install.sh
```

Tested on Ubuntu 22.04 / 24.04 and Debian 12. Installs Node.js, MySQL, nginx and PM2 automatically.

### Option B - Docker

```bash
git clone https://github.com/allsafe-ar/gungnir-community.git
cd gungnir-community
cp .env.example .env
# Edit .env: set DB_PASSWORD, DB_ROOT_PASSWORD and JWT_SECRET (openssl rand -hex 32)
docker compose up -d
```

### Option C - Manual

```bash
# Backend
cd backend
npm install
cp .env.example .env
# Edit .env: DB credentials + strong JWT_SECRET (min 32 chars)
npm start

# Frontend
cd frontend
npm install
npm run build   # Production build → dist/
```

Initial credentials (first run): user `admin`. There is no default password: it is taken from `ADMIN_PASSWORD_INICIAL` if set, otherwise a random one is generated and printed **once** in the backend log (`pm2 logs gungnir` or `docker compose logs app`). The first login requires changing it. Existing accounts are never modified.

---

## Architecture

```
gungnir-community/
├── backend/
│   ├── server.js              # Single-file Express backend
│   ├── inventario/            # Shared asset inventory module (copy of the AllSafe canonical one)
│   ├── inventario-community.js  # Inventory adapter (assets per client)
│   ├── vulnerabilidades*.js   # Vulnerability management: routes, engine, priority, EPSS/KEV
│   ├── importacion-escaneres.js # Scanner parsers for vulnerability management
│   ├── integrations/
│   │   ├── recon.js           # OSINT integrations (Shodan, VT, Censys, etc.)
│   │   └── http.js            # HTTP helper
│   ├── package.json
│   └── .env.example
└── frontend/
    ├── src/
    │   ├── features/          # One directory per feature domain
    │   ├── routes/            # TanStack Router file-based routing
    │   ├── components/        # Shared UI components + layout
    │   ├── stores/            # Zustand auth store
    │   ├── lib/               # API client, PDF generation, utilities
    │   └── locales/           # es.json + en.json
    └── ...
```

---

## Roles

| Role | Capabilities |
|------|-------------|
| `admin` | Full access - users, settings, all engagements, API keys |
| `auditor` | Create and manage engagements, findings, import scans - no user management |
| `pentester` | Operate within assigned engagements - create findings, logs, evidence |

---

## Roadmap

### v1.1
- [x] Arsenal expanded to 2,300+ commands (tshark, searchsploit, smbmap, wes-ng, SysNative PS, OWASP ZAP and more)
- [x] **Export/Import engagements (ZIP)** - portable engagement exchange across instances
- [x] **Community Engagements repository** - share and download real engagement templates via `community-engagements/`
- [x] Inline engagement title editing
- [x] Engagement auto-status - when all phases complete, status updates automatically

### v1.2 - v1.5 (delivered)
- [x] Markdown in findings, CSV export, per-user theme and new AD / IoT / Mobile finding templates (v1.2)
- [x] Remediation / retest tracking, time tracking, WSTG v4.2 + PTES coverage, ATT&CK Navigator layer export, evidence annotations and finding alerts (v1.3)
- [x] Vulnerability management per client with EPSS, KEV, priority and due dates (v1.4)
- [x] SARIF 2.1.0, Trivy and Nuclei import, and taking a vulnerability to an engagement (v1.5)

### Next
- [ ] Nmap auto-promote findings (port-based risk rules)
- [ ] More community engagement templates (web app, AD, IoT, mobile)
- [ ] Word/Docx report templates

---

## Legal Notice

Gungnir is designed exclusively for use in authorized environments: professional pentest engagements, Red Team exercises, security audits and CTF competitions - always with explicit written authorization from the system owner.

Using offensive security tools against systems without authorization is illegal in most jurisdictions. AllSafe Security Solutions and the authors of this platform assume no responsibility for unauthorized or unlawful use. The operator is solely responsible for ensuring the corresponding authorization before conducting any security assessment.

---

## Author

Created by **Eduardo Emiliano Alaniz** ([@h4wkby73](https://github.com/h4wkby73))
[AllSafe Security Solutions](https://www.allsafe.com.ar)

---

## Trademark Notice

The names "AllSafe", "AllSafe Security Solutions", "Gungnir" and all associated logos are trademarks of AllSafe Security Solutions. The AGPL-3.0 license covering this software does not grant any rights to use these names or logos. You may not use them to identify, endorse or promote products derived from this software without prior written permission from AllSafe Security Solutions.

---

## License

GNU Affero General Public License v3.0 - see [LICENSE](LICENSE) file.

If you modify and deploy Gungnir Community as a service, you must publish your modifications under the same license.

---

## Security

Found a vulnerability? Please report it privately - see [SECURITY.md](SECURITY.md).

---

<div align="center">
  <sub>Powered by <a href="https://www.allsafe.com.ar">AllSafe Security Solutions</a></sub>
</div>
