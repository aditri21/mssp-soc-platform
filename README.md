# 🛡️ MSSP SOC AI — Multi-SIEM Correlation, Response & Reporting Platform

**Multi-tenant SOC investigation & MSSP management platform.**
Connects to **UTMStack**, **Wazuh**, or **Elasticsearch / ELK** — one platform,
one normalized schema, one MSSP view across every customer.

Real-time correlation · automated AI investigation · MITRE ATT&CK ·
**7-stage incident response** · **measured SLA** · **SOAR with an approval gate** ·
**Wazuh Active Response execution** · IOC detection · noise reduction ·
live log ingestion · customer portal · per-customer PDF reporting — in a fast,
bilingual (🇮🇩 ID / 🇬🇧 EN) UI.

> **v3.8** · Production-ready (Docker · systemd · Ubuntu/VPS installers · built-in HTTPS)
> and fully demoable **offline** (built-in simulator + heuristic AI).
> Connect a SIEM and it switches to live data automatically.

---

## 📊 Honest metrics by design

Every number is **measured, not estimated**:

- **MTTA / MTTR** — computed from real `acknowledgedAt` / `resolvedAt` timestamps.
  No case reached that stage yet? The UI shows **"—"**, never a placeholder.
- **Automation rate** — share of alerts a playbook actually actioned.
- **SLA compliance** — met vs breached against *your* targets.
- **Detection rules** — real fire counts; top SIEM rules from actual alerts.
- **IOC hits** — per-indicator counters, so you see which feeds earn their place.
- **Event volume** — real SIEM logs on live tenants (simulator only on demo tenants);
  the chart states which source is in use.
- **Containment** — the execution log records what Wazuh actually replied.
  A blocked or failed action is shown as blocked or failed, never as success.
- **Geo & MITRE** — only what the SIEM actually sent. No location is inferred
  from an IP, no tactic is guessed from an alert title. Unmapped alerts are
  counted and shown as unmapped.
- **Storage** — usage is shown against its limit. A number pinned at the limit
  means *buffer full*, not *that many records*.
- **Secrets** — a leaked `store.json` or backup exposes no customer credentials.

## ⚡ Performance-first UI

All GPU-heavy effects permanently removed — no `backdrop-filter`, no animated
background, no keyframes, no transitions. Solid surfaces, minimal repaints,
smooth on low-power VMs and remote/VDI consoles. Settings loads its four tabs in
parallel and fetches only what the open tab renders.

---

## ✨ Feature matrix

| Area | Capabilities |
|------|--------------|
| 🔌 **Multi-SIEM connectors** | **UTMStack** (login/JWT · internal key · API key) · **Wazuh** (Indexer/OpenSearch + Wazuh API) · **ELK** (Basic or API-Key) — chosen **per customer** |
| 📥 **Live ingestion** | Alerts **and raw log lines** pulled on an interval, normalized, streamed over WebSocket. Per-connector alert & log index (`v11-log-*`, `wazuh-alerts-*`, `filebeat-*`…) |
| 🏢 **Multi-tenant MSSP** | Onboard/offboard · **isolated data per tenant** · company logo · customer switcher · cross-customer dashboard + Global Threat Map |
| 🔐 **RBAC** | `admin` · `ciso` · `manager` · `analyst` · `viewer` · **`client`** (customer portal) |
| 🛡️ **Login hardening** | Optional **email MFA**: 6-digit code stored as SHA-256, constant-time compare, single use, expiry + attempt cap + resend cooldown. **Lockout** after repeated failures with an admin unlock list. Wrong password and unknown email return the *same* message — no account enumeration |
| 🔒 **HTTPS built in** | Serves TLS itself; generates a self-signed certificate covering the machine's IPs and hostnames when none is supplied. HTTP and HTTPS run side by side, or `FORCE_HTTPS=true` to redirect |
| 🔑 **Encryption at rest** | Every stored SIEM credential and the SMTP password sealed with **AES-256-GCM** keyed from `APP_SECRET` before touching disk or a backup. Plaintext lives only in memory; old stores migrate on first boot |
| ⚡ **Correlation** | Sliding-window rules (`R-BF-ESCALATE`, `R-KILLCHAIN`, `R-LATERAL`, `R-EXFIL`, `R-C2`) → incidents with a **causality attack-tree** |
| 🔎 **Automated investigation** | Every correlated incident is **enriched and analysed the moment it appears** — observable reputation, root cause, recommended actions. Serial queue, severity threshold, on/off in Settings |
| 🌐 **Observable enrichment** | Public IPs, domains and hashes checked against the tenant's IOCs and abuse.ch feeds. **Internal RFC1918 addresses and hostnames are never sent to a third party** — refused before any network call |
| 🚨 **Alert triage** | **Investigate** · **Escalate** (creates an incident case) · **Close** · **False positive**, with a date-range filter for past days |
| 🧯 **Incident response** | 7-stage board: Detected/Open → In Investigation → Awaiting Client → Escalated → Mitigated → Remediated → Closed |
| 🧾 **Case management** | Per-incident activity log: notes, assignment, escalation, status changes. Tracks `firstResponseAt` / `firstResponder` and time-to-first-response |
| ⏱️ **SLA** | Ack/resolve targets **per severity, per customer** · `on_track`/`at_risk`/`breached` · compliance % · watchdog auto-escalates |
| 🤖 **SOAR automation** | Safe actions run automatically (`assign` `open_incident` `escalate` `notify_email` `tag` `suppress`). Containment is never automatic — queued for approval first |
| 🎛️ **Advanced playbook triggers** | Field conditions on any attribute with 14 operators (`in_cidr`, `regex`, `gte`, `not_in`…), `all`/`any`/`none` logic, business-hours windows per timezone, and a **dry-run** against recent data |
| ✏️ **Playbook management** | Create, **edit**, **duplicate** and **delete** playbooks from the UI, with a dry-run button that reports how many recent alerts a trigger would match before you save |
| 🛑 **Active Response** | Approved containment is **executed on the endpoint** via Wazuh (`PUT /active-response`). Modes `off` · `dry_run` (default) · `live`. Seven guards, mandatory agent id, per-hour rate limit, execution log with revert |
| 🎯 **Threat intel** | **IOC engine** matching every incoming alert; hits tag the alert, raise severity one level at confidence ≥ 80, and bump per-IOC counters. Field-based hunting. Real detection-rule counts |
| 🔇 **Noise reduction** | Duplicate grouping · noisiest-rule ranking with FP rate · suppression rules (wildcard, optional expiry) · safe tuning recommendations. **A confirmed IOC hit is never suppressed** |
| 📊 **SOC Operations** | **Triage funnel** (names the biggest drop-off), **SLA aging queue** (breached first), **MTTA/MTTR trend** with a direction verdict, **hour×day heatmap** in the customer's timezone, **per-analyst workload**. Unowned work is reported, not hidden |
| 🌍 **Global Threat Map** | Two modes. **Global** aggregates live public intelligence (abuse.ch Feodo Tracker · URLhaus · optional SANS DShield) into country dots, attack-type breakdown and a live C2 ticker. **Customer** shows your own alert origins. Never mixed |
| 🏢 **Customer portal** | A `client` account sees only its own customer: posture, incidents, SLA, PDF report. Read-only by permission set, pinned to its tenant even if scope says `*` |
| 📄 **Customer reporting** | 13-section managed-SOC report → HTML + **real PDF** + email + history. Findings and recommendations derived from the actual numbers |
| 📅 **Scheduled reports** | Customer PDF emailed automatically (daily/weekly/monthly). Refuses to enable until SMTP works; sends once per due window |
| 🔔 **Chat notifications** | Slack · Telegram · Teams · generic webhook. Summary only — raw logs, analyst notes and credentials are never sent to a chat channel |
| 🧠 **AI analytics** | Root cause · impact · risk score · recommendations · MITRE mapping · **SOC chat copilot** with structured replies — live LLM (OpenAI/Anthropic/Azure/local) **or** offline heuristic |
| 📁 **Log analysis** | Real-time `.log` stream with host/source/keyword filter and date range; tailing pauses while viewing history |
| 💾 **Storage & retention** | Per-collection limits configurable and reported. Audit policy: `archive` (default — trimmed rows appended to `data/audit-archive/*.jsonl`), `keep`, or `cap` |
| 🗄️ **Backup & restore** | One-click snapshot download; restore validates the file, refuses a backup with no users, and writes a safety copy **before** overwriting |
| ⚙️ **In-app settings** | Four tabs: Account & Appearance · Users · Platform · Data & Security. Branding, favicon, SMTP, threat feed, simulator, MFA, retention, backups |
| 👤 **Profile** | Self-service name, email and avatar; password change with current-password verification |
| 🧾 **Audit** | Immutable per-tenant trail: triage, approvals, automation runs, IOC matches, config changes |

---

## 🧭 Menus

| Group | Menus |
|---|---|
| **Monitoring** | Overview · MSSP Dashboard · Event Correlation · Alert Triage · Noise Reduction · Log Analysis |
| **Investigation** | Investigations · Incident Response · SOC Operations · AI Copilot |
| **Intelligence** | Threat Intel · Analytics |
| **Governance** | Customer Reporting · Automation & SLA · Audit Logs |
| **Administration** | Tenants · Settings |
| **Customer portal** | Security Overview (role `client` only) |

---

## 🚀 Quick start

### Local / development
```bash
npm install && cp .env.example .env && npm start      # → http://localhost:8899
```

### Docker — bridge network
```bash
cp .env.example .env && docker compose up -d --build      # → http://localhost:8899
```

### Docker — host network (recommended when the SIEM is on the same host/LAN)
Use this when the platform must reach Wazuh/UTMStack on the Docker host or the
local network: the container shares the host's network stack, so `10.x` / `192.168.x`
addresses resolve exactly as they do from the host itself.
```bash
cp .env.example .env
docker compose -f docker-compose.hostnet.yml up -d --build
# → http://<host-ip>:8899
```

| Compose file | Use it when |
|---|---|
| `docker-compose.yml` | default; bridge network, ports published (8899, optional 443) |
| `docker-compose.hostnet.yml` | the SIEM lives on the host or LAN and must be reachable directly |
| `docker-compose.vps.yml` | public VPS reached by bare IP; nginx on :80, app not exposed |

Everyday commands (swap `-f` for the file you use):
```bash
docker compose -f docker-compose.hostnet.yml ps          # status
docker compose -f docker-compose.hostnet.yml logs -f     # logs
docker compose -f docker-compose.hostnet.yml up -d --build   # update
docker compose -f docker-compose.hostnet.yml down        # stop  (NEVER add -v)
```

### VPS Ubuntu — reached by bare IP, no `:8899`
```bash
sudo bash deploy/install-vps.sh          # Docker + random .env + firewall + nginx :80
```
Full guide → **[docs/INSTALL_VPS.md](docs/INSTALL_VPS.md)**

### Ubuntu production (systemd)
```bash
sudo bash deploy/install-ubuntu.sh
```
Full guide → **[docs/INSTALLATION_UBUNTU.md](docs/INSTALLATION_UBUNTU.md)**

### Upgrade without losing data
Data lives in the Docker named volume `soc-data`. Copy app files **excluding
`data/` and `.env`**, then rebuild. **Never** `docker compose down -v`.
```bash
rsync -a --delete --exclude 'data/' --exclude '.env' --exclude 'node_modules/' /tmp/new/mssp-soc-platform/ ./
docker compose up -d --build
```

---

## 🔒 HTTPS

The platform can serve TLS itself — useful on a LAN where a public CA
certificate is impossible because you connect by IP.

```bash
# .env
TLS_ENABLED=true
TLS_PORT=443                       # 443 → URL with no port number
TLS_HOSTS=192.168.232.152,soc.kantor.local
FORCE_HTTPS=false                  # true → HTTP only redirects to HTTPS
```

- `https://192.168.232.152` and `http://192.168.232.152:8899` both work by default.
- No certificate supplied? One is generated into `data/certs/`, covering this
  machine's IPs and hostnames (subjectAltName), and reused across restarts.
- Port 443 needs privileges: run in Docker, or
  `sudo setcap cap_net_bind_service=+ep $(which node)`. If binding is refused the
  app falls back to `TLS_FALLBACK_PORT` (8443) **and says why** instead of dying.
- WebSockets follow the scheme automatically (`wss://` under TLS).

> **The browser warning is expected.** A self-signed certificate stops
> eavesdropping, but the browser cannot verify *who* it is talking to. Trust the
> certificate on client machines, or use a real domain + CA certificate, to make
> the warning go away. It is not a bug.

---

## 🔑 Sign-in accounts

Created on first boot. **The login page does not display them** — keep this list:

| Role | Email | Password | Lands on |
|------|-------|----------|----------|
| MSSP Admin | `admin@mssp.local` | `ChangeMe!2026` | MSSP Dashboard |
| CISO | `ciso@mssp.local` | `Ciso!2026` | CISO Dashboard |
| SOC Manager | `manager@mssp.local` | `Manager!2026` | Manager Dashboard |
| SOC Analyst | `analyst@mssp.local` | `Analyst!2026` | Analyst Dashboard |

> Change before production. Settings → Data & Security flags any account still
> using a shipped default.

---

## 🔌 Connecting a SIEM

**Tenants → (customer) → Integrate → SIEM / Data Source** → **Test Connection**.

| Connector | Auth | Alert index | Log index |
|---|---|---|---|
| **UTMStack** | Login (user/pass → JWT) · Internal Key · API Key | `v11-alert-*` | `v11-log-*` |
| **Wazuh** | Indexer Basic auth + optional Wazuh API user | `wazuh-alerts-*` | `wazuh-alerts-*` (or `wazuh-archives-*`) |
| **ELK** | Basic **or** API Key | `.alerts-security.alerts-*` | `filebeat-*` |

- **Base URL** = the address your browser uses. HTTP→HTTPS redirects are followed.
- **Self-signed certificates** supported — leave *Verify TLS* off (on-prem default).
- If **Log Analysis** is empty, check the tenant's **Log Index** — the stream
  states its data origin (`dari SIEM` / `simulator` / `belum ada log`).

Details → **[docs/INTEGRATION_UTMSTACK.md](docs/INTEGRATION_UTMSTACK.md)**

---

## ⏱️ SLA & automation

Default targets (minutes; editable per customer):

| Severity | Acknowledge | Resolve |
|---|---|---|
| critical | 15 | 240 |
| high | 30 | 480 |
| medium | 120 | 1440 |
| low | 480 | 4320 |

**7 playbooks seeded per tenant.** Triggers match severity, category, MITRE
technique, risk score, SLA state, **field conditions** and **business hours**.
A watchdog runs every minute and auto-escalates breached incidents.

> **Containment safety:** `isolate_host`, `block_ip` and `disable_user` are never
> executed automatically. Only after an analyst approves — and only when the
> tenant is in `live` mode — is a command sent to Wazuh. Default is `dry_run`:
> the agent is resolved and the exact payload is shown, but nothing is sent.
> **`isolate_host` is unmapped by default** because stock Wazuh has no isolation
> script, and silently substituting an IP block would misrepresent what was done.
>
> Full setup and guards → **[docs/ACTIVE_RESPONSE.md](docs/ACTIVE_RESPONSE.md)**

---

## ⚙️ Configuration (`.env`)

| Group | Keys |
|---|---|
| **Core** | `PORT` `NODE_ENV` `PUBLIC_BASE_URL` `APP_SECRET` `DATA_DIR` |
| **HTTPS** | `TLS_ENABLED` `TLS_PORT` `TLS_FALLBACK_PORT` `FORCE_HTTPS` `TLS_HOSTS` `TLS_CERT_FILE` `TLS_KEY_FILE` |
| **Bootstrap admin** | `BOOTSTRAP_ADMIN_EMAIL` `BOOTSTRAP_ADMIN_PASSWORD` |
| **UTMStack default** | `UTMSTACK_BASE_URL` `UTMSTACK_AUTH_MODE` `UTMSTACK_USERNAME` `UTMSTACK_PASSWORD` `UTMSTACK_INTERNAL_KEY` `UTMSTACK_API_KEY` `UTMSTACK_ALERT_INDEX` `UTMSTACK_LOG_INDEX` `UTMSTACK_INSECURE_TLS` `UTMSTACK_POLL_MS` |
| **AI** | `AI_PROVIDER` `AI_API_KEY` `AI_MODEL` `AI_BASE_URL` `AI_TEMPERATURE` |
| **Email** | `MAIL_TRANSPORT` `MAIL_FROM` `SMTP_*` `OAUTH_*` |
| **Simulator** | `SIMULATOR_ENABLED` `SIMULATOR_EPS` |

Per-tenant SIEM/AI credentials and SLA targets set in the UI **override** these.
`APP_SECRET` also derives the encryption key for stored secrets — set it before
entering credentials and do not change it afterwards.

---

## 🗂️ Project structure
```
mssp-soc-platform/
├── server.js               # Express + WebSocket + simulator + SIEM poller + schedulers + TLS
├── config.js  routes.js
├── lib/
│   ├── connectors.js       # factory (UTMStack / Wazuh / ELK) + alert & log normalization
│   ├── utmstack.js         # UTMStack client (multi-auth, self-signed TLS, redirects)
│   ├── correlation.js      # correlation engine · causality chain · IR stages
│   ├── opsanalytics.js     # funnel · SLA aging · response trend · heatmap · workload
│   ├── enrichment.js       # observable reputation (privacy-guarded)
│   ├── response.js         # Active Response execution · safety guards
│   ├── automation.js       # SOAR engine · advanced triggers · approval gate
│   ├── loginguard.js       # email MFA · lockout · anti-enumeration
│   ├── secretbox.js        # AES-256-GCM encryption at rest
│   ├── tls.js              # HTTPS material · self-signed generation
│   ├── notify.js           # Slack / Telegram / Teams / webhook
│   ├── threatfeed.js       # public threat-intel aggregator
│   ├── geo.js  ioc.js  noise.js  sla.js  ai.js  pdf.js  mailer.js  mitre.js  rbac.js  auth.js  store.js
├── public/index.html       # single-file SPA (no build step)
├── deploy/  docs/  tests/
```

---

## 🌐 Key API endpoints

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/auth/login` · `/auth/mfa/verify` · `/auth/mfa/resend` | sign in · second factor |
| `PUT` | `/api/auth/profile` · `POST /auth/password` | own profile · own password |
| `GET/PUT` | `/api/tenants` · `/api/tenants/:id` | list / configure customers |
| `POST` | `/api/tenants/:id/test-connection` · `/sync` | connector diagnostics · pull alerts |
| `GET` | `/api/tenants/:id/overview?range=` | KPIs, severity mix, series, geo + diagnostics, SLA |
| `GET` | `/api/tenants/:id/ops-analytics` | funnel · aging · trend · heatmap · workload |
| `GET` | `/api/tenants/:id/alerts?from=&to=` · `/incidents` · `/logs` | data with date-range filter |
| `GET/POST` | `/api/tenants/:id/incidents/:iid/case` | case activity log |
| `POST` | `/api/tenants/:id/policies/simulate` | dry-run a playbook trigger |
| `GET` | `/api/tenants/:id/approvals` · `POST /approvals/:aid/decide` | approval queue (approve triggers execution) |
| `GET/PUT` | `/api/tenants/:id/response` · `GET /response/executions` | Active Response config · execution log |
| `GET` | `/api/portal/overview` · `/portal/report.pdf` | customer portal (`client` only) |
| `GET/PUT` | `/api/system/{branding,smtp,threatfeed/settings,login-security,notify,report-schedule,retention,security}` | platform settings |
| `GET` | `/api/system/backup` · `POST /system/restore` | snapshot · validated restore |
| `GET` | `/api/favicon` | branded tab icon (public) |
| `WS` | `/ws?token=…&tenant=…` | realtime events · alerts · incidents · logs |

---

## 🧪 Tests

```bash
node tests/tls.test.js               # 13 — HTTPS handshake, wss, redirect, cert reuse
node tests/secrets-at-rest.test.js   # 19 — credentials encrypted on disk, auto-migration
node tests/login-portal.test.js      # 31 — MFA, lockout, enumeration, portal isolation
node tests/active-response.test.js   # 34 — containment safety guards + execution
node tests/settings-ops.test.js      # 31 — retention, backup/restore, password change
node tests/investigate-case.test.js  # 26 — enrichment privacy, playbook logic, case timeline
node tests/ops-notify.test.js        # 25 — funnel/aging/trend maths, webhook data hygiene
node tests/threatfeed.test.js        # 24 — feed parsing, aggregation, offline degradation
node tests/live-views.test.js        # 22 — threat map, ATT&CK, event stream from SIEM alerts
node tests/profile.test.js           # 17 — profile validation, privilege boundaries
node tests/favicon.test.js           # 15 — favicon fallback chain and validation
node tests/date-range.test.js        # 12 — date filtering across timezones
node tests/playbook-crud.test.js     #  9 — playbook create/edit/delete + permissions
```

## 📚 Docs
- [VPS deployment (bare IP, HTTPS)](docs/INSTALL_VPS.md)
- [Ubuntu installation](docs/INSTALLATION_UBUNTU.md)
- [SIEM integration & troubleshooting](docs/INTEGRATION_UTMSTACK.md)
- [Active Response — executing containment](docs/ACTIVE_RESPONSE.md)
- [Architecture](docs/ARCHITECTURE.md)

## 🔒 Production checklist
- [ ] Strong `APP_SECRET` **before** entering SIEM credentials; never change it afterwards
- [ ] Change bootstrap/demo passwords (Settings flags accounts still on defaults)
- [ ] Enable HTTPS (`TLS_ENABLED=true`); trust the certificate on client machines, or use a domain + CA cert
- [ ] Enable MFA once SMTP is verified; keep one break-glass admin (`mfaExempt`)
- [ ] Per-tenant SIEM credentials tested green · Log Index verified
- [ ] SLA targets agreed with each customer
- [ ] Active Response: `ossec.conf` declared · preflight green · **stay in `dry_run`** until verified
- [ ] Protected hosts, accounts and IP allowlist filled in before enabling `live`
- [ ] Create `client` accounts per customer for the portal — never share a SOC account
- [ ] Simulator **off** once real data flows
- [ ] Download a backup and store it off-box; check retention for collections at their limit
- [ ] For scale: swap the JSON store for PostgreSQL (see `docs/ARCHITECTURE.md`)

## ⚖️ License
MIT. UTMStack, Wazuh, Elastic and related marks belong to their respective
owners; this project is an independent integration.
