# 🏗️ Architecture

## Overview
```
                    ┌──────────────────────────────────────────────┐
   Browser (SPA)    │  public/index.html — glassmorphic bilingual  │
   Chart.js + WS ◄──┤  dashboards · correlation · investigations   │
                    └───────────────▲──────────────┬───────────────┘
                          REST /api │              │ WebSocket /ws (realtime)
                    ┌───────────────┴──────────────▼───────────────┐
                    │             server.js (Express)              │
                    │  routes.js · RBAC · audit · WS hub           │
                    ├──────────────────────────────────────────────┤
                    │ lib/correlation  lib/ai  lib/simulator       │
                    │ lib/utmstack     lib/mailer  lib/store        │
                    └───────┬───────────────┬──────────────┬───────┘
                            │ Utm-Api-Key    │ AI provider  │ SMTP/OAuth2
                    ┌───────▼──────┐  ┌──────▼──────┐ ┌─────▼──────┐
                    │  UTMStack    │  │ OpenAI/     │ │  Mail      │
                    │ SIEM/SOAR/XDR│  │ Anthropic/… │ │  server    │
                    │ (OpenSearch) │  └─────────────┘ └────────────┘
                    └──────────────┘
```

## Components

**server.js** — Express app: serves the SPA, mounts the REST API, runs a WebSocket hub
(tenant-isolated broadcast), drives the realtime simulator, and polls live UTMStack tenants on an
interval to auto-sync alerts → correlation engine → realtime push.

**routes.js** — All REST endpoints. Every tenant-scoped route enforces RBAC (`lib/rbac`) and
tenant-access checks, and writes an audit entry (`lib/store.audit`).

**lib/utmstack.js** — Typed client for the UTMStack v11 API (`Utm-Api-Key`, `/api/elasticsearch/search`,
`/api/utm-alerts/*`). Normalizes raw docs into the platform's alert shape. Handles self-signed TLS
for on-prem instances.

**lib/correlation.js** — Sliding-window correlation engine. Rules key on shared entities
(host/user/source) and fire on count/distinct-tactic thresholds, producing an **incident** with a
kill-chain-ordered **causality chain** (attack tree) + MITRE tactic/technique coverage + risk score.

**lib/ai.js** — Provider-agnostic AI engine (OpenAI/Anthropic/Azure/local). `analyzeIncident`,
`generateReport`, `chat`. Falls back to a deterministic **heuristic engine** when no key is set, so
every AI feature works offline.

**lib/simulator.js** — Generates realistic background noise **and** ordered multi-stage attack
"campaigns" (ransomware intrusion, account takeover, data theft, hands-on-keyboard) that reliably
trigger the correlation rules. Only runs for tenants without a live UTMStack key.

**lib/store.js** — Multi-tenant data layer with JSON-file persistence. Every collection is keyed by
`tenantId` for hard isolation between MSSP customers. Passwords are scrypt-hashed.

**lib/rbac.js** — Roles (`admin/ciso/manager/analyst/viewer`), permission sets, tenant scoping.

**lib/mailer.js** — nodemailer SMTP/OAuth2; degrades to preview-only.

**lib/auth.js** — Stateless HMAC-signed session tokens.

## Data isolation (multi-tenancy)
- Each customer = one `tenant` with its **own** UTMStack endpoint + API key + AI key.
- All alerts/incidents/logs/audit/policies/chats are stored under `db.<collection>[tenantId]`.
- WebSocket messages are filtered by `tenantId` before broadcast — no cross-tenant leakage on the wire.
- RBAC `tenantScope` restricts which customers a user can even list (`*` for admin/ciso).

## Realtime flow
1. Event generated (simulator) **or** pulled from UTMStack (poller).
2. `correlation.ingest(event)` updates sliding windows; may emit an incident.
3. `server` broadcasts `event` / `alert` / `incident` messages to that tenant's subscribed sockets.
4. SPA updates live charts (Chart.js `update('none')`), feeds, triage queue, and toasts.

## Production hardening (recommended)
- **Datastore:** replace `lib/store.js` with PostgreSQL + row-level security (schema keyed by
  `tenant_id`). The store API surface is small and swappable.
- **Auth:** move to OIDC/SAML SSO; short-lived JWT + refresh; per-tenant RBAC already in place.
- **Secrets:** store API keys in a vault (HashiCorp Vault / cloud secret manager), not `.env`.
- **Scale:** run stateless app replicas behind nginx; use Redis pub/sub for the WS hub fan-out.
- **Observability:** ship logs/metrics (OpenTelemetry) and add rate-limiting on the API.

## Tech stack
Node.js 18+ · Express · `ws` · Chart.js 4 · nodemailer · vanilla-JS SPA (no build step) ·
Docker · nginx · systemd.
