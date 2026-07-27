# 🔌 UTMStack Integration Guide

This platform integrates with the **UTMStack v11 REST API** (SIEM/SOAR/XDR). It reads alerts,
logs, incidents and pushes triage actions (status/notes/tags) back into UTMStack.

Reference: <https://docs.utmstack.com/api-documentation>

---

## 1. Authentication — 3 modes (free build works WITHOUT a paid API key)

Set the **Base URL** to your UTMStack **frontend** address (the frontend nginx proxies `/api` to the
backend). In a typical compose it's mapped like `frontend: ports: ["10001:80"]`, so the URL is
`http://<server-ip>:10001` (or https if you terminate TLS there).

| Mode | Header / flow | Free build? | How to get it |
|------|---------------|:-----------:|---------------|
| **login** (recommended) | `POST /api/authenticate` {username,password} → `{id_token}` → `Authorization: Bearer <jwt>` | ✅ yes | Your normal UTMStack **web login** user/password |
| **internal** | `Utm-Internal-Key: <INTERNAL_KEY>` | ✅ yes | `backend.environment.INTERNAL_KEY` in your **compose.yml** |
| **apikey** | `Utm-Api-Key: <key>` | ⚠️ may need paid tier | Settings → API Keys (newer per-user key) |

**In the UI:** *Tenants → Integrate → Authentication Mode* → pick **Login** and enter username/password,
**or Internal Key** and paste the value. Click **Test Connection**.

Verify from the SOC host:
```bash
# login mode -> get a JWT, then call the API
TOKEN=$(curl -sk -X POST "http://<ip>:10001/api/authenticate" -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"<pass>","rememberMe":true}' | sed 's/.*"id_token":"\([^"]*\)".*/\1/')
curl -sk "http://<ip>:10001/api/utm-alerts/count-open-alerts" -H "Authorization: Bearer $TOKEN"

# internal-key mode (value from your compose.yml INTERNAL_KEY)
curl -sk "http://<ip>:10001/api/utm-alerts/count-open-alerts" -H "Utm-Internal-Key: <INTERNAL_KEY>"
```
JWTs expire — the client re-authenticates automatically on 401. `-k` skips self-signed cert checks.

---

## 2. On-prem / local UTMStack → IP:PORT forwarding

When UTMStack is installed **on-premise/locally** and this SOC platform runs elsewhere (cloud VM,
another segment), expose UTMStack to the SOC host with one of these. Helper:
`deploy/utmstack-portforward.sh <utm_ip> <utm_port> <local_port>`.

**A. SSH tunnel (encrypted, recommended)**
```bash
ssh -N -L 0.0.0.0:9090:10.10.0.5:9090 user@gateway
# UTMSTACK_BASE_URL=https://127.0.0.1:9090
```

**B. iptables DNAT (same network reachability)**
```bash
sysctl -w net.ipv4.ip_forward=1
iptables -t nat -A PREROUTING  -p tcp --dport 9090 -j DNAT --to-destination 10.10.0.5:9090
iptables -t nat -A POSTROUTING -p tcp -d 10.10.0.5 --dport 9090 -j MASQUERADE
# UTMSTACK_BASE_URL=https://<this-host-ip>:9090
```

**C. socat (quick)**
```bash
socat TCP-LISTEN:9090,fork,reuseaddr TCP:10.10.0.5:9090
```

**D. Docker host reachability** — in `docker-compose.yml`, add to the `mssp-soc` service:
```yaml
extra_hosts: ["host.docker.internal:host-gateway"]
# UTMSTACK_BASE_URL=https://host.docker.internal:9090
```

> **Firewall:** allow the SOC host IP to reach the UTMStack port. Prefer an SSH tunnel or a
> restricted security-group rule over exposing UTMStack publicly.

---

## 3. Configure the connection

**Per tenant (multi-customer, recommended):** UI → **Tenants → Integrate**. Set Base URL, API Key,
alert/log index patterns, self-signed TLS, then **Test Connection** → **Save**. Each customer's
UTMStack + key + AI key are stored isolated to that tenant.

**Global default:** `.env`
```ini
UTMSTACK_BASE_URL=https://10.10.0.5:9090
UTMSTACK_API_KEY=xxxxxxxx
UTMSTACK_ALERT_INDEX=v11-alert-*
UTMSTACK_LOG_INDEX=v11-log-*
UTMSTACK_INSECURE_TLS=true      # accept on-prem self-signed certs
UTMSTACK_POLL_MS=15000          # auto-sync interval
```

When a tenant has **no** API key, it streams the built-in **realtime simulator** so the UI is fully
functional for demos. Add a key and it switches to live UTMStack data automatically.

---

## 4. Endpoint mapping (what we call)

| Platform action | UTMStack endpoint | Notes |
|---|---|---|
| Health / connectivity | `GET /api/ping` | returns `"OK"` |
| Open-alert count (KPI) | `GET /api/utm-alerts/count-open-alerts` | integer |
| Fetch alerts / cases | `POST /api/elasticsearch/search?indexPattern=v11-alert-*` | body = `FilterType[]` |
| Log Explorer stream | `POST /api/elasticsearch/search?indexPattern=v11-log-*` | OpenSearch backend |
| Triage: change status | `POST /api/utm-alerts/status` | `{alertIds, status, statusObservation, addFalsePositiveTag}` |
| Add investigation note | `POST /api/utm-alerts/notes?alertId=…` | body = quoted JSON string |
| Tag / auto-tag rule | `POST /api/utm-alerts/tags` | `{alertIds, tags, createRule}` |

**Status codes:** `2 = Open`, `3 = In Review`, `5 = Completed`.
**Severity:** `1 low · 2 medium · 3 high · 4 critical`.
**Filter operators:** `IS`, `IS_NOT`, `IS_ONE_OF`, `CONTAIN`, `IS_BETWEEN`.
**Relative time:** `now`, `now-1h`, `now-24h`, `now-7d`, `now-30d`.

Example filter body (open, high-severity, last 24h):
```json
[
  {"field":"@timestamp","operator":"IS_BETWEEN","value":["now-24h","now"]},
  {"field":"status","operator":"IS","value":"2"},
  {"field":"severity","operator":"IS","value":"3"}
]
```
The client lives in [`lib/utmstack.js`](../lib/utmstack.js); the poller/sync in `server.js`.

---

## 5. AI analytics key

`.env` or per-tenant (Tenants → Integrate → AI):
```ini
AI_PROVIDER=openai        # openai | anthropic | azure-openai | local | none
AI_API_KEY=sk-...
AI_MODEL=gpt-4o-mini
AI_BASE_URL=              # for azure/local OpenAI-compatible gateways
```
`none`/empty → deterministic **heuristic engine** (root-cause, MITRE, scoring, reports) runs offline.
UTMStack itself also ships integrated LLM alert analysis; this layer adds MSSP-level correlation & reporting on top.

**Test the live LLM** from the UI: *Tenants → Integrate → AI → Test AI* (calls `POST /api/tenants/:id/ai/test`).
Green = your key/model answered. OpenAI uses `/v1/chat/completions`; Anthropic uses `/v1/messages` (`x-api-key`).
Set **Base URL** for Azure OpenAI or a local/self-hosted OpenAI-compatible gateway.

**PDF reports** are generated server-side (no headless browser needed):
- `GET /api/tenants/:id/incidents/:iid/report.pdf?token=…` → downloadable branded PDF.
- *Investigations → open incident → Generate Report → Download PDF*, or tick **Attach PDF to email**
  so the customer report is delivered as a PDF attachment via SMTP/OAuth2.

---

## 6. Email / report delivery
```ini
MAIL_TRANSPORT=smtp       # smtp | oauth2 | none
MAIL_FROM=MSSP SOC <soc@yourmssp.com>
SMTP_HOST=smtp.yourmssp.com
SMTP_PORT=587
SMTP_USER=...
SMTP_PASS=...
# OAuth2 (Gmail/M365): OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET / OAUTH_REFRESH_TOKEN / OAUTH_USER
```
`none` → **preview-only** (generate + preview reports, no send).

---

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| **`403 Forbidden` from `nginx` on `/api/elasticsearch/search`** | UTMStack's frontend nginx guards protected paths and rejects header-only keys. **Switch Authentication Mode to `Login (user/pass)`** — the JWT session is accepted by the proxy (it's how the web UI searches). |
| `401` on Test Connection | Regenerate API key; ensure `Utm-Api-Key` header reaches UTMStack (proxy stripping?) |
| `unreachable` / timeout | Port-forward not up / firewall; test `curl -sk https://<ip>:<port>/api/ping` from SOC host |
| TLS/cert error | Set **Accept self-signed TLS** (tenant) or `UTMSTACK_INSECURE_TLS=true` |
| No alerts appear | Confirm index pattern (`v11-alert-*`; older builds `alerts-*`) and that alerts exist in range |
| Tenant still simulated | It has no API key — add one in Integrate, then **Sync now** |

---

## 8. Other SIEMs: Wazuh & ELK Stack

The platform is **multi-SIEM**. In *Tenants → Integrate → SIEM / Data Source*, pick **UTMStack**,
**Wazuh**, or **ELK Stack**. Each customer (tenant) can use a different backend; alerts are normalized
into one schema (severity, MITRE technique/tactic, host, source, user).

### Wazuh
Two connections (as in the Wazuh dashboard):
- **Wazuh Indexer (OpenSearch)** — alerts. `https://<host>:9200`, index `wazuh-alerts-*`, Basic auth
  (default user `admin`). The platform runs `POST /wazuh-alerts-*/_search`.
- **Wazuh API (manager)** — optional, for manager/agent info. `https://<host>:55000`, user
  `wazuh-wui`. Auth: `POST /security/user/authenticate?raw=true` (Basic → raw JWT), then
  `Authorization: Bearer`. You may paste a pre-issued **API token** instead.
- **Verify TLS certificates** — leave **unchecked** for self-signed (on-prem) — maps to skip-verify.
- Severity is derived from `rule.level` (0-3 low, 4-7 medium, 8-11 high, 12-15 critical); MITRE comes
  from `rule.mitre.id` / `rule.mitre.tactic`.

Verify from the SOC host:
```bash
curl -k -u admin:'<pass>' "https://<host>:9200/wazuh-alerts-*/_search?size=1"
TOKEN=$(curl -k -u wazuh-wui:'<pass>' -X POST "https://<host>:55000/security/user/authenticate?raw=true")
curl -k -H "Authorization: Bearer $TOKEN" "https://<host>:55000/manager/info"
```

### ELK Stack (Elasticsearch)
- **Elasticsearch URL** `https://<host>:9200`.
- **Auth**: Basic (e.g. `elastic` / password) or **API Key** (`Authorization: ApiKey <base64>`).
- **Alert index**: Elastic Security detections = `.alerts-security.alerts-*`; or a log index such as
  `filebeat-*` / `logs-*`. **Time field** default `@timestamp`.
- **Verify TLS** — uncheck for self-signed.
- Normalizes ECS + `kibana.alert.*` (rule name, severity) and `threat.technique.id` (MITRE).

Verify:
```bash
curl -k -u elastic:'<pass>' "https://<host>:9200/_cluster/health"
curl -k -u elastic:'<pass>' -H 'Content-Type: application/json' \
  "https://<host>:9200/.alerts-security.alerts-*/_search" -d '{"size":1}'
```

> "Test Connection" runs a per-endpoint diagnostic for every backend, so you see exactly which
> call (auth / cluster / search) passed or failed.
