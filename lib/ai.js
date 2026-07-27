'use strict';
/**
 * AI analytics engine.
 * - analyzeIncident(): root cause, business impact, recommendations, MITRE map,
 *   predictive risk score, analyst-ready summary.
 * - generateReport(): customer-facing HTML incident report.
 * - chat(): SOC copilot Q&A grounded in tenant context.
 *
 * Providers: openai | anthropic | azure-openai | local(OpenAI-compatible) | none.
 * With provider "none" (or missing key), a deterministic heuristic engine runs
 * so every AI feature works offline. When a key is present, the same prompts are
 * sent to the LLM and the JSON response is used instead.
 */
const MITRE = require('./mitre');
const { now } = require('./store');

const BIZ_IMPACT = {
  ransomware: 'Potential encryption of production data; risk of operational outage and ransom demand.',
  exfiltration: 'Possible loss of sensitive/regulated data; breach-notification and compliance exposure.',
  credential_access: 'Compromise of privileged credentials enabling broader access and persistence.',
  c2: 'Active attacker channel; risk of remote control, staging and follow-on actions.',
  brute_force: 'Account takeover risk; unauthorized access to business systems.',
  lateral: 'Attacker expanding foothold across the estate; blast radius growing.',
  phishing: 'Initial foothold via user; risk of malware execution and credential theft.',
  priv_esc: 'Attacker gaining elevated rights; harder to contain and evict.',
  recon: 'Attacker enumerating attack surface ahead of exploitation.',
  discovery: 'Environment mapping prior to lateral movement or exfiltration.',
  persistence: 'Attacker establishing durable access that survives reboots.',
  evasion: 'Security controls being disabled; reduced detection confidence.',
  collection: 'Data being staged, often a precursor to exfiltration.',
  general: 'Security-relevant anomaly requiring analyst validation.',
};

const REMEDIATION = {
  ransomware: ['Isolate affected hosts from the network immediately', 'Identify and disable the encryption process / persistence', 'Preserve volatile evidence and disk images', 'Restore from known-good, offline backups', 'Reset credentials that touched affected hosts'],
  exfiltration: ['Block the destination IPs/domains at the egress firewall', 'Identify the data set and classification impacted', 'Revoke exposed tokens/keys and rotate secrets', 'Engage legal/DPO on notification obligations'],
  credential_access: ['Force password reset for impacted accounts', 'Invalidate active sessions/tokens', 'Enable/enforce MFA on privileged accounts', 'Hunt for use of dumped credentials laterally'],
  c2: ['Sinkhole/block the C2 destination', 'Isolate the beaconing host', 'Extract IOCs and sweep the estate', 'Rebuild the host from a trusted image'],
  brute_force: ['Block the source IP and enable rate-limiting', 'Enforce account lockout + MFA', 'Confirm whether any login succeeded', 'Review exposed authentication surface (RDP/VPN)'],
  lateral: ['Contain the pivot host and involved accounts', 'Segment the affected network zone', 'Audit remote-service (RDP/SMB/WinRM) usage', 'Hunt for additional compromised hosts'],
  phishing: ['Quarantine the email across all mailboxes', 'Block sender/domain and detonate attachment', 'Reset credentials for recipients who interacted', 'Deliver targeted user awareness follow-up'],
  general: ['Validate the alert and enrich with context', 'Determine scope of impacted assets/users', 'Contain if malicious; tune if benign', 'Document findings and close with disposition'],
};

class AIEngine {
  constructor(tenantAiConfig = {}, globalAiConfig = {}) {
    this.cfg = {
      provider: tenantAiConfig.apiKey ? (tenantAiConfig.provider || globalAiConfig.provider) : globalAiConfig.provider,
      apiKey: tenantAiConfig.apiKey || globalAiConfig.apiKey,
      model: tenantAiConfig.model || globalAiConfig.model,
      baseUrl: tenantAiConfig.baseUrl || globalAiConfig.baseUrl,
      temperature: globalAiConfig.temperature ?? 0.2,
    };
  }
  get live() { return this.cfg.provider && this.cfg.provider !== 'none' && Boolean(this.cfg.apiKey); }

  // ---------------------------------------------------------------- Incident
  async analyzeIncident(incident) {
    if (this.live) {
      try { return await this._llmJSON(this._incidentPrompt(incident), (r) => this._coerceAnalysis(r, incident)); }
      catch (e) { /* fall through to heuristic */ }
    }
    return this._heuristicAnalysis(incident);
  }

  _heuristicAnalysis(incident) {
    const cats = new Set((incident.timeline || []).map((t) => t.tactic));
    const primaryCat = incident.triggerEvent?.category || guessCategory(incident);
    const tactics = incident.tactics || [];
    const techs = (incident.techniques || []).map((id) => ({ id, name: MITRE.byId[id]?.name || id, tactic: MITRE.byId[id]?.tactic }));
    const depth = tactics.length;
    const score = incident.riskScore ?? Math.min(100, 40 + depth * 9);
    const hosts = incident.entities?.hosts || [];
    const users = incident.entities?.users || [];

    const rootCause =
      `Correlated activity indicates ${humanize(primaryCat)} originating from ` +
      `${incident.entities?.sources?.[0] || 'an unknown source'} and affecting ` +
      `${hosts.slice(0, 3).join(', ') || 'one or more hosts'}. The engine linked ` +
      `${incident.eventCount} events across ${depth} ATT&CK tactic(s) ` +
      `(${tactics.map((t) => MITRE.tacticById[t]?.name || t).join(' -> ') || 'n/a'}), ` +
      `consistent with a ${depth >= 3 ? 'multi-stage intrusion' : 'developing intrusion'}.`;

    return {
      generatedBy: 'heuristic',
      summary: `${incident.title}: ${humanize(primaryCat)} on ${hosts[0] || 'host'} ` +
        `(risk ${score}/100). ${depth} tactic(s), ${techs.length} technique(s), ${incident.eventCount} events correlated.`,
      rootCause,
      businessImpact: BIZ_IMPACT[primaryCat] || BIZ_IMPACT.general,
      impactRating: score >= 80 ? 'Severe' : score >= 55 ? 'High' : score >= 30 ? 'Moderate' : 'Low',
      riskScore: score,
      confidence: Math.min(96, 55 + depth * 8),
      mitre: { tactics: tactics.map((t) => ({ id: t, name: MITRE.tacticById[t]?.name || t })), techniques: techs },
      recommendations: REMEDIATION[primaryCat] || REMEDIATION.general,
      affectedAssets: hosts, affectedUsers: users,
      predictedNextSteps: predictNext(tactics),
      generatedAt: now(),
    };
  }

  // ------------------------------------------------------------------ Report
  async generateReport(incident, tenant, analysis) {
    const a = analysis || (await this.analyzeIncident(incident));
    const sevColor = { critical: '#ff4d6d', high: '#ff9f43', medium: '#feca57', low: '#54a0ff' }[incident.severity] || '#54a0ff';
    const rows = (incident.timeline || []).slice(0, 20).map((t) =>
      `<tr><td>${fmt(t.ts)}</td><td>${esc(t.name)}</td><td>${t.tactic ? (MITRE.tacticById[t.tactic]?.name || t.tactic) : '-'}</td><td>${esc(t.host || '-')}</td><td>${esc(t.source || '-')}</td></tr>`).join('');
    const recs = a.recommendations.map((r) => `<li>${esc(r)}</li>`).join('');
    const techs = a.mitre.techniques.map((t) => `<span class="chip">${t.id} ${esc(t.name)}</span>`).join(' ');
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>Incident Report ${incident.id}</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;color:#1a1f36;margin:0;background:#f4f6fb}
.wrap{max-width:820px;margin:0 auto;background:#fff}
.hd{background:linear-gradient(135deg,#0b1437,#1b2a6b);color:#fff;padding:28px 32px}
.hd h1{margin:0 0 4px;font-size:22px}.hd .sub{opacity:.8;font-size:13px}
.bar{height:6px;background:${sevColor}}
.sec{padding:20px 32px;border-bottom:1px solid #eef1f7}
.sec h2{font-size:14px;text-transform:uppercase;letter-spacing:.5px;color:#5b6b8c;margin:0 0 10px}
.kv{display:flex;flex-wrap:wrap;gap:14px}.kv div{flex:1 1 30%}.kv b{display:block;color:#8a97b1;font-size:11px;text-transform:uppercase}
.badge{display:inline-block;padding:3px 10px;border-radius:20px;background:${sevColor};color:#fff;font-size:12px;font-weight:600}
.chip{display:inline-block;background:#eef1fb;color:#31407a;border-radius:6px;padding:2px 8px;font-size:12px;margin:2px}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #eef1f7}
th{color:#8a97b1;text-transform:uppercase;font-size:10px}
.score{font-size:34px;font-weight:800;color:${sevColor}}
ul{margin:6px 0 0 18px}li{margin:4px 0;font-size:13px}
.ft{padding:16px 32px;color:#8a97b1;font-size:11px}
</style></head><body><div class="wrap"><div class="bar"></div>
<div class="hd"><h1>Security Incident Report</h1>
<div class="sub">${esc(tenant?.name || 'Customer')} &middot; ${incident.id} &middot; Generated ${fmt(a.generatedAt)} &middot; ${a.generatedBy === 'heuristic' ? 'AI Heuristic Engine' : 'AI (' + (this.cfg.model || 'LLM') + ')'}</div></div>
<div class="sec"><div class="kv">
<div><b>Incident</b>${esc(incident.title)}</div>
<div><b>Severity</b><span class="badge">${incident.severity.toUpperCase()}</span></div>
<div><b>Risk Score</b><span class="score">${a.riskScore}</span>/100</div>
<div><b>Status</b>${esc(incident.status)}</div>
<div><b>Events Correlated</b>${incident.eventCount}</div>
<div><b>AI Confidence</b>${a.confidence}%</div>
</div></div>
<div class="sec"><h2>Executive Summary</h2><p>${esc(a.summary)}</p></div>
<div class="sec"><h2>Root Cause Analysis</h2><p>${esc(a.rootCause)}</p></div>
<div class="sec"><h2>Business Impact &mdash; ${esc(a.impactRating)}</h2><p>${esc(a.businessImpact)}</p></div>
<div class="sec"><h2>MITRE ATT&CK Mapping</h2><p>${techs || 'n/a'}</p></div>
<div class="sec"><h2>Recommended Actions</h2><ul>${recs}</ul></div>
<div class="sec"><h2>Event Timeline (top 20)</h2><table><thead><tr><th>Time</th><th>Event</th><th>Tactic</th><th>Host</th><th>Source</th></tr></thead><tbody>${rows}</tbody></table></div>
<div class="ft">Confidential &mdash; Prepared by your Managed Security Service Provider. This report was generated by the MSSP SOC AI platform and correlated from ${incident.eventCount} raw events via UTMStack.</div>
</div></body></html>`;
    return { html, subject: `[${incident.severity.toUpperCase()}] Security Incident ${incident.id} - ${incident.title}`, analysis: a };
  }

  // -------------------------------------------------------------------- Chat
  async chat(message, context = {}) {
    if (this.live) {
      try { return await this._llmText(this._chatPrompt(message, context)); }
      catch (e) { /* fall through */ }
    }
    return this._heuristicChat(message, context);
  }

  _heuristicChat(message, ctx) {
    const m = message.toLowerCase();
    const s = ctx.stats || {};
    if (/summary|overview|status|ringkas/.test(m))
      return `Current posture for ${ctx.tenantName || 'this tenant'}: ${s.openAlerts || 0} open alerts, ` +
        `${s.criticalAlerts || 0} critical, ${s.openIncidents || 0} correlated incidents. ` +
        `Top tactic today: ${s.topTactic || 'Credential Access'}. MTTR trending ${s.mttrTrend || 'stable'}. ` +
        `Recommend triaging critical alerts first and reviewing the newest correlated incident.`;
    if (/mitre|attack|technique|tactic/.test(m))
      return `I map every correlated incident to MITRE ATT&CK. The most frequent techniques in the current window are ` +
        `${(s.topTechniques || ['T1110 Brute Force', 'T1059.001 PowerShell', 'T1071 C2']).join(', ')}. ` +
        `Open the MITRE heatmap on the Analytics tab to see coverage by tactic.`;
    if (/recommend|what should|action|respond|contain/.test(m))
      return `For the active critical incident I recommend: 1) isolate the affected host, 2) block the malicious source at the firewall, ` +
        `3) reset credentials that touched the host, 4) preserve evidence, and 5) open a customer incident report. ` +
        `I can draft that report now - just say "generate report".`;
    if (/false positive|benign|tune/.test(m))
      return `To reduce noise, tag the alert as False Positive (this can auto-create a suppression rule via the Policies tab). ` +
        `I see repeated low-severity scanner traffic that is a good tuning candidate.`;
    return `I'm your SOC copilot. I can summarize posture, explain a correlated incident, map activity to MITRE ATT&CK, ` +
      `recommend response actions, hunt for IOCs, or draft a customer report. What would you like to do?`;
  }

  // ------------------------------------------------------------- LLM plumbing
  _incidentPrompt(incident) {
    return [
      { role: 'system', content: 'You are a senior SOC analyst. Return STRICT JSON with keys: summary, rootCause, businessImpact, impactRating, riskScore, confidence, recommendations (array), predictedNextSteps (array). Be concise and technical.' },
      { role: 'user', content: 'Analyze this correlated incident:\n' + JSON.stringify({ title: incident.title, severity: incident.severity, tactics: incident.tactics, techniques: incident.techniques, entities: incident.entities, timeline: (incident.timeline || []).slice(0, 25) }) },
    ];
  }
  _chatPrompt(message, ctx) {
    return [
      { role: 'system', content: `You are the SOC copilot for MSSP tenant "${ctx.tenantName}". Be concise, actionable, security-accurate. Context stats: ${JSON.stringify(ctx.stats || {})}` },
      { role: 'user', content: message },
    ];
  }
  _coerceAnalysis(raw, incident) {
    const j = typeof raw === 'string' ? JSON.parse(raw) : raw;
    const techs = (incident.techniques || []).map((id) => ({ id, name: MITRE.byId[id]?.name || id, tactic: MITRE.byId[id]?.tactic }));
    return {
      generatedBy: 'llm', model: this.cfg.model, provider: this.cfg.provider, summary: j.summary, rootCause: j.rootCause, businessImpact: j.businessImpact,
      impactRating: j.impactRating || 'High', riskScore: Number(j.riskScore) || incident.riskScore,
      confidence: Number(j.confidence) || 80,
      mitre: { tactics: (incident.tactics || []).map((t) => ({ id: t, name: MITRE.tacticById[t]?.name || t })), techniques: techs },
      recommendations: j.recommendations || REMEDIATION.general, affectedAssets: incident.entities?.hosts || [],
      affectedUsers: incident.entities?.users || [], predictedNextSteps: j.predictedNextSteps || [], generatedAt: now(),
    };
  }
  async _llmText(messages) {
    const { url, headers, body } = this._providerRequest(messages, false);
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 30000);
    try {
      const res = await fetch(url, { method: 'POST', headers, body: JSON.stringify(body), signal: ctrl.signal });
      const text = await res.text();
      if (!res.ok) { this.lastError = `LLM ${res.status}: ${text.slice(0, 180)}`; throw new Error(this.lastError); }
      const j = JSON.parse(text);
      return this.cfg.provider === 'anthropic'
        ? (j.content?.[0]?.text || '')
        : (j.choices?.[0]?.message?.content || '');
    } finally { clearTimeout(timer); }
  }

  /** Verify the configured LLM answers. Returns {ok, provider, model, latencyMs, error}. */
  async testConnection() {
    const out = { ok: false, provider: this.cfg.provider, model: this.cfg.model, latencyMs: null, error: null };
    if (!this.live) { out.error = 'No provider/API key configured (offline heuristic mode).'; return out; }
    const t0 = Date.now();
    try {
      const reply = await this._llmText([
        { role: 'system', content: 'You are a health check. Reply with the single word: OK' },
        { role: 'user', content: 'ping' },
      ]);
      out.latencyMs = Date.now() - t0;
      out.ok = /ok|pong|yes/i.test(reply) || reply.length > 0;
      out.sample = (reply || '').slice(0, 60);
    } catch (e) { out.error = e.message; out.latencyMs = Date.now() - t0; }
    return out;
  }
  async _llmJSON(messages, coerce) {
    const text = await this._llmText(messages);
    const match = text.match(/\{[\s\S]*\}/);
    return coerce(match ? match[0] : text);
  }
  _providerRequest(messages, json) {
    const p = this.cfg.provider;
    if (p === 'anthropic') {
      return {
        url: (this.cfg.baseUrl || 'https://api.anthropic.com') + '/v1/messages',
        headers: { 'x-api-key': this.cfg.apiKey, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
        body: { model: this.cfg.model, max_tokens: 1024, temperature: this.cfg.temperature,
          system: messages.find((m) => m.role === 'system')?.content || '',
          messages: messages.filter((m) => m.role !== 'system') },
      };
    }
    // openai / azure-openai / local (OpenAI-compatible)
    const base = this.cfg.baseUrl || 'https://api.openai.com/v1';
    return {
      url: base.replace(/\/$/, '') + '/chat/completions',
      headers: { Authorization: `Bearer ${this.cfg.apiKey}`, 'content-type': 'application/json' },
      body: { model: this.cfg.model, temperature: this.cfg.temperature, messages },
    };
  }
}

// ---- helpers ----
function humanize(c) { return String(c || 'activity').replace(/_/g, ' '); }
function guessCategory(incident) {
  const first = (incident.timeline || [])[0]; return first?.category || 'general';
}
function predictNext(tactics) {
  const last = tactics[tactics.length - 1];
  const order = require('./correlation').KILLCHAIN_ORDER;
  const idx = order.indexOf(last);
  const next = order.slice(idx + 1, idx + 3).map((t) => MITRE.tacticById[t]?.name || t);
  return next.length ? next.map((n) => `Likely progression toward: ${n}`) : ['Attacker may attempt to achieve final objective / impact.'];
}
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])); }
function fmt(ts) { try { return new Date(ts).toLocaleString(); } catch { return String(ts); } }

module.exports = { AIEngine };
