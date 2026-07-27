'use strict';
/**
 * Server-side PDF incident report generator (pure JS, no browser/native deps).
 * Mirrors the branded HTML report. Returns a Buffer.
 */
const PDFDocument = require('pdfkit');
const MITRE = require('./mitre');

const SEV_COLOR = { critical: '#ff4d6d', high: '#ff9f43', medium: '#e0a800', low: '#3f7fe0' };
const INK = '#1a1f36', MUTE = '#5b6b8c', FAINT = '#8a97b1', LINE = '#e6eaf3', NAVY = '#0f1a44';

function fmt(ts) { try { return new Date(ts).toLocaleString('en-GB', { hour12: false }); } catch { return String(ts); } }

/** @returns {Promise<Buffer>} */
function buildIncidentPdf(incident, tenant, analysis) {
  return new Promise((resolve, reject) => {
    const a = analysis || incident.ai || {};
    const sev = incident.severity || 'medium';
    const sevColor = SEV_COLOR[sev] || SEV_COLOR.low;
    const doc = new PDFDocument({ size: 'A4', margin: 0, bufferPages: true });
    const chunks = [];
    doc.on('data', (c) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const W = doc.page.width;         // ~595
    const M = 48;                     // content margin
    const CW = W - M * 2;             // content width
    let y = 0;

    // ---- Header band ----
    doc.rect(0, 0, W, 96).fill(NAVY);
    doc.rect(0, 96, W, 5).fill(sevColor);
    doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(20).text('Security Incident Report', M, 26);
    doc.font('Helvetica').fontSize(9).fillColor('#aeb9dd')
      .text(`${tenant?.name || 'Customer'}  ·  ${incident.id}  ·  Generated ${fmt(a.generatedAt || Date.now())}  ·  ${a.generatedBy === 'llm' ? 'AI (' + (a.model || 'LLM') + ')' : 'AI Heuristic Engine'}`, M, 54, { width: CW });
    // shield glyph
    doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(9).text('MSSP SOC AI · UTMStack', M, 70, { width: CW });
    y = 122;

    // ---- Meta grid ----
    const metaCells = [
      ['Incident', incident.title || '-'],
      ['Severity', sev.toUpperCase()],
      ['Risk Score', `${a.riskScore ?? incident.riskScore ?? '-'} / 100`],
      ['Status', incident.status || 'open'],
      ['Events Correlated', String(incident.eventCount ?? (incident.timeline || []).length)],
      ['AI Confidence', a.confidence != null ? a.confidence + '%' : '-'],
    ];
    const colW = CW / 3;
    metaCells.forEach((cell, i) => {
      const cx = M + (i % 3) * colW, cy = y + Math.floor(i / 3) * 42;
      doc.font('Helvetica-Bold').fontSize(7.5).fillColor(FAINT).text(cell[0].toUpperCase(), cx, cy, { characterSpacing: 0.5 });
      const isSev = cell[0] === 'Severity';
      doc.font('Helvetica-Bold').fontSize(isSev ? 12 : 11).fillColor(isSev ? sevColor : INK).text(cell[1], cx, cy + 12, { width: colW - 10 });
    });
    y += 96;

    const section = (title, gap = 14) => {
      if (y > doc.page.height - 120) { doc.addPage({ margin: 0 }); y = 48; }
      doc.font('Helvetica-Bold').fontSize(10).fillColor(MUTE).text(title.toUpperCase(), M, y, { characterSpacing: 0.6 });
      doc.moveTo(M, y + 15).lineTo(W - M, y + 15).lineWidth(0.7).strokeColor(LINE).stroke();
      y += 24;
    };
    const para = (text, size = 10.5, color = INK) => {
      doc.font('Helvetica').fontSize(size).fillColor(color);
      const h = doc.heightOfString(text || '-', { width: CW, lineGap: 2 });
      if (y + h > doc.page.height - 70) { doc.addPage({ margin: 0 }); y = 48; }
      doc.text(text || '-', M, y, { width: CW, lineGap: 2 });
      y += h + 12;
    };

    section('Executive Summary'); para(a.summary || incident.title);
    section('Root Cause Analysis'); para(a.rootCause || 'Pending AI analysis.');
    section(`Business Impact — ${a.impactRating || 'Under assessment'}`); para(a.businessImpact || '-');

    // MITRE chips
    section('MITRE ATT&CK Mapping');
    const techs = (a.mitre && a.mitre.techniques) || (incident.techniques || []).map((id) => ({ id, name: MITRE.byId[id]?.name || id }));
    let cx = M, cy = y;
    if (!techs.length) { para('n/a'); }
    else {
      doc.font('Helvetica').fontSize(8.5);
      techs.forEach((tch) => {
        const label = `${tch.id}  ${tch.name || ''}`.trim();
        const w = doc.widthOfString(label) + 14;
        if (cx + w > W - M) { cx = M; cy += 20; }
        doc.roundedRect(cx, cy, w, 15, 4).fill('#eef1fb');
        doc.fillColor('#31407a').text(label, cx + 7, cy + 3.5);
        cx += w + 6;
      });
      y = cy + 28;
    }

    // Recommendations
    section('Recommended Actions');
    const recs = a.recommendations || [];
    doc.font('Helvetica').fontSize(10.5).fillColor(INK);
    (recs.length ? recs : ['Validate the alert, determine scope, contain if malicious, document disposition.']).forEach((r, i) => {
      const txt = `${i + 1}.  ${r}`;
      const h = doc.heightOfString(txt, { width: CW - 6, lineGap: 2 });
      if (y + h > doc.page.height - 70) { doc.addPage({ margin: 0 }); y = 48; }
      doc.fillColor(sevColor).text(`${i + 1}.`, M, y, { continued: false });
      doc.fillColor(INK).text(r, M + 16, y, { width: CW - 16, lineGap: 2 });
      y += h + 6;
    });
    y += 8;

    // Predicted next steps
    if ((a.predictedNextSteps || []).length) {
      section('Predicted Next Steps');
      doc.font('Helvetica-Oblique').fontSize(10).fillColor(MUTE);
      a.predictedNextSteps.forEach((p) => {
        const h = doc.heightOfString('• ' + p, { width: CW, lineGap: 2 });
        if (y + h > doc.page.height - 70) { doc.addPage({ margin: 0 }); y = 48; }
        doc.text('• ' + p, M, y, { width: CW }); y += h + 4;
      });
      y += 8;
    }

    // Timeline table
    section('Event Timeline (top 15)');
    const rows = (incident.timeline || []).slice(0, 15);
    const cols = [['Time', 96], ['Event', 210], ['Tactic', 110], ['Host', CW - 96 - 210 - 110]];
    let tx = M;
    doc.font('Helvetica-Bold').fontSize(7.5).fillColor(FAINT);
    cols.forEach((c) => { doc.text(c[0].toUpperCase(), tx, y, { width: c[1] }); tx += c[1]; });
    y += 13; doc.moveTo(M, y).lineTo(W - M, y).lineWidth(0.7).strokeColor(LINE).stroke(); y += 4;
    doc.font('Helvetica').fontSize(8.5);
    rows.forEach((e, idx) => {
      if (y > doc.page.height - 60) { doc.addPage({ margin: 0 }); y = 48; }
      if (idx % 2 === 0) doc.rect(M, y - 2, CW, 16).fill('#f6f8fc');
      tx = M;
      const cells = [fmt(e.ts), e.name || '', e.tactic ? (MITRE.tacticById[e.tactic]?.name || e.tactic) : '-', e.host || '-'];
      cells.forEach((val, i) => { doc.fillColor(i === 0 ? MUTE : INK).text(String(val), tx + 1, y + 1.5, { width: cols[i][1] - 4, height: 12, ellipsis: true, lineBreak: false }); tx += cols[i][1]; });
      y += 16;
    });

    // Footer on every page
    const range = doc.bufferedPageRange();
    for (let i = 0; i < range.count; i++) {
      doc.switchToPage(range.start + i);
      doc.rect(0, doc.page.height - 34, W, 34).fill('#f4f6fb');
      doc.font('Helvetica').fontSize(7.5).fillColor(FAINT)
        .text('CONFIDENTIAL — Prepared by your Managed Security Service Provider · Generated by MSSP SOC AI (UTMStack integration)', M, doc.page.height - 24, { width: CW - 60 });
      doc.text(`Page ${i + 1} / ${range.count}`, W - M - 60, doc.page.height - 24, { width: 60, align: 'right' });
    }

    doc.end();
  });
}

/** Managed-SOC report for one customer over a period. */
function buildTenantReportPdf(tenant, o, range) {
  return new Promise((resolve, reject) => {
    const s = o.stats || {}, ir = o.irStatus || {};
    const doc = new PDFDocument({ size: 'A4', margin: 0, bufferPages: true });
    const chunks = []; doc.on('data', (c) => chunks.push(c)); doc.on('end', () => resolve(Buffer.concat(chunks))); doc.on('error', reject);
    const W = doc.page.width, M = 48, CW = W - M * 2; let y = 0;
    const nn = (v, suf) => (v === null || v === undefined ? '—' : v + (suf || ''));
    doc.rect(0, 0, W, 92).fill(NAVY); doc.rect(0, 92, W, 5).fill('#5b8cff');
    doc.fillColor('#fff').font('Helvetica-Bold').fontSize(20).text('Managed SOC Report', M, 26);
    doc.font('Helvetica').fontSize(9).fillColor('#aeb9dd')
      .text(`${tenant.name || 'Customer'}  ·  ${tenant.industry || ''}  ·  period: ${range}  ·  generated ${fmt(Date.now())}`, M, 54, { width: CW });
    doc.fillColor('#fff').font('Helvetica-Bold').fontSize(9).text('MSSP SOC AI Platform', M, 70, { width: CW });
    y = 116;
    const sec = (title) => { if (y > doc.page.height - 130) { doc.addPage({ margin: 0 }); y = 48; }
      doc.font('Helvetica-Bold').fontSize(10).fillColor(MUTE).text(title.toUpperCase(), M, y, { characterSpacing: 0.6 });
      doc.moveTo(M, y + 15).lineTo(W - M, y + 15).lineWidth(0.7).strokeColor(LINE).stroke(); y += 24; };
    const cells = (list) => { const colW = CW / 3;
      list.forEach((c, i) => { const cx = M + (i % 3) * colW, cy = y + Math.floor(i / 3) * 44;
        doc.font('Helvetica-Bold').fontSize(7.5).fillColor(FAINT).text(String(c[0]).toUpperCase(), cx, cy, { characterSpacing: 0.5 });
        doc.font('Helvetica-Bold').fontSize(15).fillColor(c[2] || INK).text(String(c[1]), cx, cy + 12, { width: colW - 10 }); });
      y += Math.ceil(list.length / 3) * 44 + 8; };

    sec('Security posture');
    cells([['Total alerts', s.totalAlerts], ['Open alerts', s.openAlerts], ['Critical', s.criticalAlerts, '#c62d42'],
      ['High', s.highAlerts], ['Medium', s.mediumAlerts], ['Low', s.lowAlerts],
      ['Events ingested', s.eventsIngested], ['Risk index', (s.riskIndex || 0) + '/100'], ['Incidents', s.openIncidents]]);

    sec('Service level (measured)');
    cells([['MTTA', nn(s.mttaMin, ' min')], ['MTTR', nn(s.mttrMin, ' min')], ['SLA compliance', nn(s.slaCompliancePct, '%')],
      ['SLA breached', s.slaBreached || 0, '#c62d42'], ['At risk', s.slaAtRisk || 0], ['Auto-handled', (s.automationRate || 0) + '%']]);
    doc.font('Helvetica-Oblique').fontSize(8).fillColor(FAINT)
      .text('MTTA/MTTR are measured from real acknowledge/resolve timestamps. "—" means no case reached that stage in this period.', M, y, { width: CW });
    y += 22;

    sec('Incident response pipeline');
    const stages = [['Detected / Open', ir.detected], ['In Investigation', ir.investigating], ['Awaiting Client', ir.awaiting_client],
      ['Escalated', ir.escalated], ['Mitigated', ir.mitigated], ['Remediated', ir.remediated], ['Closed', ir.closed]];
    doc.font('Helvetica').fontSize(10.5).fillColor(INK);
    stages.forEach((st) => { if (y > doc.page.height - 80) { doc.addPage({ margin: 0 }); y = 48; }
      doc.fillColor(MUTE).text(st[0], M, y, { width: 220 });
      doc.fillColor(INK).font('Helvetica-Bold').text(String(st[1] || 0), M + 230, y); doc.font('Helvetica'); y += 15; });
    y += 10;

    sec('Top ATT&CK tactics');
    doc.font('Helvetica').fontSize(10.5).fillColor(INK);
    (o.topTactics || []).slice(0, 6).forEach((t) => { doc.text(`• ${t.name} — ${t.count}`, M, y, { width: CW }); y += 15; });
    if (!(o.topTactics || []).length) { doc.fillColor(MUTE).text('n/a', M, y); y += 15; }
    y += 8;

    const geo = Object.entries(o.byGeo || {}).sort((a, b) => b[1] - a[1]).slice(0, 8);
    if (geo.length) { sec('Top threat origins');
      doc.font('Helvetica').fontSize(10.5).fillColor(INK);
      geo.forEach(([k, v]) => { doc.text(`• ${k} — ${v} events`, M, y, { width: CW }); y += 15; }); y += 8; }

    sec('Recent incidents');
    const cols = [['Time', 110], ['Incident', 240], ['Severity', 75], ['Stage', CW - 425]];
    let tx = M; doc.font('Helvetica-Bold').fontSize(7.5).fillColor(FAINT);
    cols.forEach((c) => { doc.text(c[0].toUpperCase(), tx, y, { width: c[1] }); tx += c[1]; });
    y += 13; doc.moveTo(M, y).lineTo(W - M, y).lineWidth(0.7).strokeColor(LINE).stroke(); y += 4;
    doc.font('Helvetica').fontSize(8.5);
    const rows = (o.recentIncidents || []).slice(0, 15);
    rows.forEach((i, idx) => { if (y > doc.page.height - 60) { doc.addPage({ margin: 0 }); y = 48; }
      if (idx % 2 === 0) doc.rect(M, y - 2, CW, 16).fill('#f6f8fc');
      tx = M;
      [fmt(i.createdAt), i.title, i.severity, i.status].forEach((v, k) => {
        doc.fillColor(k === 0 ? MUTE : INK).text(String(v == null ? '-' : v), tx + 1, y + 1.5, { width: cols[k][1] - 4, height: 12, ellipsis: true, lineBreak: false }); tx += cols[k][1]; });
      y += 16; });
    if (!rows.length) doc.fillColor(MUTE).text('No incidents in this period', M, y);

    const rg = doc.bufferedPageRange();
    for (let i = 0; i < rg.count; i++) { doc.switchToPage(rg.start + i);
      doc.rect(0, doc.page.height - 34, W, 34).fill('#f4f6fb');
      doc.font('Helvetica').fontSize(7.5).fillColor(FAINT).text('CONFIDENTIAL — Prepared by your Managed Security Service Provider', M, doc.page.height - 24, { width: CW - 60 });
      doc.text(`Page ${i + 1} / ${rg.count}`, W - M - 60, doc.page.height - 24, { width: 60, align: 'right' }); }
    doc.end();
  });
}

module.exports = { buildIncidentPdf, buildTenantReportPdf };
