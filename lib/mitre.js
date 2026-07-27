'use strict';
/**
 * Compact MITRE ATT&CK Enterprise reference (tactics + a curated technique set)
 * used for mapping alerts, rendering the heatmap, and AI technique identification.
 * Not exhaustive - extend from the official STIX bundle in production.
 */
const TACTICS = [
  { id: 'TA0043', name: 'Reconnaissance', short: 'Recon' },
  { id: 'TA0042', name: 'Resource Development', short: 'ResDev' },
  { id: 'TA0001', name: 'Initial Access', short: 'Initial' },
  { id: 'TA0002', name: 'Execution', short: 'Exec' },
  { id: 'TA0003', name: 'Persistence', short: 'Persist' },
  { id: 'TA0004', name: 'Privilege Escalation', short: 'PrivEsc' },
  { id: 'TA0005', name: 'Defense Evasion', short: 'Evasion' },
  { id: 'TA0006', name: 'Credential Access', short: 'CredAcc' },
  { id: 'TA0007', name: 'Discovery', short: 'Discovery' },
  { id: 'TA0008', name: 'Lateral Movement', short: 'Lateral' },
  { id: 'TA0009', name: 'Collection', short: 'Collect' },
  { id: 'TA0011', name: 'Command and Control', short: 'C2' },
  { id: 'TA0010', name: 'Exfiltration', short: 'Exfil' },
  { id: 'TA0040', name: 'Impact', short: 'Impact' },
];

const TECHNIQUES = [
  { id: 'T1595', name: 'Active Scanning', tactic: 'TA0043' },
  { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'TA0001' },
  { id: 'T1133', name: 'External Remote Services', tactic: 'TA0001' },
  { id: 'T1566', name: 'Phishing', tactic: 'TA0001' },
  { id: 'T1078', name: 'Valid Accounts', tactic: 'TA0001' },
  { id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'TA0002' },
  { id: 'T1059.001', name: 'PowerShell', tactic: 'TA0002' },
  { id: 'T1053', name: 'Scheduled Task/Job', tactic: 'TA0003' },
  { id: 'T1547', name: 'Boot or Logon Autostart Execution', tactic: 'TA0003' },
  { id: 'T1543', name: 'Create or Modify System Process', tactic: 'TA0003' },
  { id: 'T1068', name: 'Exploitation for Privilege Escalation', tactic: 'TA0004' },
  { id: 'T1548', name: 'Abuse Elevation Control Mechanism', tactic: 'TA0004' },
  { id: 'T1055', name: 'Process Injection', tactic: 'TA0005' },
  { id: 'T1070', name: 'Indicator Removal', tactic: 'TA0005' },
  { id: 'T1562', name: 'Impair Defenses', tactic: 'TA0005' },
  { id: 'T1110', name: 'Brute Force', tactic: 'TA0006' },
  { id: 'T1003', name: 'OS Credential Dumping', tactic: 'TA0006' },
  { id: 'T1555', name: 'Credentials from Password Stores', tactic: 'TA0006' },
  { id: 'T1087', name: 'Account Discovery', tactic: 'TA0007' },
  { id: 'T1082', name: 'System Information Discovery', tactic: 'TA0007' },
  { id: 'T1046', name: 'Network Service Discovery', tactic: 'TA0007' },
  { id: 'T1021', name: 'Remote Services', tactic: 'TA0008' },
  { id: 'T1021.001', name: 'Remote Desktop Protocol', tactic: 'TA0008' },
  { id: 'T1570', name: 'Lateral Tool Transfer', tactic: 'TA0008' },
  { id: 'T1560', name: 'Archive Collected Data', tactic: 'TA0009' },
  { id: 'T1071', name: 'Application Layer Protocol', tactic: 'TA0011' },
  { id: 'T1105', name: 'Ingress Tool Transfer', tactic: 'TA0011' },
  { id: 'T1572', name: 'Protocol Tunneling', tactic: 'TA0011' },
  { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'TA0010' },
  { id: 'T1567', name: 'Exfiltration Over Web Service', tactic: 'TA0010' },
  { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'TA0040' },
  { id: 'T1490', name: 'Inhibit System Recovery', tactic: 'TA0040' },
  { id: 'T1498', name: 'Network Denial of Service', tactic: 'TA0040' },
];

const byId = Object.fromEntries(TECHNIQUES.map((t) => [t.id, t]));
const tacticById = Object.fromEntries(TACTICS.map((t) => [t.id, t]));


/**
 * Wazuh emits MITRE tactic NAMES ("Privilege Escalation"), Elastic emits names
 * too, while our rules/UI key on IDs ("TA0004"). Accept either.
 */
const tacticByName = {};
TACTICS.forEach((t) => { tacticByName[t.name.toLowerCase()] = t.id; tacticByName[t.short.toLowerCase()] = t.id; });
function normTactic(v) {
  if (!v) return null;
  const s = String(Array.isArray(v) ? v[0] : v).trim();
  if (/^TA\d{4}$/i.test(s)) return s.toUpperCase();
  return tacticByName[s.toLowerCase()] || null;
}
function normTechnique(v) {
  if (!v) return null;
  const s = String(Array.isArray(v) ? v[0] : v).trim();
  return /^T\d{4}(\.\d{3})?$/i.test(s) ? s.toUpperCase() : null;
}

module.exports = { tacticByName, normTactic, normTechnique, TACTICS, TECHNIQUES, byId, tacticById };
