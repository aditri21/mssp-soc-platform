'use strict';
/**
 * Role-Based Access Control.
 * Roles: admin (MSSP super), ciso (exec, cross-tenant read), manager (SOC lead),
 * analyst (tier 1/2 operator), viewer (read-only). Each maps to a permission set
 * and a default dashboard. tenantScope on the user restricts which customers
 * they can see ("*" = all).
 */
const ROLES = {
  admin:   { label: 'MSSP Admin',   dashboard: 'mssp',    rank: 100,
    perms: ['*'] },
  ciso:    { label: 'CISO',         dashboard: 'ciso',    rank: 80,
    perms: ['dashboard:read', 'incident:read', 'report:read', 'report:send', 'analytics:read', 'compliance:read', 'audit:read', 'tenant:read'] },
  manager: { label: 'SOC Manager',  dashboard: 'manager', rank: 60,
    perms: ['dashboard:read', 'alert:read', 'alert:write', 'incident:read', 'incident:write', 'report:read', 'report:send', 'analytics:read', 'policy:read', 'policy:write', 'audit:read', 'chat:use', 'compliance:read', 'threat:read', 'threat:write', 'tenant:read'] },
  analyst: { label: 'SOC Analyst',  dashboard: 'analyst', rank: 40,
    perms: ['dashboard:read', 'alert:read', 'alert:write', 'incident:read', 'incident:write', 'report:read', 'chat:use', 'threat:read', 'threat:write', 'analytics:read', 'compliance:read', 'audit:read', 'tenant:read'] },
  viewer:  { label: 'Viewer',       dashboard: 'analyst', rank: 20,
    perms: ['dashboard:read', 'alert:read', 'incident:read', 'report:read', 'analytics:read', 'tenant:read'] },
  // Customer-facing portal login. Deliberately the smallest permission set:
  // their own posture, their own incidents, their own reports. No triage, no
  // playbooks, no audit, no other customers, and no write of any kind.
  client:  { label: 'Customer (portal)', dashboard: 'portal', rank: 10,
    perms: ['dashboard:read', 'incident:read', 'report:read', 'tenant:read'] },
};

function can(role, perm) {
  const r = ROLES[role]; if (!r) return false;
  if (r.perms.includes('*')) return true;
  if (r.perms.includes(perm)) return true;
  const [ns] = perm.split(':'); return r.perms.includes(ns + ':*');
}

function tenantsFor(user, allTenants) {
  if (!user) return [];
  // A portal user is pinned to their own customer even if tenantScope says '*'.
  if (user.role === 'client') {
    const scope = new Set([].concat(user.tenantScope === '*' ? [] : (user.tenantScope || [])));
    return allTenants.filter((t) => scope.has(t.id));
  }
  if (user.tenantScope === '*' || user.role === 'admin' || user.role === 'ciso') return allTenants;
  const scope = new Set([].concat(user.tenantScope || []));
  return allTenants.filter((t) => scope.has(t.id));
}

function requirePerm(perm) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'unauthenticated' });
    if (!can(req.user.role, perm)) return res.status(403).json({ error: 'forbidden', need: perm, role: req.user.role });
    next();
  };
}

function assertTenantAccess(user, tenantId) {
  if (!user) return false;
  if (user.role === 'client') {
    const scope = user.tenantScope === '*' ? [] : [].concat(user.tenantScope || []);
    return scope.includes(tenantId);
  }
  if (user.tenantScope === '*' || user.role === 'admin' || user.role === 'ciso') return true;
  return [].concat(user.tenantScope || []).includes(tenantId);
}

module.exports = { ROLES, can, tenantsFor, requirePerm, assertTenantAccess };
