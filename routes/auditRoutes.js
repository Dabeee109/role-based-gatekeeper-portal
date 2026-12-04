const express = require('express');
const router = express.Router();
const { db, verifyAuditChain, logAuditEvent } = require('../database');
const { authenticate } = require('../middleware/auth');
const { requireManagerOrAdmin, requireAdmin } = require('../middleware/rbac');

// Audit logs can be reviewed by Managers and Admins
router.use(authenticate, requireManagerOrAdmin);

/**
 * GET /api/audit/logs
 * Query filtered audit logs
 */
router.get('/logs', (req, res) => {
  const { eventType, severity, role, search, limit = 50, page = 1 } = req.query;
  const offset = (Math.max(1, parseInt(page, 10)) - 1) * parseInt(limit, 10);

  let whereClauses = [];
  let queryParams = [];

  if (eventType && eventType !== 'ALL') {
    whereClauses.push('event_type = ?');
    queryParams.push(eventType);
  }

  if (severity && severity !== 'ALL') {
    whereClauses.push('severity = ?');
    queryParams.push(severity);
  }

  if (role && role !== 'ALL') {
    whereClauses.push('role = ?');
    queryParams.push(role);
  }

  if (search && search.trim()) {
    const term = `%${search.trim()}%`;
    whereClauses.push('(username LIKE ? OR action LIKE ? OR resource LIKE ? OR details LIKE ? OR ip_address LIKE ?)');
    queryParams.push(term, term, term, term, term);
  }

  const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';

  const total = db.prepare(`SELECT COUNT(*) as count FROM audit_logs ${whereSql}`).get(...queryParams).count;

  const logs = db.prepare(`
    SELECT id, timestamp, event_type, severity, user_id, username, role,
           ip_address, user_agent, action, resource, details, prev_hash, record_hash
    FROM audit_logs
    ${whereSql}
    ORDER BY id DESC
    LIMIT ? OFFSET ?
  `).all(...queryParams, parseInt(limit, 10), offset);

  res.json({
    success: true,
    total,
    page: parseInt(page, 10),
    limit: parseInt(limit, 10),
    logs
  });
});

/**
 * GET /api/audit/verify-chain
 * Executes full cryptographic hash chain verification (Tamper-Evidence)
 */
router.get('/verify-chain', (req, res) => {
  const verification = verifyAuditChain();

  logAuditEvent({
    eventType: 'AUDIT_CHAIN_VERIFICATION',
    severity: verification.valid ? 'SUCCESS' : 'DANGER',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    action: 'VERIFY_INTEGRITY',
    resource: 'audit_logs',
    details: verification.valid
      ? `Cryptographic hash chain verified intact across ${verification.count} records. Head: ${verification.headHash ? verification.headHash.substring(0, 16) + '...' : 'NONE'}`
      : `TAMPER DETECTED: ${verification.reason}`
  });

  res.json({
    success: true,
    verification
  });
});

/**
 * GET /api/audit/export
 * Exports logs as CSV or JSON format
 */
router.get('/export', (req, res) => {
  const format = (req.query.format || 'csv').toLowerCase();
  const logs = db.prepare('SELECT * FROM audit_logs ORDER BY id ASC').all();

  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');

  if (format === 'json') {
    res.setHeader('Content-Disposition', `attachment; filename="gatekeeper_audit_log_${timestamp}.json"`);
    res.setHeader('Content-Type', 'application/json');
    return res.send(JSON.stringify({
      system: 'Role-Based Gatekeeper Identity & Access Control Portal',
      exportedAt: new Date().toISOString(),
      exportedBy: req.user.name,
      totalRecords: logs.length,
      logs
    }, null, 2));
  }

  // CSV export
  res.setHeader('Content-Disposition', `attachment; filename="gatekeeper_audit_log_${timestamp}.csv"`);
  res.setHeader('Content-Type', 'text/csv');

  const headers = ['ID', 'Timestamp', 'Event Type', 'Severity', 'User ID', 'Username', 'Role', 'IP Address', 'Action', 'Resource', 'Details', 'Record Hash'];
  const rows = [headers.join(',')];

  for (const log of logs) {
    const row = [
      log.id,
      `"${log.timestamp}"`,
      `"${log.event_type}"`,
      `"${log.severity}"`,
      `"${log.user_id || ''}"`,
      `"${log.username.replace(/"/g, '""')}"`,
      `"${log.role}"`,
      `"${log.ip_address}"`,
      `"${log.action.replace(/"/g, '""')}"`,
      `"${(log.resource || '').replace(/"/g, '""')}"`,
      `"${(log.details || '').replace(/"/g, '""')}"`,
      `"${log.record_hash}"`
    ];
    rows.push(row.join(','));
  }

  res.send(rows.join('\r\n'));
});

module.exports = router;

