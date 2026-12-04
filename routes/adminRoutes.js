const express = require('express');
const router = express.Router();
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');
const bcrypt = require('bcryptjs');
const crypto = require('node:crypto');
const { db, logAuditEvent } = require('../database');
const { authenticate } = require('../middleware/auth');
const { requireAdmin } = require('../middleware/rbac');

// All admin routes require ADMIN role
router.use(authenticate, requireAdmin);

/**
 * Calculates disk size and file count for a directory recursively
 */
function getDirStats(dirPath) {
  if (!fs.existsSync(dirPath)) {
    return { count: 0, bytes: 0, readable: '0 B' };
  }
  let count = 0;
  let bytes = 0;

  function traverse(current) {
    const entries = fs.readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        traverse(full);
      } else if (entry.isFile()) {
        count++;
        try {
          const stat = fs.statSync(full);
          bytes += stat.size;
        } catch (_) {}
      }
    }
  }

  traverse(dirPath);

  function formatBytes(b) {
    if (b === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(b) / Math.log(k));
    return parseFloat((b / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  return { count, bytes, readable: formatBytes(bytes) };
}

/**
 * Detects local intranet IPv4 addresses
 */
function getIntranetAddresses(port) {
  const interfaces = os.networkInterfaces();
  const addresses = [];

  addresses.push({
    type: 'Loopback Local',
    address: '127.0.0.1',
    url: `http://localhost:${port}`
  });

  for (const name of Object.keys(interfaces)) {
    for (const net of interfaces[name]) {
      // IPv4 and non-internal
      if (net.family === 'IPv4' && !net.internal) {
        addresses.push({
          type: `${name} (LAN / Intranet)`,
          address: net.address,
          url: `http://${net.address}:${port}`
        });
      }
    }
  }
  return addresses;
}

/**
 * GET /api/admin/overview
 * Centralized governance dashboard telemetry
 */
router.get('/overview', (req, res) => {
  const usersCount = db.prepare('SELECT COUNT(*) as count FROM users').get().count;
  const activeUsersCount = db.prepare("SELECT COUNT(*) as count FROM users WHERE status = 'ACTIVE'").get().count;
  const suspendedUsersCount = db.prepare("SELECT COUNT(*) as count FROM users WHERE status = 'SUSPENDED'").get().count;

  const totalSessions = db.prepare('SELECT COUNT(*) as count FROM sessions').get().count;
  const activeSessions = db.prepare("SELECT COUNT(*) as count FROM sessions WHERE status = 'ACTIVE' AND expires_at > datetime('now')").get().count;

  const confidentialFiles = db.prepare("SELECT COUNT(*) as count FROM vault_files WHERE classification = 'CONFIDENTIAL'").get().count;
  const publicFiles = db.prepare("SELECT COUNT(*) as count FROM vault_files WHERE classification = 'PUBLIC'").get().count;

  const totalAuditLogs = db.prepare('SELECT COUNT(*) as count FROM audit_logs').get().count;
  const failedLogins = db.prepare("SELECT COUNT(*) as count FROM audit_logs WHERE event_type = 'AUTH_LOGIN_FAILURE'").get().count;
  const privilegeEscalationBlocks = db.prepare("SELECT COUNT(*) as count FROM audit_logs WHERE event_type IN ('ACCESS_CONTROL_VIOLATION', 'CONFIDENTIAL_ACCESS_BLOCKED')").get().count;

  const recentIncidents = db.prepare(`
    SELECT id, timestamp, event_type, severity, username, role, ip_address, action, resource, details
    FROM audit_logs
    WHERE severity IN ('DANGER', 'WARNING')
    ORDER BY id DESC
    LIMIT 6
  `).all();

  res.json({
    success: true,
    stats: {
      users: { total: usersCount, active: activeUsersCount, suspended: suspendedUsersCount },
      sessions: { total: totalSessions, active: activeSessions },
      files: { total: confidentialFiles + publicFiles, confidential: confidentialFiles, public: publicFiles },
      security: {
        totalAuditLogs,
        failedLogins,
        privilegeEscalationBlocks
      }
    },
    recentIncidents
  });
});

/**
 * GET /api/admin/users
 * Lists all users with governance details
 */
router.get('/users', (req, res) => {
  const users = db.prepare(`
    SELECT id, name, email, role, department, status, created_at, last_login_at
    FROM users
    ORDER BY created_at ASC
  `).all();

  res.json({ success: true, users });
});

/**
 * POST /api/admin/users
 * Create user with role assignment
 */
router.post('/users', (req, res) => {
  const { name, email, password, role, department } = req.body;

  if (!name || !email || !password || !role || !department) {
    return res.status(400).json({ success: false, error: 'All fields (name, email, password, role, department) are required.' });
  }

  const validRoles = ['ADMIN', 'MANAGER', 'STAFF'];
  if (!validRoles.includes(role)) {
    return res.status(400).json({ success: false, error: 'Invalid role specified. Must be ADMIN, MANAGER, or STAFF.' });
  }

  const existing = db.prepare('SELECT id FROM users WHERE LOWER(email) = LOWER(?)').get(email.trim());
  if (existing) {
    return res.status(409).json({ success: false, error: 'A user with this email address already exists.' });
  }

  const userId = 'usr_' + crypto.randomBytes(6).toString('hex');
  const passwordHash = bcrypt.hashSync(password, 10);
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO users (id, name, email, password_hash, role, department, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
  `).run(userId, name.trim(), email.trim(), passwordHash, role, department.trim(), now);

  logAuditEvent({
    eventType: 'USER_CREATE',
    severity: 'INFO',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    action: 'CREATE_USER',
    resource: email,
    details: `Created new user account '${name}' (${email}) with role [${role}].`
  });

  res.json({
    success: true,
    message: `User ${name} created successfully.`,
    user: { id: userId, name, email, role, department, status: 'ACTIVE' }
  });
});

/**
 * PUT /api/admin/users/:id
 * Modify user details, role assignment, status (active/suspended) or reset password
 */
router.put('/users/:id', (req, res) => {
  const { id } = req.params;
  const { name, role, department, status, newPassword } = req.body;

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!user) {
    return res.status(404).json({ success: false, error: 'User not found.' });
  }

  // Prevent demoting or suspending self if sole admin
  if (req.user.id === id && (status === 'SUSPENDED' || role !== 'ADMIN')) {
    return res.status(400).json({
      success: false,
      error: 'Safety Guard: You cannot suspend your own administrative account or revoke your own Admin role.'
    });
  }

  let updateFields = [];
  let updateValues = [];

  if (name) { updateFields.push('name = ?'); updateValues.push(name.trim()); }
  if (role) {
    if (!['ADMIN', 'MANAGER', 'STAFF'].includes(role)) {
      return res.status(400).json({ success: false, error: 'Invalid role.' });
    }
    updateFields.push('role = ?'); updateValues.push(role);
  }
  if (department) { updateFields.push('department = ?'); updateValues.push(department.trim()); }
  if (status) {
    if (!['ACTIVE', 'SUSPENDED'].includes(status)) {
      return res.status(400).json({ success: false, error: 'Invalid status.' });
    }
    updateFields.push('status = ?'); updateValues.push(status);

    // If suspending user, terminate all their active sessions immediately
    if (status === 'SUSPENDED') {
      db.prepare("UPDATE sessions SET status = 'TERMINATED' WHERE user_id = ?").run(id);
    }
  }
  if (newPassword && newPassword.trim().length >= 6) {
    const newHash = bcrypt.hashSync(newPassword.trim(), 10);
    updateFields.push('password_hash = ?'); updateValues.push(newHash);
  }

  if (updateFields.length === 0) {
    return res.status(400).json({ success: false, error: 'No update parameters provided.' });
  }

  updateValues.push(id);
  db.prepare(`UPDATE users SET ${updateFields.join(', ')} WHERE id = ?`).run(...updateValues);

  logAuditEvent({
    eventType: 'USER_UPDATE',
    severity: 'WARNING',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    action: 'UPDATE_USER',
    resource: user.email,
    details: `Updated user '${user.email}': Role -> ${role || user.role}, Status -> ${status || user.status}.`
  });

  res.json({
    success: true,
    message: `User '${user.name}' updated successfully.`
  });
});

/**
 * DELETE /api/admin/users/:id
 * Remove user
 */
router.delete('/users/:id', (req, res) => {
  const { id } = req.params;

  if (req.user.id === id) {
    return res.status(400).json({ success: false, error: 'Cannot delete your own active administrator account.' });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!user) {
    return res.status(404).json({ success: false, error: 'User not found.' });
  }

  // Delete sessions first
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(id);
  db.prepare('DELETE FROM users WHERE id = ?').run(id);

  logAuditEvent({
    eventType: 'USER_DELETE',
    severity: 'DANGER',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    action: 'DELETE_USER',
    resource: user.email,
    details: `Deleted user account '${user.name}' (${user.email}, ${user.role}).`
  });

  res.json({
    success: true,
    message: `User '${user.name}' has been deleted.`
  });
});

/**
 * GET /api/admin/system-stats
 * Detailed system provisioning, storage management, and network configuration
 */
router.get('/system-stats', (req, res) => {
  const port = process.env.PORT || 3000;
  const baseStorage = path.join(__dirname, '..', 'storage');

  const confStats = getDirStats(path.join(baseStorage, 'vault', 'confidential'));
  const pubStats = getDirStats(path.join(baseStorage, 'vault', 'public'));
  const backupStats = getDirStats(path.join(baseStorage, 'backups'));
  const dbStats = getDirStats(path.join(baseStorage, 'db'));

  const memory = process.memoryUsage();
  const uptimeSeconds = process.uptime();

  const intranetAddresses = getIntranetAddresses(port);

  res.json({
    success: true,
    provisioning: {
      nodeVersion: process.version,
      platform: `${process.platform} (${os.type()} ${os.release()})`,
      architecture: process.arch,
      hostname: os.hostname(),
      uptimeSeconds,
      uptimeFormatted: `${Math.floor(uptimeSeconds / 3600)}h ${Math.floor((uptimeSeconds % 3600) / 60)}m ${Math.floor(uptimeSeconds % 60)}s`,
      memory: {
        rss: `${(memory.rss / 1024 / 1024).toFixed(2)} MB`,
        heapUsed: `${(memory.heapUsed / 1024 / 1024).toFixed(2)} MB`,
        heapTotal: `${(memory.heapTotal / 1024 / 1024).toFixed(2)} MB`
      },
      offlinePersistenceMode: 'Local SQLite (WAL mode) + Air-Gapped Intranet Isolation'
    },
    network: {
      port,
      protocol: 'HTTP/1.1 (Intranet Protected)',
      intranetEndpoints: intranetAddresses
    },
    storage: {
      baseDirectory: baseStorage,
      vaultConfidential: {
        path: path.join(baseStorage, 'vault', 'confidential'),
        ...confStats
      },
      vaultPublic: {
        path: path.join(baseStorage, 'vault', 'public'),
        ...pubStats
      },
      backups: {
        path: path.join(baseStorage, 'backups'),
        ...backupStats
      },
      database: {
        path: path.join(baseStorage, 'db'),
        ...dbStats
      },
      totalStorageBytes: confStats.bytes + pubStats.bytes + backupStats.bytes + dbStats.bytes
    }
  });
});

module.exports = router;

