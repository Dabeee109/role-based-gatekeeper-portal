const express = require('express');
const router = express.Router();
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { db, logAuditEvent, purgeExpiredDeletedFiles, RETENTION_DAYS } = require('../database');
const { authenticate } = require('../middleware/auth');
const { requireAdmin } = require('../middleware/rbac');

const BACKUP_DIR = path.join(__dirname, '..', 'storage', 'backups');
const VAULT_CONFIDENTIAL_DIR = path.join(__dirname, '..', 'storage', 'vault', 'confidential');
const VAULT_PUBLIC_DIR = path.join(__dirname, '..', 'storage', 'vault', 'public');
fs.mkdirSync(BACKUP_DIR, { recursive: true });
fs.mkdirSync(VAULT_CONFIDENTIAL_DIR, { recursive: true });
fs.mkdirSync(VAULT_PUBLIC_DIR, { recursive: true });

router.use(authenticate, requireAdmin);

/**
 * POST /api/backup/create
 * Creates an instant offline backup snapshot
 */
router.post('/create', (req, res) => {
  try {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupFileName = `gatekeeper_backup_${timestamp}.json`;
    const backupFilePath = path.join(BACKUP_DIR, backupFileName);

    const users = db.prepare('SELECT * FROM users').all();
    const vaultFiles = db.prepare('SELECT * FROM vault_files').all();
    const auditLogs = db.prepare('SELECT * FROM audit_logs ORDER BY id ASC').all();
    const settings = db.prepare('SELECT * FROM system_settings').all();

    const backupPayload = {
      manifest: {
        system: 'Role-Based Gatekeeper Identity & Access Control Portal',
        version: '1.0.0',
        createdAt: new Date().toISOString(),
        createdBy: req.user.name,
        createdById: req.user.id,
        tableCounts: {
          users: users.length,
          vaultFiles: vaultFiles.length,
          auditLogs: auditLogs.length,
          settings: settings.length
        }
      },
      data: {
        users,
        vaultFiles,
        auditLogs,
        settings
      }
    };

    const jsonString = JSON.stringify(backupPayload, null, 2);
    fs.writeFileSync(backupFilePath, jsonString, 'utf8');

    const fileHash = crypto.createHash('sha256').update(jsonString).digest('hex');
    const stat = fs.statSync(backupFilePath);

    logAuditEvent({
      eventType: 'BACKUP_CREATED',
      severity: 'SUCCESS',
      userId: req.user.id,
      username: req.user.name,
      role: req.user.role,
      action: 'SYSTEM_BACKUP',
      resource: backupFileName,
      details: `Generated full offline snapshot (${(stat.size / 1024).toFixed(1)} KB) containing ${users.length} users, ${vaultFiles.length} files, ${auditLogs.length} audit records. SHA-256: ${fileHash.substring(0, 16)}...`
    });

    res.json({
      success: true,
      message: 'System backup created successfully.',
      backup: {
        filename: backupFileName,
        size: stat.size,
        sizeReadable: `${(stat.size / 1024).toFixed(1)} KB`,
        createdAt: new Date().toISOString(),
        checksum: fileHash
      }
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Backup creation failed: ' + err.message });
  }
});

/**
 * GET /api/backup/list
 * Lists existing backup archives
 */
router.get('/list', (req, res) => {
  try {
    if (!fs.existsSync(BACKUP_DIR)) {
      return res.json({ success: true, backups: [] });
    }

    const files = fs.readdirSync(BACKUP_DIR).filter(f => f.endsWith('.json'));
    const backups = files.map(file => {
      const fullPath = path.join(BACKUP_DIR, file);
      const stat = fs.statSync(fullPath);
      return {
        filename: file,
        size: stat.size,
        sizeReadable: `${(stat.size / 1024).toFixed(1)} KB`,
        createdAt: stat.birthtime || stat.mtime
      };
    }).sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));

    res.json({ success: true, backups });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

/**
 * GET /api/backup/download/:filename
 * Downloads specified backup file
 */
router.get('/download/:filename', (req, res) => {
  const safeFilename = path.basename(req.params.filename);
  const targetPath = path.join(BACKUP_DIR, safeFilename);

  if (!fs.existsSync(targetPath)) {
    return res.status(404).json({ success: false, error: 'Backup file not found.' });
  }

  res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
  res.setHeader('Content-Type', 'application/json');
  fs.createReadStream(targetPath).pipe(res);
});

/**
 * POST /api/backup/restore/:filename
 * Restores system from specified backup file
 */
router.post('/restore/:filename', (req, res) => {
  const safeFilename = path.basename(req.params.filename);
  const targetPath = path.join(BACKUP_DIR, safeFilename);

  if (!fs.existsSync(targetPath)) {
    return res.status(404).json({ success: false, error: 'Backup file not found.' });
  }

  try {
    const rawContent = fs.readFileSync(targetPath, 'utf8');
    const parsed = JSON.parse(rawContent);

    if (!parsed.manifest || !parsed.data) {
      return res.status(400).json({ success: false, error: 'Invalid backup structure. Missing manifest or data.' });
    }

    // Restore inside transaction
    db.exec('BEGIN TRANSACTION;');

    // Clear existing tables
    db.exec('DELETE FROM users;');
    db.exec('DELETE FROM vault_files;');
    db.exec('DELETE FROM audit_logs;');
    db.exec('DELETE FROM sessions;');

    // Insert users
    const insertUser = db.prepare(`
      INSERT INTO users (id, name, email, password_hash, role, department, status, created_at, last_login_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const u of parsed.data.users || []) {
      insertUser.run(u.id, u.name, u.email, u.password_hash, u.role, u.department, u.status, u.created_at, u.last_login_at);
    }

    // Insert vault files
    const insertFile = db.prepare(`
      INSERT INTO vault_files (id, filename, original_name, file_path, file_size, mime_type, sha256_hash, classification, allowed_roles, allowed_users, uploaded_by_id, uploaded_by_name, created_at, download_count)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const f of parsed.data.vaultFiles || []) {
      const defaultRoles = f.classification === 'CONFIDENTIAL' ? '["ADMIN","MANAGER"]' : '["ADMIN","MANAGER","STAFF"]';
      insertFile.run(
        f.id, f.filename, f.original_name, f.file_path, f.file_size, f.mime_type, f.sha256_hash,
        f.classification, f.allowed_roles || defaultRoles, f.allowed_users || '[]',
        f.uploaded_by_id, f.uploaded_by_name, f.created_at, f.download_count
      );
    }

    // Insert audit logs
    const insertLog = db.prepare(`
      INSERT INTO audit_logs (id, timestamp, event_type, severity, user_id, username, role, ip_address, user_agent, action, resource, details, prev_hash, record_hash)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const l of parsed.data.auditLogs || []) {
      insertLog.run(l.id, l.timestamp, l.event_type, l.severity, l.user_id, l.username, l.role, l.ip_address, l.user_agent, l.action, l.resource, l.details, l.prev_hash, l.record_hash);
    }

    db.exec('COMMIT;');

    logAuditEvent({
      eventType: 'BACKUP_RESTORED',
      severity: 'WARNING',
      userId: req.user.id,
      username: req.user.name,
      role: req.user.role,
      action: 'RESTORE_BACKUP',
      resource: safeFilename,
      details: `System state restored from backup archive '${safeFilename}'. Database restored.`
    });

    res.json({
      success: true,
      message: `System successfully restored from ${safeFilename}.`
    });
  } catch (err) {
    db.exec('ROLLBACK;');
    res.status(500).json({ success: false, error: 'Restore failed: ' + err.message });
  }
});

/**
 * DELETE /api/backup/archives/:filename
 * Permanently deletes a JSON backup archive from disk
 */
router.delete('/archives/:filename', (req, res) => {
  const safeFilename = path.basename(req.params.filename);
  if (!safeFilename.endsWith('.json')) {
    return res.status(400).json({ success: false, error: 'Invalid backup archive filename.' });
  }

  const targetPath = path.join(BACKUP_DIR, safeFilename);
  if (!fs.existsSync(targetPath)) {
    return res.status(404).json({ success: false, error: 'Backup archive not found.' });
  }

  try {
    fs.unlinkSync(targetPath);

    logAuditEvent({
      eventType: 'BACKUP_PERMANENTLY_DELETED',
      severity: 'WARNING',
      userId: req.user.id,
      username: req.user.name,
      role: req.user.role,
      action: 'DELETE_BACKUP_ARCHIVE',
      resource: safeFilename,
      details: `Administrator permanently deleted backup archive '${safeFilename}'.`
    });

    res.json({
      success: true,
      message: `Backup archive '${safeFilename}' permanently deleted.`
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Failed to delete backup archive: ' + err.message });
  }
});

/**
 * GET /api/backup/deleted-files
 * Runs automatic 30-day expiry purge and lists recoverable deleted vault files
 */
router.get('/deleted-files', (req, res) => {
  try {
    const purgeResult = purgeExpiredDeletedFiles();
    const rows = db.prepare(`
      SELECT * FROM deleted_vault_files
      ORDER BY deleted_at DESC
    `).all();

    const nowMs = Date.now();
    const files = rows.map(row => {
      const expiresMs = new Date(row.expires_at).getTime();
      const remainingMs = Math.max(0, expiresMs - nowMs);
      const daysRemaining = Math.ceil(remainingMs / (24 * 60 * 60 * 1000));
      let allowedRoles = ['ADMIN', 'MANAGER'];
      let allowedUsers = [];
      try { allowedRoles = JSON.parse(row.allowed_roles || '[]'); } catch (_) {}
      try { allowedUsers = JSON.parse(row.allowed_users || '[]'); } catch (_) {}

      return {
        ...row,
        allowed_roles: allowedRoles,
        allowed_users: allowedUsers,
        days_remaining: daysRemaining,
        retention_days: RETENTION_DAYS,
        file_available: Boolean(row.trash_path && fs.existsSync(row.trash_path))
      };
    });

    res.json({
      success: true,
      retentionDays: RETENTION_DAYS,
      autoPurgedCount: purgeResult.purgedCount,
      files
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Failed to list deleted files: ' + err.message });
  }
});

/**
 * POST /api/backup/deleted-files/:id/restore
 * Restores a soft-deleted file back to the active Vault with its original permissions
 */
router.post('/deleted-files/:id/restore', (req, res) => {
  const { id } = req.params;

  // Run purge check first to enforce 30-day limit
  purgeExpiredDeletedFiles();

  const item = db.prepare('SELECT * FROM deleted_vault_files WHERE id = ?').get(id);
  if (!item) {
    return res.status(404).json({
      success: false,
      error: 'Deleted file not found or has already expired past the 30-day recovery period.'
    });
  }

  const targetDir = item.classification === 'CONFIDENTIAL' ? VAULT_CONFIDENTIAL_DIR : VAULT_PUBLIC_DIR;
  fs.mkdirSync(targetDir, { recursive: true });

  const restoredPath = path.join(targetDir, path.basename(item.original_path || item.filename));
  if (item.trash_path && fs.existsSync(item.trash_path)) {
    try {
      fs.renameSync(item.trash_path, restoredPath);
    } catch (_) {
      fs.copyFileSync(item.trash_path, restoredPath);
      fs.unlinkSync(item.trash_path);
    }
  } else {
    return res.status(404).json({
      success: false,
      error: 'Physical recovery file is missing from quarantine storage.'
    });
  }

  db.exec('BEGIN TRANSACTION;');
  try {
    db.prepare(`
      INSERT OR REPLACE INTO vault_files (
        id, filename, original_name, file_path, file_size, mime_type,
        sha256_hash, classification, allowed_roles, allowed_users,
        uploaded_by_id, uploaded_by_name, created_at, download_count
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      item.id,
      item.filename,
      item.original_name,
      restoredPath,
      item.file_size,
      item.mime_type,
      item.sha256_hash,
      item.classification,
      item.allowed_roles,
      item.allowed_users,
      item.uploaded_by_id,
      item.uploaded_by_name,
      item.original_created_at,
      item.download_count || 0
    );

    db.prepare('DELETE FROM deleted_vault_files WHERE id = ?').run(id);
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    if (fs.existsSync(restoredPath) && item.trash_path) {
      try { fs.renameSync(restoredPath, item.trash_path); } catch (_) {}
    }
    return res.status(500).json({ success: false, error: 'Failed to restore file: ' + err.message });
  }

  logAuditEvent({
    eventType: 'FILE_RESTORED_FROM_RECOVERY',
    severity: 'SUCCESS',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    action: 'RESTORE_DELETED_FILE',
    resource: item.original_name,
    details: `Restored '${item.original_name}' (${item.classification}) from Backup & Recovery back to active Vault.`
  });

  res.json({
    success: true,
    message: `File '${item.original_name}' successfully restored to the Vault.`
  });
});

/**
 * DELETE /api/backup/deleted-files/:id
 * Manually and permanently deletes a file from Backup & Recovery before the 30-day expiry
 */
router.delete('/deleted-files/:id', (req, res) => {
  const { id } = req.params;
  const item = db.prepare('SELECT * FROM deleted_vault_files WHERE id = ?').get(id);

  if (!item) {
    return res.status(404).json({ success: false, error: 'Deleted file record not found.' });
  }

  if (item.trash_path && fs.existsSync(item.trash_path)) {
    try {
      fs.unlinkSync(item.trash_path);
    } catch (err) {
      return res.status(500).json({ success: false, error: 'Failed to remove physical file: ' + err.message });
    }
  }

  db.prepare('DELETE FROM deleted_vault_files WHERE id = ?').run(id);

  logAuditEvent({
    eventType: 'FILE_PERMANENTLY_DELETED',
    severity: 'DANGER',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    action: 'PERMANENT_DELETE_FILE',
    resource: item.original_name,
    details: `Administrator permanently deleted '${item.original_name}' (${item.classification}) from Backup & Recovery. File can no longer be recovered.`
  });

  res.json({
    success: true,
    message: `File '${item.original_name}' has been permanently deleted.`
  });
});

module.exports = router;

