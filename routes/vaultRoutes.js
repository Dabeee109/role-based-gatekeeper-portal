const express = require('express');
const router = express.Router();
const multer = require('multer');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { db, logAuditEvent, RETENTION_DAYS } = require('../database');
const { authenticate } = require('../middleware/auth');

const VAULT_CONFIDENTIAL_DIR = path.join(__dirname, '..', 'storage', 'vault', 'confidential');
const VAULT_PUBLIC_DIR = path.join(__dirname, '..', 'storage', 'vault', 'public');
const VAULT_TRASH_DIR = path.join(__dirname, '..', 'storage', 'backups', 'trash');
const VALID_ROLES = ['ADMIN', 'MANAGER', 'STAFF'];

// Ensure directories exist
fs.mkdirSync(VAULT_CONFIDENTIAL_DIR, { recursive: true });
fs.mkdirSync(VAULT_PUBLIC_DIR, { recursive: true });
fs.mkdirSync(VAULT_TRASH_DIR, { recursive: true });

function parseJsonArray(raw, fallback = []) {
  if (!raw) return [...fallback];
  if (Array.isArray(raw)) return [...raw];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [...fallback];
  } catch (_) {
    return [...fallback];
  }
}

function getFileAllowedRoles(fileRecord) {
  const defaultRoles = fileRecord.classification === 'CONFIDENTIAL'
    ? ['ADMIN', 'MANAGER']
    : ['ADMIN', 'MANAGER', 'STAFF'];
  const roles = parseJsonArray(fileRecord.allowed_roles, defaultRoles)
    .map(r => String(r).toUpperCase())
    .filter(r => VALID_ROLES.includes(r));
  if (!roles.includes('ADMIN')) {
    roles.unshift('ADMIN');
  }
  return Array.from(new Set(roles));
}

function getFileAllowedUsers(fileRecord) {
  return Array.from(new Set(parseJsonArray(fileRecord.allowed_users, []).map(String)));
}

function canUserAccessFile(user, fileRecord) {
  if (!user) return false;
  if (user.role === 'ADMIN') return true;
  const allowedRoles = getFileAllowedRoles(fileRecord);
  const allowedUsers = getFileAllowedUsers(fileRecord);
  return allowedRoles.includes(user.role) || allowedUsers.includes(user.id);
}

function moveFileToClassificationDir(fileRecord, targetClassification) {
  const targetDir = targetClassification === 'CONFIDENTIAL' ? VAULT_CONFIDENTIAL_DIR : VAULT_PUBLIC_DIR;
  fs.mkdirSync(targetDir, { recursive: true });
  const targetPath = path.join(targetDir, path.basename(fileRecord.file_path || fileRecord.filename));

  if (fileRecord.file_path && path.resolve(fileRecord.file_path) !== path.resolve(targetPath) && fs.existsSync(fileRecord.file_path)) {
    try {
      fs.renameSync(fileRecord.file_path, targetPath);
    } catch (_) {
      fs.copyFileSync(fileRecord.file_path, targetPath);
      fs.unlinkSync(fileRecord.file_path);
    }
    return targetPath;
  }

  return fileRecord.file_path || targetPath;
}

// Configure secure multer storage
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const classification = (req.body.classification || 'PUBLIC').toUpperCase();
    if (classification === 'CONFIDENTIAL') {
      cb(null, VAULT_CONFIDENTIAL_DIR);
    } else {
      cb(null, VAULT_PUBLIC_DIR);
    }
  },
  filename: (req, file, cb) => {
    const safeName = file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
    const uniqueSuffix = Date.now() + '-' + crypto.randomBytes(4).toString('hex');
    cb(null, `${uniqueSuffix}_${safeName}`);
  }
});

const upload = multer({
  storage,
  limits: {
    fileSize: 25 * 1024 * 1024 // 25 MB max
  },
  fileFilter: (req, file, cb) => {
    // Prohibit executable malware extensions in enterprise intranet
    const dangerousExts = ['.exe', '.bat', '.cmd', '.vbs', '.msi', '.ps1', '.sh'];
    const ext = path.extname(file.originalname).toLowerCase();
    if (dangerousExts.includes(ext)) {
      return cb(new Error(`Security Policy: Execution-risk file type '${ext}' is blocked from Vault storage.`));
    }
    cb(null, true);
  }
});

/**
 * GET /api/vault/access-users
 * Returns user directory for Admin/Manager to assign individual file access overrides
 */
router.get('/access-users', authenticate, (req, res) => {
  if (!['ADMIN', 'MANAGER'].includes(req.user.role)) {
    return res.status(403).json({
      success: false,
      error: 'Access Denied: Only Managers and Administrators can inspect access control targets.',
      code: 'FORBIDDEN_ACCESS_MANAGEMENT'
    });
  }

  const users = db.prepare(`
    SELECT id, name, email, role, department, status
    FROM users
    ORDER BY
      CASE role WHEN 'ADMIN' THEN 1 WHEN 'MANAGER' THEN 2 ELSE 3 END,
      name ASC
  `).all();

  res.json({ success: true, users });
});

/**
 * GET /api/vault/files
 * Lists accessible files based on caller role and granular access permissions
 */
router.get('/files', authenticate, (req, res) => {
  const isManagerOrAdmin = ['ADMIN', 'MANAGER'].includes(req.user.role);

  const allFiles = db.prepare(`
    SELECT id, filename, original_name, file_size, mime_type, sha256_hash,
           classification, allowed_roles, allowed_users,
           uploaded_by_name, created_at, download_count
    FROM vault_files
    ORDER BY created_at DESC
  `).all();

  // Map user IDs to names for display
  const userRows = db.prepare('SELECT id, name, role FROM users').all();
  const userMap = new Map(userRows.map(u => [u.id, u]));

  const accessibleFiles = allFiles
    .filter(f => canUserAccessFile(req.user, f))
    .map(f => {
      const allowedRoles = getFileAllowedRoles(f);
      const allowedUsers = getFileAllowedUsers(f);
      const allowedUserDetails = allowedUsers
        .map(uid => userMap.get(uid))
        .filter(Boolean)
        .map(u => ({ id: u.id, name: u.name, role: u.role }));

      return {
        ...f,
        allowed_roles: allowedRoles,
        allowed_users: allowedUsers,
        allowed_user_details: allowedUserDetails
      };
    });

  const totalConfidential = allFiles.filter(f => f.classification === 'CONFIDENTIAL').length;
  const totalPublic = allFiles.filter(f => f.classification === 'PUBLIC').length;

  res.json({
    success: true,
    userRole: req.user.role,
    files: accessibleFiles,
    metrics: {
      totalPublic,
      totalConfidential: isManagerOrAdmin ? totalConfidential : '[RESTRICTED_METRIC]',
      vaultAccessLevel: isManagerOrAdmin ? 'ELEVATED_VAULT_CLEARANCE' : 'STANDARD_STAFF_CLEARANCE'
    }
  });
});

/**
 * PUT /api/vault/files/:id/access
 * Updates who can access a vault document (roles & optional individual user overrides)
 */
router.put('/files/:id/access', authenticate, (req, res) => {
  const { id } = req.params;
  const fileRecord = db.prepare('SELECT * FROM vault_files WHERE id = ?').get(id);

  if (!fileRecord) {
    return res.status(404).json({
      success: false,
      error: 'Requested file was not found in vault registry.'
    });
  }

  // Only Admin and Manager can change document access permissions
  if (!['ADMIN', 'MANAGER'].includes(req.user.role)) {
    logAuditEvent({
      eventType: 'ACCESS_CONTROL_VIOLATION',
      severity: 'DANGER',
      userId: req.user.id,
      username: req.user.name,
      role: req.user.role,
      action: 'EDIT_ACCESS_DENIED',
      resource: fileRecord.original_name,
      details: `Unauthorized attempt by ${req.user.role} to modify access permissions on '${fileRecord.original_name}'. Blocked (403 Forbidden).`
    });

    return res.status(403).json({
      success: false,
      error: 'Access Denied: Only Managers and Administrators can modify document access controls.',
      code: 'FORBIDDEN_ACCESS_EDIT'
    });
  }

  // Managers cannot modify files they do not have access to (e.g., Admin-only files)
  if (!canUserAccessFile(req.user, fileRecord)) {
    logAuditEvent({
      eventType: 'ACCESS_CONTROL_VIOLATION',
      severity: 'DANGER',
      userId: req.user.id,
      username: req.user.name,
      role: req.user.role,
      action: 'EDIT_ACCESS_DENIED',
      resource: fileRecord.original_name,
      details: `User '${req.user.name}' (${req.user.role}) attempted to modify access on restricted file '${fileRecord.original_name}' outside their clearance.`
    });

    return res.status(403).json({
      success: false,
      error: 'Access Denied: You do not have clearance to modify access permissions for this restricted document.',
      code: 'FORBIDDEN_ADMIN_ONLY_FILE'
    });
  }

  const prevRoles = getFileAllowedRoles(fileRecord);
  const prevUsers = getFileAllowedUsers(fileRecord);
  const prevClassification = fileRecord.classification;

  // Normalize requested roles
  let nextRoles = Array.isArray(req.body.allowedRoles)
    ? req.body.allowedRoles.map(r => String(r).toUpperCase()).filter(r => VALID_ROLES.includes(r))
    : prevRoles;

  // Administrators always retain governance access
  if (!nextRoles.includes('ADMIN')) {
    nextRoles.unshift('ADMIN');
  }

  // Only Administrators can revoke Manager access (Admin-Only isolation)
  if (req.user.role !== 'ADMIN' && !nextRoles.includes('MANAGER')) {
    nextRoles.push('MANAGER');
  }

  // Preserve canonical order: ADMIN, MANAGER, STAFF
  nextRoles = VALID_ROLES.filter(r => nextRoles.includes(r));

  // Normalize requested specific user overrides
  const rawUsers = Array.isArray(req.body.allowedUsers) ? req.body.allowedUsers.map(String) : [];
  const validUserIds = new Set(db.prepare('SELECT id FROM users').all().map(u => u.id));
  const nextUsers = Array.from(new Set(rawUsers.filter(uid => validUserIds.has(uid))));

  // Sync physical classification & directory isolation
  const nextClassification = nextRoles.includes('STAFF') ? 'PUBLIC' : 'CONFIDENTIAL';
  const nextFilePath = moveFileToClassificationDir(fileRecord, nextClassification);

  db.prepare(`
    UPDATE vault_files
    SET classification = ?, file_path = ?, allowed_roles = ?, allowed_users = ?
    WHERE id = ?
  `).run(
    nextClassification,
    nextFilePath,
    JSON.stringify(nextRoles),
    JSON.stringify(nextUsers),
    id
  );

  logAuditEvent({
    eventType: 'FILE_ACCESS_UPDATED',
    severity: 'WARNING',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    action: 'UPDATE_FILE_ACCESS',
    resource: fileRecord.original_name,
    details: `Access updated for '${fileRecord.original_name}': Classification ${prevClassification} -> ${nextClassification}; Roles [${prevRoles.join(', ')}] -> [${nextRoles.join(', ')}]; Specific User Overrides: ${prevUsers.length} -> ${nextUsers.length}.`
  });

  res.json({
    success: true,
    message: `Access permissions updated for '${fileRecord.original_name}'.`,
    file: {
      id,
      original_name: fileRecord.original_name,
      classification: nextClassification,
      allowed_roles: nextRoles,
      allowed_users: nextUsers
    }
  });
});

/**
 * POST /api/vault/upload
 * Secure file upload into physical directory
 */
router.post('/upload', authenticate, (req, res) => {
  upload.single('file')(req, res, (err) => {
    if (err) {
      return res.status(400).json({
        success: false,
        error: err.message
      });
    }

    if (!req.file) {
      return res.status(400).json({
        success: false,
        error: 'No file uploaded.'
      });
    }

    const classification = (req.body.classification || 'PUBLIC').toUpperCase();

    // Strict Enforcement: Confidential Vault upload requires Manager or Admin
    if (classification === 'CONFIDENTIAL' && !['ADMIN', 'MANAGER'].includes(req.user.role)) {
      // Remove the uploaded file immediately to prevent unauthorized storage
      fs.unlinkSync(req.file.path);

      logAuditEvent({
        eventType: 'ACCESS_CONTROL_VIOLATION',
        severity: 'DANGER',
        userId: req.user.id,
        username: req.user.name,
        role: req.user.role,
        action: 'UNAUTHORIZED_VAULT_UPLOAD',
        resource: req.file.originalname,
        details: `Privilege Escalation attempt: Staff user attempted to upload a CONFIDENTIAL document without Manager clearance.`
      });

      return res.status(403).json({
        success: false,
        error: 'Access Denied: Only Managers and Administrators can upload into the Confidential Vault.',
        code: 'FORBIDDEN_VAULT_UPLOAD'
      });
    }

    // Compute cryptographic SHA-256 checksum of physical file on disk
    const fileBuffer = fs.readFileSync(req.file.path);
    const checksum = crypto.createHash('sha256').update(fileBuffer).digest('hex');
    const fileId = 'fil_' + crypto.randomBytes(8).toString('hex');
    const now = new Date().toISOString();
    const defaultRoles = classification === 'CONFIDENTIAL'
      ? ['ADMIN', 'MANAGER']
      : ['ADMIN', 'MANAGER', 'STAFF'];

    db.prepare(`
      INSERT INTO vault_files (
        id, filename, original_name, file_path, file_size, mime_type,
        sha256_hash, classification, allowed_roles, allowed_users,
        uploaded_by_id, uploaded_by_name, created_at, download_count
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
    `).run(
      fileId,
      req.file.filename,
      req.file.originalname,
      req.file.path,
      req.file.size,
      req.file.mimetype || 'application/octet-stream',
      checksum,
      classification,
      JSON.stringify(defaultRoles),
      '[]',
      req.user.id,
      req.user.name,
      now
    );

    logAuditEvent({
      eventType: 'FILE_UPLOAD',
      severity: classification === 'CONFIDENTIAL' ? 'WARNING' : 'INFO',
      userId: req.user.id,
      username: req.user.name,
      role: req.user.role,
      action: 'UPLOAD_FILE',
      resource: req.file.originalname,
      details: `File '${req.file.originalname}' (${(req.file.size / 1024).toFixed(1)} KB) stored in ${classification} vault with SHA-256 ${checksum.substring(0, 16)}...`
    });

    res.json({
      success: true,
      message: `File successfully uploaded to ${classification} vault.`,
      file: {
        id: fileId,
        name: req.file.originalname,
        classification,
        allowed_roles: defaultRoles,
        allowed_users: [],
        size: req.file.size,
        checksum
      }
    });
  });
});

/**
 * GET /api/vault/files/:id/download
 * Authenticated and privilege-controlled file download
 */
router.get('/files/:id/download', authenticate, (req, res) => {
  const { id } = req.params;
  const fileRecord = db.prepare('SELECT * FROM vault_files WHERE id = ?').get(id);

  if (!fileRecord) {
    return res.status(404).json({
      success: false,
      error: 'Requested file was not found in vault registry.'
    });
  }

  // Strict RBAC + Granular Access Enforcement
  if (!canUserAccessFile(req.user, fileRecord)) {
    logAuditEvent({
      eventType: 'CONFIDENTIAL_ACCESS_BLOCKED',
      severity: 'DANGER',
      userId: req.user.id,
      username: req.user.name,
      role: req.user.role,
      action: 'DOWNLOAD_ATTEMPT_DENIED',
      resource: fileRecord.original_name,
      details: `Unauthorized download attempt on ${fileRecord.classification} file '${fileRecord.original_name}' (ID: ${id}) blocked. Caller role: ${req.user.role}.`
    });

    return res.status(403).json({
      success: false,
      error: 'Security Gatekeeper: You do not have permission to access this restricted file.',
      code: 'FORBIDDEN_CONFIDENTIAL_VAULT'
    });
  }

  if (!fs.existsSync(fileRecord.file_path)) {
    return res.status(404).json({
      success: false,
      error: 'Physical file is missing from server storage.'
    });
  }

  // Increment download counter
  db.prepare('UPDATE vault_files SET download_count = download_count + 1 WHERE id = ?').run(id);

  logAuditEvent({
    eventType: 'FILE_DOWNLOAD',
    severity: fileRecord.classification === 'CONFIDENTIAL' ? 'WARNING' : 'INFO',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    action: 'DOWNLOAD_FILE',
    resource: fileRecord.original_name,
    details: `Authorized download of ${fileRecord.classification} file '${fileRecord.original_name}'.`
  });

  res.setHeader('Content-Disposition', `attachment; filename="${fileRecord.original_name}"`);
  res.setHeader('Content-Type', fileRecord.mime_type);
  const stream = fs.createReadStream(fileRecord.file_path);
  stream.pipe(res);
});

/**
 * GET /api/vault/files/:id/preview
 * Safe text/code/json preview for authorized roles
 */
router.get('/files/:id/preview', authenticate, (req, res) => {
  const { id } = req.params;
  const fileRecord = db.prepare('SELECT * FROM vault_files WHERE id = ?').get(id);

  if (!fileRecord) {
    return res.status(404).json({ success: false, error: 'File not found.' });
  }

  if (!canUserAccessFile(req.user, fileRecord)) {
    logAuditEvent({
      eventType: 'CONFIDENTIAL_ACCESS_BLOCKED',
      severity: 'DANGER',
      userId: req.user.id,
      username: req.user.name,
      role: req.user.role,
      action: 'PREVIEW_ATTEMPT_DENIED',
      resource: fileRecord.original_name,
      details: `User tried to preview restricted file '${fileRecord.original_name}'. Access blocked (403 Forbidden).`
    });

    return res.status(403).json({
      success: false,
      error: 'Access Denied: You do not have permission to inspect this document.',
      code: 'FORBIDDEN_CONFIDENTIAL_VAULT'
    });
  }

  if (!fs.existsSync(fileRecord.file_path)) {
    return res.status(404).json({ success: false, error: 'Physical file not found.' });
  }

  try {
    const ext = path.extname(fileRecord.original_name).toLowerCase();
    const isTextReadable = ['.txt', '.json', '.md', '.csv', '.log', '.xml', '.html', '.css', '.js'].includes(ext);

    if (isTextReadable) {
      const content = fs.readFileSync(fileRecord.file_path, 'utf8');
      return res.json({
        success: true,
        file: fileRecord,
        type: 'text',
        content
      });
    }

    res.json({
      success: true,
      file: fileRecord,
      type: 'binary',
      message: 'Binary document. Please use Download to inspect.'
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Unable to preview file: ' + err.message });
  }
});

/**
 * DELETE /api/vault/files/:id
 * Delete operation (Confidential files require Manager or Admin with access)
 */
router.delete('/files/:id', authenticate, (req, res) => {
  const { id } = req.params;
  const fileRecord = db.prepare('SELECT * FROM vault_files WHERE id = ?').get(id);

  if (!fileRecord) {
    return res.status(404).json({ success: false, error: 'File not found.' });
  }

  const isElevated = ['ADMIN', 'MANAGER'].includes(req.user.role);
  const canDelete = (fileRecord.classification === 'CONFIDENTIAL')
    ? (isElevated && canUserAccessFile(req.user, fileRecord))
    : canUserAccessFile(req.user, fileRecord);

  if (!canDelete) {
    logAuditEvent({
      eventType: 'ACCESS_CONTROL_VIOLATION',
      severity: 'DANGER',
      userId: req.user.id,
      username: req.user.name,
      role: req.user.role,
      action: 'DELETE_ATTEMPT_DENIED',
      resource: fileRecord.original_name,
      details: `${req.user.role} user attempted to delete restricted vault file '${fileRecord.original_name}'.`
    });

    return res.status(403).json({
      success: false,
      error: 'Access Denied: Insufficient privileges to delete this document.',
      code: 'FORBIDDEN_VAULT_DELETE'
    });
  }

  // Move physical file to 30-day recovery quarantine instead of hard-deleting immediately
  fs.mkdirSync(VAULT_TRASH_DIR, { recursive: true });
  const trashFileName = `${Date.now()}_${path.basename(fileRecord.file_path || fileRecord.filename)}`;
  const trashPath = path.join(VAULT_TRASH_DIR, trashFileName);

  if (fileRecord.file_path && fs.existsSync(fileRecord.file_path)) {
    try {
      fs.renameSync(fileRecord.file_path, trashPath);
    } catch (_) {
      fs.copyFileSync(fileRecord.file_path, trashPath);
      fs.unlinkSync(fileRecord.file_path);
    }
  }

  const now = new Date();
  const expiresAt = new Date(now.getTime() + RETENTION_DAYS * 24 * 60 * 60 * 1000);
  const allowedRolesJson = JSON.stringify(getFileAllowedRoles(fileRecord));
  const allowedUsersJson = JSON.stringify(getFileAllowedUsers(fileRecord));

  // Archive record into deleted_vault_files (30-day retention) and remove from active vault
  db.exec('BEGIN TRANSACTION;');
  try {
    db.prepare(`
      INSERT OR REPLACE INTO deleted_vault_files (
        id, filename, original_name, original_path, trash_path,
        file_size, mime_type, sha256_hash, classification,
        allowed_roles, allowed_users, uploaded_by_id, uploaded_by_name,
        original_created_at, download_count, deleted_by_id, deleted_by_name,
        deleted_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      fileRecord.id,
      fileRecord.filename,
      fileRecord.original_name,
      fileRecord.file_path,
      trashPath,
      fileRecord.file_size,
      fileRecord.mime_type,
      fileRecord.sha256_hash,
      fileRecord.classification,
      allowedRolesJson,
      allowedUsersJson,
      fileRecord.uploaded_by_id,
      fileRecord.uploaded_by_name,
      fileRecord.created_at,
      fileRecord.download_count || 0,
      req.user.id,
      req.user.name,
      now.toISOString(),
      expiresAt.toISOString()
    );

    db.prepare('DELETE FROM vault_files WHERE id = ?').run(id);
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    // Restore physical file back if DB transaction failed
    if (fs.existsSync(trashPath) && fileRecord.file_path) {
      try { fs.renameSync(trashPath, fileRecord.file_path); } catch (_) {}
    }
    return res.status(500).json({ success: false, error: 'Failed to move file to recovery storage: ' + err.message });
  }

  logAuditEvent({
    eventType: 'FILE_MOVED_TO_RECOVERY',
    severity: fileRecord.classification === 'CONFIDENTIAL' ? 'WARNING' : 'INFO',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    action: 'SOFT_DELETE_FILE',
    resource: fileRecord.original_name,
    details: `File '${fileRecord.original_name}' (${fileRecord.classification}) moved to Backup & Recovery. Auto-purges after ${RETENTION_DAYS} days (${expiresAt.toISOString().split('T')[0]}) unless restored.`
  });

  res.json({
    success: true,
    message: `File '${fileRecord.original_name}' moved to Backup & Recovery (recoverable for ${RETENTION_DAYS} days).`
  });
});

module.exports = router;
