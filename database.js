const { DatabaseSync } = require('node:sqlite');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');

const DB_DIR = path.join(__dirname, 'storage', 'db');
if (!fs.existsSync(DB_DIR)) {
  fs.mkdirSync(DB_DIR, { recursive: true });
}

const DB_PATH = path.join(DB_DIR, 'gatekeeper.db');
const db = new DatabaseSync(DB_PATH);

// Enable WAL mode for high performance offline concurrency
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

// Initialize tables
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('ADMIN', 'MANAGER', 'STAFF')),
    department TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'SUSPENDED')),
    created_at TEXT NOT NULL,
    last_login_at TEXT
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token TEXT UNIQUE NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'TERMINATED')),
    created_at TEXT NOT NULL,
    last_active_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS vault_files (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    original_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    mime_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    classification TEXT NOT NULL CHECK(classification IN ('CONFIDENTIAL', 'PUBLIC')),
    uploaded_by_id TEXT NOT NULL,
    uploaded_by_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    download_count INTEGER DEFAULT 0,
    FOREIGN KEY(uploaded_by_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('INFO', 'WARNING', 'DANGER', 'SUCCESS')),
    user_id TEXT,
    username TEXT,
    role TEXT,
    ip_address TEXT,
    user_agent TEXT,
    action TEXT NOT NULL,
    resource TEXT,
    details TEXT,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS deleted_vault_files (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    original_name TEXT NOT NULL,
    original_path TEXT NOT NULL,
    trash_path TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    mime_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    classification TEXT NOT NULL CHECK(classification IN ('CONFIDENTIAL', 'PUBLIC')),
    allowed_roles TEXT NOT NULL,
    allowed_users TEXT NOT NULL,
    uploaded_by_id TEXT NOT NULL,
    uploaded_by_name TEXT NOT NULL,
    original_created_at TEXT NOT NULL,
    download_count INTEGER DEFAULT 0,
    deleted_by_id TEXT NOT NULL,
    deleted_by_name TEXT NOT NULL,
    deleted_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
  );
`);

// Schema migration: granular access control columns for vault_files
const vaultColumns = db.prepare('PRAGMA table_info(vault_files)').all().map(c => c.name);
if (!vaultColumns.includes('allowed_roles')) {
  db.exec('ALTER TABLE vault_files ADD COLUMN allowed_roles TEXT;');
}
if (!vaultColumns.includes('allowed_users')) {
  db.exec('ALTER TABLE vault_files ADD COLUMN allowed_users TEXT;');
}
// Backfill legacy rows with role-tier defaults
db.exec(`
  UPDATE vault_files
  SET allowed_roles = CASE
    WHEN classification = 'CONFIDENTIAL' THEN '["ADMIN","MANAGER"]'
    ELSE '["ADMIN","MANAGER","STAFF"]'
  END
  WHERE allowed_roles IS NULL OR allowed_roles = '';

  UPDATE vault_files
  SET allowed_users = '[]'
  WHERE allowed_users IS NULL OR allowed_users = '';
`);

/**
 * Calculates cryptographic SHA-256 hash chain for tamper-evident audit logs
 */
function logAuditEvent({
  eventType,
  severity = 'INFO',
  userId = null,
  username = 'SYSTEM',
  role = 'SYSTEM',
  ipAddress = '127.0.0.1',
  userAgent = 'Internal',
  action,
  resource = '',
  details = ''
}) {
  const timestamp = new Date().toISOString();

  // Retrieve last record hash
  const lastRecord = db.prepare('SELECT record_hash FROM audit_logs ORDER BY id DESC LIMIT 1').get();
  const prevHash = lastRecord ? lastRecord.record_hash : 'GENESIS_GATEKEEPER_SECURITY_HASH_2026';

  const payload = `${prevHash}|${timestamp}|${eventType}|${severity}|${userId || ''}|${username}|${role}|${ipAddress}|${action}|${resource}|${details}`;
  const recordHash = crypto.createHash('sha256').update(payload).digest('hex');

  const stmt = db.prepare(`
    INSERT INTO audit_logs (
      timestamp, event_type, severity, user_id, username, role,
      ip_address, user_agent, action, resource, details, prev_hash, record_hash
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const result = stmt.run(
    timestamp,
    eventType,
    severity,
    userId,
    username,
    role,
    ipAddress,
    userAgent,
    action,
    resource,
    typeof details === 'object' ? JSON.stringify(details) : String(details),
    prevHash,
    recordHash
  );

  return { id: result.lastInsertRowid, timestamp, recordHash };
}

/**
 * Verifies integrity of the entire audit log hash chain
 */
function verifyAuditChain() {
  const logs = db.prepare('SELECT * FROM audit_logs ORDER BY id ASC').all();
  if (logs.length === 0) return { valid: true, count: 0 };

  let expectedPrevHash = 'GENESIS_GATEKEEPER_SECURITY_HASH_2026';
  for (const log of logs) {
    if (log.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        brokenAtId: log.id,
        reason: `Previous hash mismatch on record #${log.id}. Stored: ${log.prev_hash}, expected: ${expectedPrevHash}`
      };
    }
    const payload = `${log.prev_hash}|${log.timestamp}|${log.event_type}|${log.severity}|${log.user_id || ''}|${log.username}|${log.role}|${log.ip_address}|${log.action}|${log.resource || ''}|${log.details || ''}`;
    const calculated = crypto.createHash('sha256').update(payload).digest('hex');
    if (calculated !== log.record_hash) {
      return {
        valid: false,
        brokenAtId: log.id,
        reason: `Record content altered or tampered with on record #${log.id}!`
      };
    }
    expectedPrevHash = log.record_hash;
  }

  return { valid: true, count: logs.length, headHash: expectedPrevHash };
}

/**
 * Seeds default administrative, managerial, and staff accounts from the presentation team
 */
function seedInitialData() {
  const userCount = db.prepare('SELECT COUNT(*) as count FROM users').get().count;
  if (userCount === 0) {
    const saltRounds = 10;
    const usersToSeed = [
      {
        id: 'usr_admin_001',
        name: 'Francis Dave T. Fernandez (Project Leader)',
        email: 'admin@gatekeeper.local',
        password: 'Admin@12345',
        role: 'ADMIN',
        department: 'Information Security & Infrastructure'
      },
      {
        id: 'usr_mgr_002',
        name: 'Jeremiah N. Lumague (Manager)',
        email: 'manager@gatekeeper.local',
        password: 'Manager@12345',
        role: 'MANAGER',
        department: 'Operations & Strategy'
      },
      {
        id: 'usr_stf_003',
        name: 'Stephen Pius T. Ramboyong (Staff)',
        email: 'staff@gatekeeper.local',
        password: 'Staff@12345',
        role: 'STAFF',
        department: 'Software Engineering'
      },
      {
        id: 'usr_stf_004',
        name: 'Jayson P. Garcia (Staff Auditor)',
        email: 'auditor@gatekeeper.local',
        password: 'Auditor@12345',
        role: 'STAFF',
        department: 'Quality Assurance & Compliance'
      }
    ];

    const insertUser = db.prepare(`
      INSERT INTO users (id, name, email, password_hash, role, department, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
    `);

    const now = new Date().toISOString();
    for (const u of usersToSeed) {
      const hash = bcrypt.hashSync(u.password, saltRounds);
      insertUser.run(u.id, u.name, u.email, hash, u.role, u.department, now);
    }

    logAuditEvent({
      eventType: 'SYSTEM_INITIALIZATION',
      severity: 'SUCCESS',
      username: 'SYSTEM',
      role: 'ADMIN',
      action: 'BOOTSTRAP',
      resource: 'DATABASE',
      details: 'System initialized with default RBAC accounts for Francis Dave Fernandez, Jeremiah Lumague, Stephen Pius Ramboyong, and Jayson Garcia.'
    });
  }

  // Seed sample files if vault is empty
  const fileCount = db.prepare('SELECT COUNT(*) as count FROM vault_files').get().count;
  if (fileCount === 0) {
    const confidentialDir = path.join(__dirname, 'storage', 'vault', 'confidential');
    const publicDir = path.join(__dirname, 'storage', 'vault', 'public');
    fs.mkdirSync(confidentialDir, { recursive: true });
    fs.mkdirSync(publicDir, { recursive: true });

    const sampleFiles = [
      {
        id: 'fil_conf_001',
        filename: 'FY2026_Executive_Compensation_Audit.txt',
        originalName: 'FY2026_Executive_Compensation_Audit.txt',
        classification: 'CONFIDENTIAL',
        dir: confidentialDir,
        uploadedById: 'usr_admin_001',
        uploadedByName: 'Francis Dave T. Fernandez',
        content: `========================================================================\nCONFIDENTIAL EXECUTIVE COMPENSATION & PRIVILEGE AUDIT - FY2026\nCLASSIFICATION: TOP SECRET / MANAGERS & ADMINS ONLY\n========================================================================\n\nPROJECT: Role-Based Gatekeeper Identity & Access Control Portal\nPROJECT LEADER: Francis Dave T. Fernandez\nTEAM: Jeremiah N. Lumague, Stephen Pius T. Ramboyong, Jayson P. Garcia\n\n1. EXECUTIVE DIRECTIVES:\n   - Enforce least privilege across all department microservices.\n   - Managerial review approved for Q1-Q4 operational expenditures.\n   - Hardware keys & credential rotation mandatory every 90 days.\n\n2. PRIVILEGE AUDIT METRICS:\n   - 0 unauthorized privilege escalations permitted.\n   - Multi-tier authentication required for all elevated endpoints.\n   - Active session invalidation configured on high-risk triggers.\n\n========================================================================\nRESTRICTED DOCUMENT - ACCESS LOGGED AT PERMISSION LAYER\n========================================================================`
      },
      {
        id: 'fil_conf_002',
        filename: 'Internal_Infrastructure_Security_Blueprint.json',
        originalName: 'Internal_Infrastructure_Security_Blueprint.json',
        classification: 'CONFIDENTIAL',
        dir: confidentialDir,
        uploadedById: 'usr_mgr_002',
        uploadedByName: 'Jeremiah N. Lumague',
        content: JSON.stringify({
          project: "Role-Based Gatekeeper Identity & Access Control Portal",
          architecture: {
            firewallTier: "Layer 7 Intranet Gateway",
            rbacEnforcement: "Kernel & API Middleware Isolation",
            vaultDirectory: "/storage/vault/confidential",
            auditHashChain: "SHA-256 Continuous Verification",
            offlinePersistence: "Local SQLite DB & Physical File Quarantine"
          },
          governance: {
            superAdmin: "Francis Dave T. Fernandez",
            vaultManager: "Jeremiah N. Lumague",
            engineeringStaff: "Stephen Pius T. Ramboyong",
            complianceAuditor: "Jayson P. Garcia"
          }
        }, null, 2)
      },
      {
        id: 'fil_pub_003',
        filename: 'Organization_General_Staff_Handbook_2026.txt',
        originalName: 'Organization_General_Staff_Handbook_2026.txt',
        classification: 'PUBLIC',
        dir: publicDir,
        uploadedById: 'usr_stf_003',
        uploadedByName: 'Stephen Pius T. Ramboyong',
        content: `========================================================================\nORGANIZATION GENERAL CODE OF CONDUCT & STAFF HANDBOOK 2026\nCLASSIFICATION: GENERAL ACCESS / ALL STAFF\n========================================================================\n\nWelcome to the Gatekeeper Intranet Portal.\n\nKey Guidelines for All Team Members:\n1. Respect credential confidentiality: Never share portal logins.\n2. Access rights are determined strictly by your assigned department role.\n3. All file downloads, uploads, and session events are logged in the tamper-evident security audit stream.\n4. If you notice any unexpected access boundaries or 403 Forbidden events, notify the System Administrator.\n\nGatekeeper Portal Project Team:\nFrancis Dave T. Fernandez, Jeremiah N. Lumague, Stephen Pius T. Ramboyong, Jayson P. Garcia.`
      }
    ];

    const insertFile = db.prepare(`
      INSERT INTO vault_files (
        id, filename, original_name, file_path, file_size, mime_type,
        sha256_hash, classification, allowed_roles, allowed_users, uploaded_by_id, uploaded_by_name, created_at, download_count
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
    `);

    const now = new Date().toISOString();
    for (const f of sampleFiles) {
      const fullPath = path.join(f.dir, f.filename);
      fs.writeFileSync(fullPath, f.content, 'utf8');
      const hash = crypto.createHash('sha256').update(f.content).digest('hex');
      const size = Buffer.byteLength(f.content, 'utf8');
      const mime = f.filename.endsWith('.json') ? 'application/json' : 'text/plain';
      const defaultRoles = f.classification === 'CONFIDENTIAL'
        ? JSON.stringify(['ADMIN', 'MANAGER'])
        : JSON.stringify(['ADMIN', 'MANAGER', 'STAFF']);

      insertFile.run(
        f.id,
        f.filename,
        f.originalName,
        fullPath,
        size,
        mime,
        hash,
        f.classification,
        defaultRoles,
        '[]',
        f.uploadedById,
        f.uploadedByName,
        now
      );

      logAuditEvent({
        eventType: 'FILE_SEED',
        severity: 'INFO',
        userId: f.uploadedById,
        username: f.uploadedByName,
        role: f.classification === 'CONFIDENTIAL' ? 'MANAGER' : 'STAFF',
        action: 'SEED_FILE',
        resource: f.filename,
        details: `Initial ${f.classification} document populated into vault storage.`
      });
    }
  }
}

const RETENTION_DAYS = 30;

/**
 * Automatically purges deleted vault files that exceeded the 30-day recovery window
 */
function purgeExpiredDeletedFiles() {
  const nowIso = new Date().toISOString();
  const expiredFiles = db.prepare(`
    SELECT * FROM deleted_vault_files
    WHERE expires_at <= ?
  `).all(nowIso);

  const purgedNames = [];
  for (const item of expiredFiles) {
    if (item.trash_path && fs.existsSync(item.trash_path)) {
      try {
        fs.unlinkSync(item.trash_path);
      } catch (_) {}
    }

    db.prepare('DELETE FROM deleted_vault_files WHERE id = ?').run(item.id);
    purgedNames.push(item.original_name);

    logAuditEvent({
      eventType: 'FILE_AUTO_PURGED',
      severity: 'WARNING',
      username: 'SYSTEM',
      role: 'SYSTEM',
      action: 'AUTO_PURGE_EXPIRED_FILE',
      resource: item.original_name,
      details: `Deleted file '${item.original_name}' (${item.classification}) automatically purged after exceeding the ${RETENTION_DAYS}-day recovery period.`
    });
  }

  return {
    purgedCount: purgedNames.length,
    purgedFiles: purgedNames
  };
}

// Seed on module load & clean any expired recovery items
seedInitialData();
purgeExpiredDeletedFiles();

module.exports = {
  db,
  logAuditEvent,
  verifyAuditChain,
  purgeExpiredDeletedFiles,
  RETENTION_DAYS
};

