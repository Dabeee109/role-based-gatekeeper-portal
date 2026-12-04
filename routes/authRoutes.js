const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('node:crypto');
const { db, logAuditEvent } = require('../database');
const { authenticate, JWT_SECRET } = require('../middleware/auth');
const { requireAdmin } = require('../middleware/rbac');

// Rate limiting & failed attempts tracker in memory
const failedAttemptsMap = new Map();

/**
 * POST /api/auth/login
 * Authenticates user, generates session token, logs audit event
 */
router.post('/login', (req, res) => {
  const { email, password } = req.body;
  const clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
  const userAgent = req.headers['user-agent'] || 'Unknown Agent';

  if (!email || !password) {
    return res.status(400).json({
      success: false,
      error: 'Email and password are required.'
    });
  }

  // Check recent failed attempts (Brute Force Defense)
  const ipAttempts = failedAttemptsMap.get(clientIp) || { count: 0, lastAttempt: Date.now() };
  if (ipAttempts.count >= 5 && Date.now() - ipAttempts.lastAttempt < 30000) {
    logAuditEvent({
      eventType: 'AUTH_RATE_LIMIT_TRIGGERED',
      severity: 'DANGER',
      ipAddress: clientIp,
      userAgent: userAgent,
      action: 'LOGIN_BLOCKED',
      resource: '/api/auth/login',
      details: `Client exceeded maximum login attempts (${ipAttempts.count} fails). Temporarily throttled.`
    });

    return res.status(429).json({
      success: false,
      error: 'Too many failed login attempts. Please wait 30 seconds before retrying.',
      code: 'RATE_LIMITED'
    });
  }

  const user = db.prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)').get(email.trim());

  if (!user) {
    ipAttempts.count += 1;
    ipAttempts.lastAttempt = Date.now();
    failedAttemptsMap.set(clientIp, ipAttempts);

    logAuditEvent({
      eventType: 'AUTH_LOGIN_FAILURE',
      severity: 'WARNING',
      ipAddress: clientIp,
      userAgent: userAgent,
      action: 'AUTHENTICATE',
      resource: '/api/auth/login',
      details: `Failed login attempt for non-existent account: '${email}'.`
    });

    return res.status(401).json({
      success: false,
      error: 'Invalid email or password credentials.',
      code: 'INVALID_CREDENTIALS'
    });
  }

  if (user.status === 'SUSPENDED') {
    logAuditEvent({
      eventType: 'AUTH_SUSPENDED_LOGIN_ATTEMPT',
      severity: 'WARNING',
      userId: user.id,
      username: user.name,
      role: user.role,
      ipAddress: clientIp,
      userAgent: userAgent,
      action: 'AUTHENTICATE',
      resource: '/api/auth/login',
      details: `Suspended user '${user.email}' attempted to log in.`
    });

    return res.status(403).json({
      success: false,
      error: 'Your account has been suspended by an Administrator. Contact IT Security.',
      code: 'ACCOUNT_SUSPENDED'
    });
  }

  const isPasswordValid = bcrypt.compareSync(password, user.password_hash);
  if (!isPasswordValid) {
    ipAttempts.count += 1;
    ipAttempts.lastAttempt = Date.now();
    failedAttemptsMap.set(clientIp, ipAttempts);

    logAuditEvent({
      eventType: 'AUTH_LOGIN_FAILURE',
      severity: 'WARNING',
      userId: user.id,
      username: user.name,
      role: user.role,
      ipAddress: clientIp,
      userAgent: userAgent,
      action: 'AUTHENTICATE',
      resource: '/api/auth/login',
      details: `Password verification failed for user: '${user.email}'. (401 Unauthorized)`
    });

    return res.status(401).json({
      success: false,
      error: 'Invalid email or password credentials.',
      code: 'INVALID_CREDENTIALS'
    });
  }

  // Reset failed attempts on success
  failedAttemptsMap.delete(clientIp);

  // Generate Session Token and JWT
  const sessionId = 'ses_' + crypto.randomBytes(12).toString('hex');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 24 * 60 * 60 * 1000); // 24 hours

  const token = jwt.sign(
    {
      sub: user.id,
      sessionId,
      role: user.role,
      email: user.email
    },
    JWT_SECRET,
    { expiresIn: '24h' }
  );

  // Persist session to local SQLite database
  db.prepare(`
    INSERT INTO sessions (id, user_id, token, ip_address, user_agent, status, created_at, last_active_at, expires_at)
    VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?)
  `).run(
    sessionId,
    user.id,
    token,
    clientIp,
    userAgent,
    now.toISOString(),
    now.toISOString(),
    expiresAt.toISOString()
  );

  // Update user's last login
  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now.toISOString(), user.id);

  // Audit log entry
  logAuditEvent({
    eventType: 'AUTH_LOGIN_SUCCESS',
    severity: 'SUCCESS',
    userId: user.id,
    username: user.name,
    role: user.role,
    ipAddress: clientIp,
    userAgent: userAgent,
    action: 'AUTHENTICATE',
    resource: '/api/auth/login',
    details: `User successfully authenticated as [${user.role}]. Multi-tier session initialized.`
  });

  return res.json({
    success: true,
    message: 'Authentication successful',
    token,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      department: user.department,
      lastLoginAt: user.last_login_at
    },
    session: {
      id: sessionId,
      expiresAt: expiresAt.toISOString()
    }
  });
});

/**
 * POST /api/auth/logout
 * Terminates user session
 */
router.post('/logout', authenticate, (req, res) => {
  const clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
  const userAgent = req.headers['user-agent'] || 'Unknown Agent';

  db.prepare("UPDATE sessions SET status = 'TERMINATED' WHERE token = ?").run(req.session.token);

  logAuditEvent({
    eventType: 'AUTH_LOGOUT',
    severity: 'INFO',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    ipAddress: clientIp,
    userAgent: userAgent,
    action: 'TERMINATE_SESSION',
    resource: '/api/auth/logout',
    details: 'User voluntarily logged out. Session marked TERMINATED.'
  });

  res.json({
    success: true,
    message: 'Successfully logged out.'
  });
});

/**
 * GET /api/auth/me
 * Retrieves current authenticated user context and role boundaries
 */
router.get('/me', authenticate, (req, res) => {
  const user = db.prepare('SELECT id, name, email, role, department, status, created_at, last_login_at FROM users WHERE id = ?').get(req.user.id);

  // Calculate permissions map based on role
  const permissions = {
    canAccessAdminDashboard: req.user.role === 'ADMIN',
    canManageUsers: req.user.role === 'ADMIN',
    canTerminateSessions: req.user.role === 'ADMIN',
    canRestoreBackups: req.user.role === 'ADMIN',
    canAccessConfidentialVault: ['ADMIN', 'MANAGER'].includes(req.user.role),
    canUploadConfidentialFiles: ['ADMIN', 'MANAGER'].includes(req.user.role),
    canDeleteConfidentialFiles: ['ADMIN', 'MANAGER'].includes(req.user.role),
    canViewAllAuditLogs: ['ADMIN', 'MANAGER'].includes(req.user.role),
    canVerifyAuditChain: req.user.role === 'ADMIN',
    canAccessStaffDocs: true
  };

  res.json({
    success: true,
    user,
    session: req.session,
    permissions
  });
});

/**
 * GET /api/auth/sessions
 * Administrator view: multi-tier active sessions inspector
 */
router.get('/sessions', authenticate, requireAdmin, (req, res) => {
  const sessions = db.prepare(`
    SELECT s.id, s.user_id, s.ip_address, s.user_agent, s.status,
           s.created_at, s.last_active_at, s.expires_at,
           u.name as user_name, u.email as user_email, u.role as user_role, u.department as user_dept
    FROM sessions s
    JOIN users u ON s.user_id = u.id
    ORDER BY s.last_active_at DESC
  `).all();

  res.json({
    success: true,
    sessions
  });
});

/**
 * POST /api/auth/sessions/:sessionId/terminate
 * Administrator action: force logout / revoke a specific active session
 */
router.post('/sessions/:sessionId/terminate', authenticate, requireAdmin, (req, res) => {
  const { sessionId } = req.params;
  const targetSession = db.prepare(`
    SELECT s.*, u.name, u.email, u.role
    FROM sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.id = ?
  `).get(sessionId);

  if (!targetSession) {
    return res.status(404).json({
      success: false,
      error: 'Session not found.'
    });
  }

  db.prepare("UPDATE sessions SET status = 'TERMINATED' WHERE id = ?").run(sessionId);

  logAuditEvent({
    eventType: 'ADMIN_SESSION_LOGOUT',
    severity: 'WARNING',
    userId: req.user.id,
    username: req.user.name,
    role: req.user.role,
    action: 'FORCE_LOGOUT_SESSION',
    resource: sessionId,
    details: `Admin force-logged out session ${sessionId} for user ${targetSession.name} (${targetSession.email}).`
  });

  res.json({
    success: true,
    message: `Session ${sessionId} has been force-logged out.`
  });
});

module.exports = router;

