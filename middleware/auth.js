const jwt = require('jsonwebtoken');
const { db, logAuditEvent } = require('../database');

const JWT_SECRET = process.env.JWT_SECRET || 'gatekeeper_super_secure_jwt_secret_key_2026';

function authenticate(req, res, next) {
  let token = null;

  // Header extraction
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) {
    token = authHeader.substring(7).trim();
  } else if (req.query && req.query.token) {
    // For direct preview/download links
    token = req.query.token;
  }

  const clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
  const userAgent = req.headers['user-agent'] || 'Unknown Agent';

  if (!token) {
    logAuditEvent({
      eventType: 'AUTH_UNAUTHORIZED_ACCESS',
      severity: 'WARNING',
      ipAddress: clientIp,
      userAgent: userAgent,
      action: 'ACCESS_ATTEMPT',
      resource: req.originalUrl,
      details: 'Missing authentication bearer token (401 Unauthorized).'
    });

    return res.status(401).json({
      success: false,
      error: 'Authentication required. No token provided.',
      code: 'AUTH_REQUIRED'
    });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Validate active session in database (Offline persistence & force logout support)
    const session = db.prepare(`
      SELECT s.*, u.name, u.email, u.role, u.department, u.status as user_status
      FROM sessions s
      JOIN users u ON s.user_id = u.id
      WHERE s.token = ?
    `).get(token);

    if (!session) {
      logAuditEvent({
        eventType: 'AUTH_INVALID_SESSION',
        severity: 'WARNING',
        ipAddress: clientIp,
        userAgent: userAgent,
        action: 'VERIFY_TOKEN',
        resource: req.originalUrl,
        details: 'Token valid but session not found in active database registry.'
      });

      return res.status(401).json({
        success: false,
        error: 'Session not found. Please log in again.',
        code: 'SESSION_NOT_FOUND'
      });
    }

    if (session.status === 'TERMINATED') {
      logAuditEvent({
        eventType: 'AUTH_TERMINATED_SESSION_ATTEMPT',
        severity: 'WARNING',
        userId: session.user_id,
        username: session.name,
        role: session.role,
        ipAddress: clientIp,
        userAgent: userAgent,
        action: 'ACCESS_BLOCKED',
        resource: req.originalUrl,
        details: 'User attempted to use a session revoked or terminated by Administrator.'
      });

      return res.status(401).json({
        success: false,
        error: 'Your session has been terminated by an Administrator.',
        code: 'SESSION_TERMINATED'
      });
    }

    if (session.user_status === 'SUSPENDED') {
      return res.status(403).json({
        success: false,
        error: 'Your account has been suspended by an Administrator.',
        code: 'ACCOUNT_SUSPENDED'
      });
    }

    // Check expiration
    const now = new Date();
    if (new Date(session.expires_at) < now) {
      db.prepare("UPDATE sessions SET status = 'TERMINATED' WHERE id = ?").run(session.id);
      return res.status(401).json({
        success: false,
        error: 'Your session has expired. Please log in again.',
        code: 'SESSION_EXPIRED'
      });
    }

    // Refresh last active timestamp
    db.prepare('UPDATE sessions SET last_active_at = ? WHERE id = ?').run(now.toISOString(), session.id);

    req.user = {
      id: session.user_id,
      name: session.name,
      email: session.email,
      role: session.role,
      department: session.department
    };

    req.session = {
      id: session.id,
      token: session.token,
      createdAt: session.created_at,
      lastActiveAt: session.last_active_at
    };

    next();
  } catch (err) {
    logAuditEvent({
      eventType: 'AUTH_TOKEN_VERIFICATION_FAILURE',
      severity: 'WARNING',
      ipAddress: clientIp,
      userAgent: userAgent,
      action: 'JWT_VERIFY',
      resource: req.originalUrl,
      details: `JWT Verification error: ${err.message}`
    });

    return res.status(401).json({
      success: false,
      error: 'Invalid or expired authentication token.',
      code: 'INVALID_TOKEN'
    });
  }
}

module.exports = {
  authenticate,
  JWT_SECRET
};

