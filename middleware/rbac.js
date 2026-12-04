const { logAuditEvent } = require('../database');

/**
 * Enforces role-based permissions strictly on the server-side.
 * @param  {...string} allowedRoles Roles permitted to access the endpoint (e.g. 'ADMIN', 'MANAGER')
 */
function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        error: 'Authentication required prior to permission evaluation.',
        code: 'UNAUTHENTICATED'
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      const clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
      const userAgent = req.headers['user-agent'] || 'Unknown Agent';

      // Security Incident Logging: Privilege escalation attempt detected
      logAuditEvent({
        eventType: 'ACCESS_CONTROL_VIOLATION',
        severity: 'DANGER',
        userId: req.user.id,
        username: req.user.name,
        role: req.user.role,
        ipAddress: clientIp,
        userAgent: userAgent,
        action: 'PRIVILEGE_ESCALATION_BLOCKED',
        resource: req.originalUrl,
        details: `Access Denied (403 Forbidden). User role '${req.user.role}' attempted unauthorized access to endpoint requiring: [${allowedRoles.join(', ')}].`
      });

      return res.status(403).json({
        success: false,
        error: `Access Denied: Insufficient privileges. Required role: ${allowedRoles.join(' or ')}. Your role: ${req.user.role}`,
        code: 'FORBIDDEN_PRIVILEGE_ESCALATION',
        currentRole: req.user.role,
        requiredRoles: allowedRoles
      });
    }

    next();
  };
}

module.exports = {
  requireRole,
  requireAdmin: requireRole('ADMIN'),
  requireManagerOrAdmin: requireRole('ADMIN', 'MANAGER')
};

