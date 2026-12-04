const express = require('express');
const path = require('node:path');
const os = require('node:os');
const cors = require('cors');
const { db, logAuditEvent, purgeExpiredDeletedFiles } = require('./database');

const authRoutes = require('./routes/authRoutes');
const vaultRoutes = require('./routes/vaultRoutes');
const adminRoutes = require('./routes/adminRoutes');
const auditRoutes = require('./routes/auditRoutes');
const backupRoutes = require('./routes/backupRoutes');

const app = express();
const PORT = process.env.PORT || 3000;

// Security Middleware & Headers
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Serve frontend static files
app.use(express.static(path.join(__dirname, 'public')));

// API Routes
app.use('/api/auth', authRoutes);
app.use('/api/vault', vaultRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/audit', auditRoutes);
app.use('/api/backup', backupRoutes);

// Public system status endpoint
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ONLINE',
    system: 'Role-Based Gatekeeper Identity & Access Control Portal',
    team: {
      leader: 'Francis Dave T. Fernandez',
      members: ['Jeremiah N. Lumague', 'Stephen Pius T. Ramboyong', 'Jayson P. Garcia']
    },
    timestamp: new Date().toISOString()
  });
});

// Single Page Application Fallback
app.use((req, res, next) => {
  if (req.method !== 'GET') return next();
  if (req.path.startsWith('/api')) {
    return res.status(404).json({ success: false, error: 'Endpoint not found.' });
  }
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Global error handler
app.use((err, req, res, next) => {
  console.error('[System Error]', err);
  res.status(err.status || 500).json({
    success: false,
    error: err.message || 'Internal Server Error'
  });
});

function startServer(port = PORT) {
  return app.listen(port, () => {
    const interfaces = os.networkInterfaces();
    const lanAddresses = [];

    for (const name of Object.keys(interfaces)) {
      for (const net of interfaces[name]) {
        if (net.family === 'IPv4' && !net.internal) {
          lanAddresses.push(net.address);
        }
      }
    }

    console.log('========================================================================');
    console.log(' ROLE-BASED GATEKEEPER IDENTITY & ACCESS CONTROL PORTAL');
    console.log(' Project Leader: Francis Dave T. Fernandez');
    console.log(' Members: Jeremiah N. Lumague, Stephen Pius T. Ramboyong, Jayson P. Garcia');
    console.log('========================================================================');
    console.log(`[*] Local Access:    http://localhost:${port}`);
    lanAddresses.forEach(ip => {
      console.log(`[*] Intranet Access: http://${ip}:${port}`);
    });
    console.log('========================================================================');
    console.log('[+] Security RBAC Enforcement: ACTIVE');
    console.log('[+] Tamper-Evident SHA-256 Audit Chain: ACTIVE');
    console.log('[+] Offline SQLite Persistence: ACTIVE');
    console.log('========================================================================');

    logAuditEvent({
      eventType: 'SERVER_BOOTSTRAP',
      severity: 'SUCCESS',
      username: 'SYSTEM',
      role: 'SYSTEM',
      action: 'SERVER_STARTUP',
      resource: `Port ${port}`,
      details: `Gatekeeper portal successfully provisioned on port ${port} across intranet.`
    });

    // Run 30-day recovery auto-purge on startup and every hour
    purgeExpiredDeletedFiles();
    const purgeTimer = setInterval(() => {
      try {
        purgeExpiredDeletedFiles();
      } catch (err) {
        console.error('[Recovery Purge Error]', err.message);
      }
    }, 60 * 60 * 1000);
    if (typeof purgeTimer.unref === 'function') {
      purgeTimer.unref();
    }
  });
}

if (require.main === module) {
  startServer(PORT);
}

module.exports = { app, startServer };
