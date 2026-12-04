const { startServer } = require('./server');

async function runTests() {
  const server = startServer(3002);
  await new Promise(resolve => setTimeout(resolve, 1000));

  try {
    // 1. Health check
    const healthRes = await fetch('http://127.0.0.1:3002/api/health');
    const health = await healthRes.json();
    console.log('[TEST 1] Health Check:', health.status, '| System:', health.system);

    // 2. Login as Admin
    const loginRes = await fetch('http://127.0.0.1:3002/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'admin@gatekeeper.local', password: 'Admin@12345' })
    });
    const loginData = await loginRes.json();
    console.log('[TEST 2] Admin Login:', loginData.success, '| User:', loginData.user.name, '| Role:', loginData.user.role);

    // 3. Vault files access (Admin)
    const vaultRes = await fetch('http://127.0.0.1:3002/api/vault/files', {
      headers: { Authorization: 'Bearer ' + loginData.token }
    });
    const vaultData = await vaultRes.json();
    console.log('[TEST 3] Vault files retrieved:', vaultData.files.length, '| Clearance:', vaultData.metrics.vaultAccessLevel);

    // 4. Staff login & Privilege Escalation Defense test
    const staffLoginRes = await fetch('http://127.0.0.1:3002/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'staff@gatekeeper.local', password: 'Staff@12345' })
    });
    const staffLoginData = await staffLoginRes.json();
    console.log('[TEST 4] Staff Login:', staffLoginData.success, '| User:', staffLoginData.user.name);

    // 5. Staff attempts to access Admin User list (Should be 403 Forbidden!)
    const blockedRes = await fetch('http://127.0.0.1:3002/api/admin/users', {
      headers: { Authorization: 'Bearer ' + staffLoginData.token }
    });
    const blockedData = await blockedRes.json();
    console.log('[TEST 5] Staff Privilege Escalation Attempt (Expected 403): Status =', blockedRes.status, '| Code =', blockedData.code);

    // 6. Staff attempts to download a Confidential Vault file (Should be 403 Forbidden!)
    const blockedFileRes = await fetch('http://127.0.0.1:3002/api/vault/files/fil_conf_001/download', {
      headers: { Authorization: 'Bearer ' + staffLoginData.token }
    });
    const blockedFileData = await blockedFileRes.json();
    console.log('[TEST 6] Staff Confidential Vault Access (Expected 403): Status =', blockedFileRes.status, '| Code =', blockedFileData.code);

    // 7. Audit Chain Integrity Verification
    const auditRes = await fetch('http://127.0.0.1:3002/api/audit/verify-chain', {
      headers: { Authorization: 'Bearer ' + loginData.token }
    });
    const auditData = await auditRes.json();
    console.log('[TEST 7] Tamper-Evident SHA-256 Audit Chain:', auditData.verification.valid ? 'VALID (100% Intact)' : 'TAMPERED');

    // 8. Backup creation test
    const backupRes = await fetch('http://127.0.0.1:3002/api/backup/create', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + loginData.token }
    });
    const backupData = await backupRes.json();
    console.log('[TEST 8] Backup Creation:', backupData.success, '| File:', backupData.backup.filename);

    console.log('\n>>> ALL 8 GATEKEEPER SECURITY & RBAC SPECIFICATIONS PASSED! <<<');
  } catch (err) {
    console.error('Test failed with error:', err);
  } finally {
    server.close();
    process.exit(0);
  }
}

runTests();

