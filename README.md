# Role-Based Gatekeeper Identity & Access Control Portal

An enterprise-grade, lightweight, web-based identity management and access control portal designed for internal intranet use. Built directly from the architecture and technical requirements outlined in the presentation.

---

## 👥 Project Team & Leadership (Slide 1)
* **Project Leader:** Francis Dave T. Fernandez
* **Members:**
  * Jeremiah N. Lumague
  * Stephen Pius T. Ramboyong
  * Jayson P. Garcia

---

## 🎯 Problems Addressed & Core Solution (Slides 2 & 3)

| Presentation Problem | Implemented Technical Solution |
| :--- | :--- |
| **1. Uncontrolled Role Access** | Strict 3-tier Role-Based Access Control (**Admin**, **Manager**, **Staff**) verified on both client UI and server API layers. |
| **2. Privilege Escalation Risk** | Route-level RBAC middleware intercepts and terminates horizontal & vertical escalation attempts with HTTP 403 Forbidden. |
| **3. Sensitive File Exposure** | Physical directory isolation for **Confidential Manager Vault** (`storage/vault/confidential/`); blocked for Staff. |
| **4. Lack of Auditability** | Tamper-evident cryptographic **SHA-256 chain** logging all 401s, 403s, logins, file operations, and administrative actions. |

---

## 🚀 Key Features Built (Slides 4 & 5)

1. **Multi-Tier Authentication & Active Session Tracking**:
   * Secure credential hashing with `bcryptjs`.
   * Signed JWT tokens mapped to active SQLite session records.
   * Real-time session monitoring with remote **Force Terminate** (instant session invalidation).
2. **Confidential Manager Vault**:
   * Physical filesystem quarantine for confidential vs. general staff documents.
   * Upload, preview, authenticated download, and deletion restricted exclusively to Managers and Administrators.
   * SHA-256 checksum generation for file integrity verification.
3. **Administrator Governance Dashboard**:
   * Oversee user accounts, assign roles, toggle account status (`ACTIVE` / `SUSPENDED`).
   * Live security incident counters tracking failed logins (401) and privilege escalation attempts (403).
4. **Offline Data Persistence (No Cloud Dependency)**:
   * Local SQLite database engine with Write-Ahead Logging (WAL) mode.
   * 100% self-contained and operational inside an air-gapped intranet environment.
5. **Tamper-Evident Security Audit Stream**:
   * Continuous cryptographic hash linking (`record_hash = SHA256(prev_hash + data)`).
   * One-click hash chain integrity validator to detect record tampering.
   * Export audit log to CSV or JSON formats.

---

## 🛠️ System Administration Applications (Slides 6 & 7)

* **Server Provisioning:** Live runtime metrics (Node.js version, platform, process uptime, memory usage).
* **Network & Intranet Configuration:** Discovers LAN IPv4 addresses (e.g. `http://192.168.x.x:3000`) for seamless intranet connectivity.
* **Storage Management:** Directory breakdown, path reporting, and file size tracking for confidential vaults, public documents, databases, and backup folders.
* **Backup & Recovery:** One-click offline backup generator (JSON archive with checksums) and complete state restoration engine.

---

## 🔑 Pre-Configured Demo Accounts

For immediate evaluation, the portal includes pre-seeded accounts corresponding to the project team:

| Role | Account Name | Enterprise Email | Password | Access Boundaries |
| :--- | :--- | :--- | :--- | :--- |
| **ADMIN** | Francis Dave T. Fernandez | `admin@gatekeeper.local` | `Admin@12345` | Full Governance, User Mgmt, System Provisioning, Backups, All Vault Files |
| **MANAGER** | Jeremiah N. Lumague | `manager@gatekeeper.local` | `Manager@12345` | Confidential Vault Upload/Download/Delete, Department Audit Logs |
| **STAFF** | Stephen Pius T. Ramboyong | `staff@gatekeeper.local` | `Staff@12345` | Public Staff Documents only; 403 Forbidden on Confidential Vault |
| **STAFF (Auditor)**| Jayson P. Garcia | `auditor@gatekeeper.local` | `Auditor@12345` | Quality Assurance & Staff Scope |

*(Note: The login screen also features 1-click demo buttons for testing all 3 tiers instantly).*

* **System Administration & Architecture Docs:** See [docs/SYSTEM_ARCHITECTURE.md](docs/SYSTEM_ARCHITECTURE.md) for the complete breakdown of programming languages, libraries, and Mermaid pipeline diagrams.

---

## 💻 Running the Portal

### 1. Start the Server
```bash
npm start
```
By default, the portal will launch on **port 3000**:
* **Local browser:** `http://localhost:3000`
* **Intranet access:** `http://<your-lan-ip>:3000`

### 2. Run Automated Security Test Suite
Verify that all 8 security, RBAC, and cryptographic chain requirements are satisfied:
```bash
npm test
```

---

## 📂 Project Directory Structure

```
Another/
├── docs/
│   └── SYSTEM_ARCHITECTURE.md # Complete language stack & system pipeline documentation
├── server.js               # Express application with security headers, intranet discovery & SPA routing
├── database.js             # SQLite schema, tables, seed data, and SHA-256 tamper-evident hash chain
├── test_suite.js           # Automated end-to-end RBAC and security test suite
├── package.json
├── middleware/
│   ├── auth.js             # JWT bearer verification & active SQLite session validation
│   └── rbac.js             # Strict role guard middleware (requireRole, requireAdmin)
├── routes/
│   ├── authRoutes.js       # Login, logout, me, active sessions, force termination
│   ├── vaultRoutes.js      # File upload, download, preview, delete (RBAC enforced)
│   ├── adminRoutes.js      # User governance, provisioning telemetry, storage analysis
│   ├── auditRoutes.js      # Audit log stream, hash chain verification, CSV/JSON export
│   └── backupRoutes.js     # Instant snapshot creation, listing, and restoration
├── storage/
│   ├── db/                 # gatekeeper.db (SQLite database)
│   ├── vault/
│   │   ├── confidential/   # Physical quarantine directory for Manager/Admin files
│   │   └── public/         # General documents directory for Staff
│   └── backups/            # Local timestamped disaster recovery snapshots
└── public/                 # Responsive obsidian & gold cyber-security UI
    ├── index.html          # Single Page Application
    ├── css/
    │   └── style.css       # Design system, glassmorphism, responsive grids
    └── js/
        ├── api.js          # REST client with automatic 401/403 interceptors
        └── app.js          # Reactive controller for tabs, modals, and charts
```

