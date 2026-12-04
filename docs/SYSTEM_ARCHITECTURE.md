# System Architecture, Languages & Pipelines

Documentation of the programming languages, technologies, and end-to-end security/data pipelines powering the **Role-Based Gatekeeper Identity & Access Control Portal**.

---

## 1. Programming Languages & Technology Stack

| Layer | Language / Technology | Purpose in the System | Key Files |
| :--- | :--- | :--- | :--- |
| **Frontend Structure** | **HTML5** | Single Page Application (SPA) layout, dashboards, tables, and interactive modals | `public/index.html` |
| **Frontend Styling** | **CSS3** | Responsive Obsidian & Gold cyber-security UI theme, badges, filters, and modal styling | `public/css/style.css` |
| **Frontend Logic** | **JavaScript (Vanilla ES6+)** | REST API client, live search/filter/sort, RBAC UI rendering, and session state management | `public/js/api.js`, `public/js/app.js` |
| **Backend Server** | **JavaScript (Node.js v22 + Express.js)** | HTTP server, REST API endpoints, security headers, middleware enforcement, and LAN intranet hosting | `server.js`, `routes/*.js`, `middleware/*.js` |
| **Database** | **SQL (SQLite via Node `node:sqlite`)** | 100% offline relational database in WAL mode storing `users`, `sessions`, `vault_files`, `deleted_vault_files`, `audit_logs`, and `system_settings` | `database.js` |
| **Data & Config Format** | **JSON** | REST request/response payloads, package manifest, and offline database recovery snapshots | `package.json`, `storage/backups/*.json` |

### Core Security & Runtime Libraries
- **`express`** – Web application server, static hosting, and modular API routing.
- **`bcryptjs`** – Salted password hashing and credential verification.
- **`jsonwebtoken`** – Signed JWT bearer tokens for multi-tier authentication.
- **`multer`** – Controlled multipart file upload handling with executable extension blocking and size limits (25 MB).
- **`cors`** – Cross-origin request handling across intranet endpoints.
- **`node:crypto`** – Built-in SHA-256 cryptographic hashing for file checksums and the tamper-evident audit log chain.
- **`node:sqlite`** – Built-in synchronous SQLite engine with Write-Ahead Logging (WAL) for zero-cloud offline persistence.

---

## 2. System Pipelines

### A. Authentication & Session Pipeline
Handles credential verification, brute-force defense, JWT issuance, and database-backed active session tracking (`routes/authRoutes.js`, `middleware/auth.js`).

```mermaid
flowchart LR
    A["User Login Request"] --> B["Brute-Force Rate Limit Check"]
    B --> C["User Lookup in SQLite"]
    C --> D["bcryptjs Password Verification"]
    D --> E["Sign JWT + Save ACTIVE Session"]
    E --> F["Write SHA-256 Audit Log"]
    F --> G["Return Bearer Token to Browser"]
```

- Every authenticated API request passes through `authenticate()` (`middleware/auth.js`), which verifies the JWT signature **and** checks that the session row in SQLite is still `ACTIVE` and unexpired.
- When an Administrator clicks **Force Log Out**, the session row is immediately updated in SQLite, invalidating the user's token on their very next request (`401 Unauthorized`) and logging `ADMIN_SESSION_LOGOUT` / `FORCE_LOGOUT_SESSION`.

---

### B. Request & RBAC Security Pipeline
Enforces strict 3-tier access boundaries (**ADMIN**, **MANAGER**, **STAFF**) at the API layer (`server.js`, `middleware/auth.js`, `middleware/rbac.js`).

```mermaid
flowchart TD
    A["Incoming HTTP Request"] --> B["Security Headers (X-Frame-Options, nosniff, XSS)"]
    B --> C["authenticate() Middleware"]
    C -- "Missing / Invalid / Logged-Out Token" --> D["401 Unauthorized + Audit Log"]
    C -- "Valid Active Session" --> E["requireRole() / File Clearance Check"]
    E -- "Insufficient Role or Clearance" --> F["403 Forbidden + ACCESS_CONTROL_VIOLATION Log"]
    E -- "Authorized" --> G["Execute Route Handler & Return JSON / Stream"]
```

---

### C. Confidential Vault & Physical Storage Isolation Pipeline
Manages file uploads, granular access editing, previews, and downloads (`routes/vaultRoutes.js`).

```mermaid
flowchart LR
    A["Upload Document"] --> B["Extension Filter (Block .exe, .bat, .sh)"]
    B --> C["Role Clearance Check"]
    C --> D["Compute SHA-256 Checksum"]
    D --> E{"Classification Scope"}
    E -- "CONFIDENTIAL" --> F["storage/vault/confidential/"]
    E -- "PUBLIC" --> G["storage/vault/public/"]
    F --> H["Insert Metadata + Allowed Roles in SQLite"]
    G --> H
    H --> I["Record Audit Log"]
```

- **Granular Access Control (`PUT /api/vault/files/:id/access`):** Administrators and Managers can update role access (`ADMIN`, `MANAGER`, `STAFF`) and assign optional individual user overrides (`allowed_users`).
- **Automatic Physical Directory Sync:** Toggling `STAFF` access automatically moves the physical file between `storage/vault/confidential/` and `storage/vault/public/` and updates `file_path` in SQLite.
- **Vault Search, Filter & Sort:** Client-side live search (filename, uploader, role, checksum), access-scope filtering, and sorting by Date, Alphabetical (A–Z / Z–A), and File Size.

---

### D. 30-Day Soft Delete & Auto-Purge Recovery Pipeline
Protects against accidental file deletion while enforcing automatic retention cleanup (`routes/vaultRoutes.js`, `routes/backupRoutes.js`, `database.js`, `server.js`).

```mermaid
flowchart TD
    A["Delete File in Vault"] --> B["Move File to storage/backups/trash/"]
    B --> C["Insert into deleted_vault_files (expires_at = +30 days)"]
    C --> D["Listed in Backup & Recovery (30-Day Retention)"]
    D --> E["Admin: Restore"]
    D --> F["Admin: Delete Permanently"]
    D --> G["Auto-Purge (> 30 Days: Startup, Hourly, On-View)"]
    E --> H["Move Back to Original Vault Folder + Restore Permissions"]
    F --> I["Erase File from Disk + Delete DB Record + Audit Log"]
    G --> J["Erase Expired File + Log FILE_AUTO_PURGED"]
```

---

### E. Tamper-Evident Security Audit Log Pipeline
Ensures every login, 401 failure, 403 escalation block, file action, and admin operation is cryptographically linked (`database.js`, `routes/auditRoutes.js`).

```mermaid
flowchart LR
    A["Security Event Triggered"] --> B["Read Previous Record Hash"]
    B --> C["Compute SHA-256(prev_hash | fields)"]
    C --> D["Append Row to audit_logs"]
    D --> E["Verify Hash Chain Integrity (Replay from Genesis)"]
```

- **Integrity Verification (`GET /api/audit/verify-chain`):** Recomputes every SHA-256 hash sequentially starting from the genesis seed (`GENESIS_GATEKEEPER_SECURITY_HASH_2026`) to prove zero records were altered or deleted.
- **Audit Export:** Supports full export to **CSV** and **JSON** formats.

---

### F. Database Backup & Disaster Recovery Pipeline
Provides offline snapshotting and safe transactional restoration (`routes/backupRoutes.js`).

```mermaid
flowchart LR
    A["Create Instant Backup"] --> B["Export SQLite Tables (users, vault_files, audit_logs, settings)"]
    B --> C["Write JSON Archive to storage/backups/"]
    C --> D["Download Offline Copy"]
    C --> E["Restore Inside SQLite Transaction (Auto-Rollback on Error)"]
    C --> F["Delete Archive Permanently"]
```
