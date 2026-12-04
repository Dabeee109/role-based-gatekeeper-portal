/**
 * Role-Based Gatekeeper Application Controller
 */
window.app = {
  currentUser: null,
  currentSession: null,
  currentPermissions: null,
  activeTab: 'tab-overview',
  vaultFilter: 'ALL',
  vaultRoleFilter: 'ALL',
  vaultSearchQuery: '',
  vaultSortBy: 'date_desc',
  currentVaultFiles: [],

  async init() {
    const token = api.getToken();
    if (!token) {
      this.showLogin();
      return;
    }

    try {
      const data = await api.getMe();
      this.currentUser = data.user;
      this.currentSession = data.session;
      this.currentPermissions = data.permissions;
      this.showPortal();
    } catch (err) {
      this.showLogin();
    }
  },

  showLogin() {
    document.getElementById('loginView').classList.remove('hidden');
    document.getElementById('portalView').classList.add('hidden');
  },

  showPortal() {
    document.getElementById('loginView').classList.add('hidden');
    document.getElementById('portalView').classList.remove('hidden');

    this.updateUserNav();
    this.applyRoleRestrictions();
    this.navigateTab(this.activeTab);
    this.refreshAllData();
  },

  // Fill credentials for demo evaluation
  fillCredentials(email, password) {
    document.getElementById('loginEmail').value = email;
    document.getElementById('loginPassword').value = password;
  },

  async handleLogin(event) {
    event.preventDefault();
    const email = document.getElementById('loginEmail').value;
    const password = document.getElementById('loginPassword').value;
    const alertBox = document.getElementById('loginAlert');
    const submitBtn = document.getElementById('loginSubmitBtn');

    alertBox.classList.add('hidden');
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<span>Verifying Credentials...</span>';

    try {
      const data = await api.login(email, password);
      this.currentUser = data.user;
      const meData = await api.getMe();
      this.currentSession = meData.session;
      this.currentPermissions = meData.permissions;
      this.showPortal();
      this.showToast(`Welcome, ${data.user.name}!`, 'success');
    } catch (err) {
      alertBox.textContent = err.error || 'Authentication failed. Please verify credentials.';
      alertBox.classList.remove('hidden');
    } finally {
      submitBtn.disabled = false;
      submitBtn.innerHTML = `
        <span>Authenticate & Open Session</span>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16">
          <path d="M5 12h14M12 5l7 7-7 7"/>
        </svg>
      `;
    }
  },

  async handleLogout() {
    try {
      await api.logout();
    } catch (_) {}
    this.currentUser = null;
    this.currentPermissions = null;
    this.showLogin();
    this.showToast('Session successfully terminated.', 'success');
  },

  updateUserNav() {
    if (!this.currentUser) return;

    const u = this.currentUser;
    document.getElementById('navUserName').textContent = u.name;
    document.getElementById('navUserRole').textContent = u.role;
    document.getElementById('navUserRole').className = `user-role-badge badge-${u.role.toLowerCase()}`;

    // Initials
    const initials = u.name.split(' ').map(n => n[0]).join('').substring(0, 2).toUpperCase();
    document.getElementById('navAvatar').textContent = initials;

    document.getElementById('navClearanceText').textContent = u.role;
    document.getElementById('navClearanceBadge').className = `security-level-badge ${u.role === 'ADMIN' ? 'badge-gold' : u.role === 'MANAGER' ? 'badge-purple' : 'badge-blue'}`;

    // Update banner on overview tab
    const banner = document.getElementById('roleClearanceBanner');
    const bTitle = document.getElementById('bannerRoleName');
    const bDesc = document.getElementById('bannerRoleDesc');
    const bTag = document.getElementById('bannerRoleTag');

    bTitle.textContent = u.role;
    banner.className = `role-banner banner-${u.role.toLowerCase()}`;

    if (u.role === 'ADMIN') {
      bDesc.textContent = 'You possess full supervisory rights across identity governance, server provisioning, session invalidation, and confidential vault isolation.';
      bTag.textContent = 'SUPER ADMIN CLEARANCE';
    } else if (u.role === 'MANAGER') {
      bDesc.textContent = 'You have elevated privilege access to upload, view, download, and delete confidential documents inside the Manager Vault.';
      bTag.textContent = 'MANAGER VAULT CLEARANCE';
    } else {
      bDesc.textContent = 'Standard Staff tier. Access is strictly scoped to Public Documents. Confidential vault features are restricted at the API layer.';
      bTag.textContent = 'STAFF BOUNDARY ACTIVE';
    }
  },

  applyRoleRestrictions() {
    const role = this.currentUser ? this.currentUser.role : 'STAFF';
    const isAdmin = role === 'ADMIN';

    // Toggle admin-only links in sidebar
    document.querySelectorAll('.nav-admin-only').forEach(el => {
      if (isAdmin) {
        el.classList.remove('hidden');
      } else {
        el.classList.add('hidden');
      }
    });

    // If currently on an admin-restricted tab and not admin, return to overview
    if (!isAdmin && ['tab-users', 'tab-sessions', 'tab-system', 'tab-backup'].includes(this.activeTab)) {
      this.navigateTab('tab-overview');
    }
  },

  toggleNavGroup(btnElement) {
    const group = btnElement && btnElement.closest('.nav-group');
    if (!group) return;
    const isCollapsed = group.classList.toggle('collapsed');
    btnElement.setAttribute('aria-expanded', String(!isCollapsed));
  },

  navigateTab(tabId) {
    this.activeTab = tabId;

    // Update nav links
    document.querySelectorAll('.nav-link').forEach(link => {
      if (link.getAttribute('data-tab') === tabId) {
        link.classList.add('active');
      } else {
        link.classList.remove('active');
      }
    });

    // Update viewport tab panels
    document.querySelectorAll('.content-tab').forEach(tab => {
      if (tab.id === tabId) {
        tab.classList.add('active');
      } else {
        tab.classList.remove('active');
      }
    });

    // Load data for specific tab
    switch (tabId) {
      case 'tab-overview':
        this.loadOverview();
        break;
      case 'tab-vault':
        this.loadVaultFiles();
        break;
      case 'tab-users':
        this.loadUsers();
        break;
      case 'tab-sessions':
        this.loadSessions();
        break;
      case 'tab-system':
        this.loadSystemStats();
        break;
      case 'tab-audit':
        this.loadAuditLogs();
        break;
      case 'tab-backup':
        this.loadBackups();
        break;
    }
  },

  async refreshAllData() {
    this.loadOverview();
    if (this.activeTab !== 'tab-overview') {
      this.navigateTab(this.activeTab);
    }
  },

  // -------------------------------------------------------------
  // TAB 1: OVERVIEW & TELEMETRY
  // -------------------------------------------------------------
  async loadOverview() {
    if (!this.currentUser) return;

    if (this.currentUser.role !== 'ADMIN') {
      try {
        const vaultData = await api.getFiles();
        document.getElementById('statUsersTotal').textContent = 'Restricted';
        document.getElementById('statUsersActive').textContent = 'Admin clearance required';
        document.getElementById('statSessionsActive').textContent = '1';
        document.getElementById('statVaultTotal').textContent = vaultData.files.length;
        document.getElementById('statVaultConfidential').textContent =
          this.currentUser.role === 'MANAGER'
            ? `${vaultData.metrics.totalConfidential} confidential accessible`
            : 'Confidential files isolated';
        document.getElementById('vaultFileCountBadge').textContent = vaultData.files.length;
        document.getElementById('statThreatsBlocked').textContent = 'Active';

        const incidentContainer = document.getElementById('dashboardIncidentsList');
        if (this.currentUser.role === 'MANAGER') {
          const auditData = await api.getAuditLogs({ limit: 6 });
          if (auditData.logs && auditData.logs.length > 0) {
            incidentContainer.innerHTML = auditData.logs.map(inc => {
              const badgeClass = inc.severity === 'DANGER' ? 'badge-danger' : inc.severity === 'WARNING' ? 'badge-gold' : 'badge-success';
              return `
                <div class="incident-item">
                  <span class="incident-badge ${badgeClass}">${inc.severity}</span>
                  <div class="incident-content">
                    <div class="incident-header">
                      <span class="incident-actor">${inc.username} [${inc.role}]</span>
                      <span>${new Date(inc.timestamp).toLocaleTimeString()}</span>
                    </div>
                    <div class="incident-details"><strong>${inc.action}</strong>: ${inc.details}</div>
                  </div>
                </div>
              `;
            }).join('');
          }
        } else {
          incidentContainer.innerHTML = '<div class="empty-state">Security audit telemetry is restricted to Manager and Administrator tiers.</div>';
        }
      } catch (err) {
        console.error('Error loading scoped overview:', err);
      }
      return;
    }

    try {
      const data = await api.getOverview();
      const stats = data.stats;

      document.getElementById('statUsersTotal').textContent = stats.users.total;
      document.getElementById('statUsersActive').textContent = `${stats.users.active} active • ${stats.users.suspended} suspended`;

      document.getElementById('statSessionsActive').textContent = stats.sessions.active;
      document.getElementById('activeSessionsCount').textContent = stats.sessions.active;

      document.getElementById('statVaultTotal').textContent = stats.files.total;
      document.getElementById('statVaultConfidential').textContent = `${stats.files.confidential} confidential isolated`;
      document.getElementById('vaultFileCountBadge').textContent = stats.files.total;

      const blockedTotal = stats.security.failedLogins + stats.security.privilegeEscalationBlocks;
      document.getElementById('statThreatsBlocked').textContent = blockedTotal;

      // Render recent incident feed
      const incidentContainer = document.getElementById('dashboardIncidentsList');
      if (data.recentIncidents && data.recentIncidents.length > 0) {
        incidentContainer.innerHTML = data.recentIncidents.map(inc => {
          const badgeClass = inc.severity === 'DANGER' ? 'badge-danger' : 'badge-gold';
          return `
            <div class="incident-item">
              <span class="incident-badge ${badgeClass}">${inc.severity}</span>
              <div class="incident-content">
                <div class="incident-header">
                  <span class="incident-actor">${inc.username} [${inc.role}]</span>
                  <span>${new Date(inc.timestamp).toLocaleTimeString()}</span>
                </div>
                <div class="incident-details"><strong>${inc.action}</strong>: ${inc.details}</div>
              </div>
            </div>
          `;
        }).join('');
      } else {
        incidentContainer.innerHTML = '<div class="empty-state">No security incidents detected. System healthy.</div>';
      }
    } catch (err) {
      console.error('Error loading overview:', err);
    }
  },

  // -------------------------------------------------------------
  // TAB 2: CONFIDENTIAL VAULT
  // -------------------------------------------------------------
  async loadVaultFiles() {
    const tbody = document.getElementById('vaultFilesTableBody');
    tbody.innerHTML = '<tr><td colspan="8" class="text-center">Retrieving vault registry...</td></tr>';

    try {
      const data = await api.getFiles();
      this.currentVaultFiles = data.files;
      this.renderVaultTable();
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="text-center text-red">Failed to load files: ${err.error || err.message}</td></tr>`;
    }
  },

  filterVault(filterType, btnElement) {
    this.vaultFilter = filterType;
    document.querySelectorAll('.vault-filter-bar .btn-filter').forEach(b => b.classList.remove('active'));
    if (btnElement) btnElement.classList.add('active');
    this.renderVaultTable();
  },

  handleVaultSearch(value) {
    this.vaultSearchQuery = value || '';
    const clearBtn = document.getElementById('vaultSearchClearBtn');
    if (clearBtn) {
      clearBtn.classList.toggle('hidden', this.vaultSearchQuery.trim() === '');
    }
    this.renderVaultTable();
  },

  clearVaultSearch() {
    this.vaultSearchQuery = '';
    const input = document.getElementById('vaultSearchInput');
    if (input) input.value = '';
    const clearBtn = document.getElementById('vaultSearchClearBtn');
    if (clearBtn) clearBtn.classList.add('hidden');
    this.renderVaultTable();
  },

  handleVaultRoleFilter(value) {
    this.vaultRoleFilter = value || 'ALL';
    this.renderVaultTable();
  },

  handleVaultSort(value) {
    this.vaultSortBy = value || 'date_desc';
    this.renderVaultTable();
  },

  resetVaultControls() {
    this.vaultFilter = 'ALL';
    this.vaultRoleFilter = 'ALL';
    this.vaultSearchQuery = '';
    this.vaultSortBy = 'date_desc';

    const searchInput = document.getElementById('vaultSearchInput');
    if (searchInput) searchInput.value = '';
    const clearBtn = document.getElementById('vaultSearchClearBtn');
    if (clearBtn) clearBtn.classList.add('hidden');
    const roleSelect = document.getElementById('vaultRoleFilter');
    if (roleSelect) roleSelect.value = 'ALL';
    const sortSelect = document.getElementById('vaultSortSelect');
    if (sortSelect) sortSelect.value = 'date_desc';

    document.querySelectorAll('.vault-filter-bar .btn-filter').forEach(b => {
      b.classList.toggle('active', b.getAttribute('data-filter') === 'ALL');
    });

    this.renderVaultTable();
  },

  renderVaultTable() {
    const tbody = document.getElementById('vaultFilesTableBody');
    const allFiles = Array.isArray(this.currentVaultFiles) ? this.currentVaultFiles : [];
    let files = [...allFiles];

    document.getElementById('vaultAllCount').textContent = allFiles.length;

    // 1. Classification filter (All / Confidential / Public)
    if (this.vaultFilter === 'CONFIDENTIAL') {
      files = files.filter(f => f.classification === 'CONFIDENTIAL');
    } else if (this.vaultFilter === 'PUBLIC') {
      files = files.filter(f => f.classification === 'PUBLIC');
    }

    // 2. Access Scope filter
    if (this.vaultRoleFilter !== 'ALL') {
      files = files.filter(f => {
        const roles = Array.isArray(f.allowed_roles) && f.allowed_roles.length > 0
          ? f.allowed_roles
          : (f.classification === 'CONFIDENTIAL' ? ['ADMIN', 'MANAGER'] : ['ADMIN', 'MANAGER', 'STAFF']);
        const overrides = Array.isArray(f.allowed_users) ? f.allowed_users : [];

        if (this.vaultRoleFilter === 'ADMIN_ONLY') {
          return roles.length === 1 && roles[0] === 'ADMIN';
        }
        if (this.vaultRoleFilter === 'MANAGERS') {
          return roles.includes('MANAGER') && !roles.includes('STAFF');
        }
        if (this.vaultRoleFilter === 'STAFF') {
          return roles.includes('STAFF');
        }
        if (this.vaultRoleFilter === 'OVERRIDES') {
          return overrides.length > 0;
        }
        return true;
      });
    }

    // 3. Searchbar query filter
    const query = this.vaultSearchQuery.trim().toLowerCase();
    if (query) {
      files = files.filter(f => {
        const rolesStr = (Array.isArray(f.allowed_roles) ? f.allowed_roles.join(' ') : '').toLowerCase();
        const overrideNames = (Array.isArray(f.allowed_user_details) ? f.allowed_user_details.map(u => u.name).join(' ') : '').toLowerCase();
        return (
          (f.original_name || '').toLowerCase().includes(query) ||
          (f.uploaded_by_name || '').toLowerCase().includes(query) ||
          (f.classification || '').toLowerCase().includes(query) ||
          (f.sha256_hash || '').toLowerCase().includes(query) ||
          rolesStr.includes(query) ||
          overrideNames.includes(query)
        );
      });
    }

    // 4. Sorting (Date, Alphabetical A-Z / Z-A, File Size)
    files.sort((a, b) => {
      switch (this.vaultSortBy) {
        case 'name_asc':
          return (a.original_name || '').localeCompare(b.original_name || '', undefined, { sensitivity: 'base' });
        case 'name_desc':
          return (b.original_name || '').localeCompare(a.original_name || '', undefined, { sensitivity: 'base' });
        case 'size_desc':
          return (Number(b.file_size) || 0) - (Number(a.file_size) || 0);
        case 'size_asc':
          return (Number(a.file_size) || 0) - (Number(b.file_size) || 0);
        case 'date_asc':
          return new Date(a.created_at).getTime() - new Date(b.created_at).getTime();
        case 'date_desc':
        default:
          return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
      }
    });

    // Update result counter and Reset button visibility
    const resultCountEl = document.getElementById('vaultResultCount');
    if (resultCountEl) {
      resultCountEl.textContent = `Showing ${files.length} of ${allFiles.length}`;
    }
    const resetBtn = document.getElementById('vaultResetFiltersBtn');
    if (resetBtn) {
      const hasCustomState =
        this.vaultFilter !== 'ALL' ||
        this.vaultRoleFilter !== 'ALL' ||
        query !== '' ||
        this.vaultSortBy !== 'date_desc';
      resetBtn.classList.toggle('hidden', !hasCustomState);
    }

    if (files.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" class="text-center" style="padding: 24px; color: var(--text-dim);">No matching documents found. Try adjusting your search or filter criteria.</td></tr>';
      return;
    }

    const isManagerOrAdmin = ['ADMIN', 'MANAGER'].includes(this.currentUser.role);

    tbody.innerHTML = files.map(f => {
      const isConf = f.classification === 'CONFIDENTIAL';
      const classBadge = isConf
        ? '<span class="badge-confidential-mini">&bull; CONFIDENTIAL</span>'
        : '<span class="badge-staff">PUBLIC</span>';

      const allowedRoles = Array.isArray(f.allowed_roles) && f.allowed_roles.length > 0
        ? f.allowed_roles
        : (isConf ? ['ADMIN', 'MANAGER'] : ['ADMIN', 'MANAGER', 'STAFF']);
      const allowedUserDetails = Array.isArray(f.allowed_user_details) ? f.allowed_user_details : [];

      const roleBadgesHtml = allowedRoles.map(r => {
        const cls = r === 'ADMIN' ? 'badge-admin' : r === 'MANAGER' ? 'badge-manager' : 'badge-staff';
        return `<span class="${cls}">${r}</span>`;
      }).join('');

      const userOverridesHtml = allowedUserDetails.length > 0
        ? `<span class="access-user-pill" title="Individual overrides: ${allowedUserDetails.map(u => `${u.name} (${u.role})`).join(', ')}">+${allowedUserDetails.length} user${allowedUserDetails.length > 1 ? 's' : ''}</span>`
        : '';

      const sizeStr = (f.file_size / 1024).toFixed(1) + ' KB';
      const dateStr = new Date(f.created_at).toLocaleDateString() + ' ' + new Date(f.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      const hashShort = f.sha256_hash.substring(0, 16) + '...';
      const safeNameArg = f.original_name.replace(/'/g, "\\'");

      return `
        <tr>
          <td>
            <strong>${f.original_name}</strong>
          </td>
          <td>${classBadge}</td>
          <td>
            <div class="access-badges-wrap">
              ${roleBadgesHtml}
              ${userOverridesHtml}
            </div>
          </td>
          <td>${sizeStr}</td>
          <td>${f.uploaded_by_name}</td>
          <td>${dateStr}</td>
          <td>
            <span class="hash-cell" title="SHA-256: ${f.sha256_hash}">${hashShort}</span>
          </td>
          <td>
            <div style="display:flex; gap:6px; flex-wrap:wrap;">
              <button class="btn btn-xs btn-outline" onclick="window.app.previewFile('${f.id}')">Inspect</button>
              <button class="btn btn-xs btn-primary" onclick="window.app.downloadFile('${f.id}', '${safeNameArg}')">Download</button>
              ${isManagerOrAdmin ? `
                <button class="btn btn-xs btn-info-outline" onclick="window.app.openEditAccessModal('${f.id}')">Edit Access</button>
              ` : ''}
              ${(isManagerOrAdmin || !isConf) ? `
                <button class="btn btn-xs btn-danger-outline" onclick="window.app.deleteFile('${f.id}', '${safeNameArg}')">Delete</button>
              ` : ''}
            </div>
          </td>
        </tr>
      `;
    }).join('');
  },

  async openEditAccessModal(fileId) {
    const file = this.currentVaultFiles.find(f => f.id === fileId);
    if (!file) {
      this.showToast('Unable to locate document metadata.', 'danger');
      return;
    }

    const isAdmin = this.currentUser && this.currentUser.role === 'ADMIN';
    const allowedRoles = Array.isArray(file.allowed_roles)
      ? file.allowed_roles
      : (file.classification === 'CONFIDENTIAL' ? ['ADMIN', 'MANAGER'] : ['ADMIN', 'MANAGER', 'STAFF']);
    const allowedUsers = Array.isArray(file.allowed_users) ? file.allowed_users : [];

    document.getElementById('editAccessFileId').value = file.id;
    document.getElementById('editAccessFileName').textContent = `Document: ${file.original_name} (${file.classification})`;
    document.getElementById('editAccessAlert').classList.add('hidden');

    const mgrCheckbox = document.getElementById('accessRoleManager');
    const mgrRow = document.getElementById('accessRoleManagerRow');
    const mgrDesc = document.getElementById('accessRoleManagerDesc');
    const staffCheckbox = document.getElementById('accessRoleStaff');
    const adminOnlyPresetBtn = document.getElementById('presetAdminOnly');

    mgrCheckbox.checked = allowedRoles.includes('MANAGER');
    staffCheckbox.checked = allowedRoles.includes('STAFF');

    if (isAdmin) {
      mgrCheckbox.disabled = false;
      mgrRow.classList.remove('access-check-locked');
      mgrDesc.textContent = 'Department Managers & Vault Supervisors';
      adminOnlyPresetBtn.disabled = false;
      adminOnlyPresetBtn.style.opacity = '1';
      adminOnlyPresetBtn.title = 'Restrict strictly to Administrators';
    } else {
      mgrCheckbox.checked = true;
      mgrCheckbox.disabled = true;
      mgrRow.classList.add('access-check-locked');
      mgrDesc.textContent = 'Department Managers (Only Administrators can restrict to Admin-Only)';
      adminOnlyPresetBtn.disabled = true;
      adminOnlyPresetBtn.style.opacity = '0.45';
      adminOnlyPresetBtn.title = 'Requires Administrator clearance';
    }

    // Load user directory for optional specific user overrides
    const usersList = document.getElementById('editAccessUsersList');
    usersList.innerHTML = '<div class="text-center" style="padding:12px; color:var(--text-dim);">Loading users...</div>';
    document.getElementById('editAccessModal').classList.remove('hidden');

    try {
      const res = await api.getVaultAccessUsers();
      const nonAdminUsers = (res.users || []).filter(u => u.role !== 'ADMIN');
      if (nonAdminUsers.length === 0) {
        usersList.innerHTML = '<div class="text-center" style="padding:10px; color:var(--text-dim);">No additional users available.</div>';
      } else {
        usersList.innerHTML = nonAdminUsers.map(u => {
          const checked = allowedUsers.includes(u.id) ? 'checked' : '';
          const roleClass = u.role === 'MANAGER' ? 'badge-manager' : 'badge-staff';
          return `
            <label class="access-user-option">
              <div class="access-user-left">
                <input type="checkbox" class="access-user-checkbox" value="${u.id}" ${checked} onchange="window.app.syncAccessModalState()">
                <div>
                  <span class="access-user-name">${u.name}</span>
                  <span class="access-user-email">${u.email} &bull; ${u.department}</span>
                </div>
              </div>
              <span class="${roleClass}">${u.role}</span>
            </label>
          `;
        }).join('');
      }
    } catch (err) {
      usersList.innerHTML = `<div class="text-center text-red" style="padding:10px;">Unable to load users: ${err.error || err.message}</div>`;
    }

    this.syncAccessModalState();
  },

  closeEditAccessModal() {
    document.getElementById('editAccessModal').classList.add('hidden');
  },

  applyAccessPreset(preset) {
    const isAdmin = this.currentUser && this.currentUser.role === 'ADMIN';
    const mgrCheckbox = document.getElementById('accessRoleManager');
    const staffCheckbox = document.getElementById('accessRoleStaff');

    if (preset === 'ADMIN_ONLY') {
      if (!isAdmin) return;
      mgrCheckbox.checked = false;
      staffCheckbox.checked = false;
    } else if (preset === 'MANAGERS') {
      mgrCheckbox.checked = true;
      staffCheckbox.checked = false;
    } else if (preset === 'ALL_STAFF') {
      mgrCheckbox.checked = true;
      staffCheckbox.checked = true;
    }

    this.syncAccessModalState();
  },

  syncAccessModalState() {
    const mgrChecked = document.getElementById('accessRoleManager').checked;
    const staffChecked = document.getElementById('accessRoleStaff').checked;
    const selectedUsers = Array.from(document.querySelectorAll('.access-user-checkbox:checked')).length;

    // Highlight active preset button
    document.getElementById('presetAdminOnly').classList.toggle('active', !mgrChecked && !staffChecked);
    document.getElementById('presetManagers').classList.toggle('active', mgrChecked && !staffChecked);
    document.getElementById('presetAllStaff').classList.toggle('active', mgrChecked && staffChecked);

    const roles = ['ADMIN'];
    if (mgrChecked) roles.push('MANAGER');
    if (staffChecked) roles.push('STAFF');

    const storageTier = staffChecked ? 'PUBLIC (/storage/vault/public)' : 'CONFIDENTIAL (/storage/vault/confidential)';
    const userNote = selectedUsers > 0 ? ` + ${selectedUsers} specific user override${selectedUsers > 1 ? 's' : ''}` : '';

    document.getElementById('editAccessSummary').innerHTML =
      `<strong>Effective Policy:</strong> Accessible to <strong>${roles.join(', ')}${userNote}</strong>.<br>Physical Storage Scope: <strong>${storageTier}</strong>`;
  },

  async handleUpdateFileAccess(event) {
    event.preventDefault();
    const fileId = document.getElementById('editAccessFileId').value;
    const alertBox = document.getElementById('editAccessAlert');
    const submitBtn = document.getElementById('editAccessSubmitBtn');

    alertBox.classList.add('hidden');

    const allowedRoles = ['ADMIN'];
    if (document.getElementById('accessRoleManager').checked) allowedRoles.push('MANAGER');
    if (document.getElementById('accessRoleStaff').checked) allowedRoles.push('STAFF');

    const allowedUsers = Array.from(document.querySelectorAll('.access-user-checkbox:checked')).map(cb => cb.value);

    submitBtn.disabled = true;
    submitBtn.textContent = 'Updating Policy...';

    try {
      const res = await api.updateFileAccess(fileId, { allowedRoles, allowedUsers });
      this.closeEditAccessModal();
      this.showToast(res.message, 'success');
      await this.loadVaultFiles();
      this.loadOverview();
    } catch (err) {
      alertBox.textContent = err.error || 'Failed to update access policy.';
      alertBox.classList.remove('hidden');
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Save Access Policy';
    }
  },

  openUploadModal() {
    document.getElementById('uploadAlert').classList.add('hidden');
    document.getElementById('uploadForm').reset();
    document.getElementById('uploadModal').classList.remove('hidden');
  },

  closeUploadModal() {
    document.getElementById('uploadModal').classList.add('hidden');
  },

  async handleFileUpload(event) {
    event.preventDefault();
    const fileInput = document.getElementById('uploadFileInput');
    const classification = document.getElementById('uploadClassification').value;
    const alertBox = document.getElementById('uploadAlert');
    const submitBtn = document.getElementById('uploadSubmitBtn');

    if (!fileInput.files || fileInput.files.length === 0) {
      alertBox.textContent = 'Please choose a file to upload.';
      alertBox.classList.remove('hidden');
      return;
    }

    const formData = new FormData();
    formData.append('file', fileInput.files[0]);
    formData.append('classification', classification);

    submitBtn.disabled = true;
    submitBtn.textContent = 'Encrypting & Storing...';

    try {
      const res = await api.uploadFile(formData);
      this.closeUploadModal();
      this.showToast(res.message, 'success');
      this.loadVaultFiles();
      this.loadOverview();
    } catch (err) {
      alertBox.textContent = err.error || 'Upload rejected by security gatekeeper.';
      alertBox.classList.remove('hidden');
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Save to Vault Storage';
    }
  },

  async downloadFile(fileId, filename) {
    try {
      this.showToast(`Requesting authorized download: ${filename}...`, 'warning');
      const blob = await api.downloadFile(fileId);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      this.showToast(`Download completed: ${filename}`, 'success');
    } catch (err) {
      this.showToast(err.error || 'Download failed (403 Forbidden).', 'danger');
    }
  },

  async previewFile(fileId) {
    try {
      const data = await api.previewFile(fileId);
      document.getElementById('previewTitle').textContent = data.file.original_name;
      document.getElementById('previewMeta').textContent = `Classification: ${data.file.classification} | Size: ${(data.file.file_size / 1024).toFixed(1)} KB | SHA-256: ${data.file.sha256_hash}`;

      const contentBox = document.getElementById('previewContent');
      if (data.type === 'text') {
        contentBox.textContent = data.content;
      } else {
        contentBox.textContent = data.message;
      }

      document.getElementById('previewDownloadBtn').onclick = () => {
        this.downloadFile(fileId, data.file.original_name);
      };

      document.getElementById('previewModal').classList.remove('hidden');
    } catch (err) {
      this.showToast(err.error || 'Inspection prohibited (403 Forbidden).', 'danger');
    }
  },

  closePreviewModal() {
    document.getElementById('previewModal').classList.add('hidden');
  },

  async deleteFile(fileId, filename) {
    if (!confirm(`Move '${filename}' to Backup & Recovery?\n\nYou can restore it within 30 days, after which it will be automatically deleted.`)) {
      return;
    }
    try {
      const res = await api.deleteFile(fileId);
      this.showToast(res.message, 'warning');
      this.loadVaultFiles();
      this.loadOverview();
    } catch (err) {
      this.showToast(err.error || 'Deletion rejected (403 Forbidden).', 'danger');
    }
  },

  // Simulates a privilege escalation attack to show how Gatekeeper blocks it
  async testPrivilegeEscalation() {
    this.showToast('Initiating simulated privilege escalation attempt against Confidential Vault...', 'warning');

    // Attempt direct download of a confidential file
    try {
      const res = await fetch('/api/vault/files/fil_conf_001/download', {
        headers: {
          'Authorization': `Bearer ${api.getToken()}`
        }
      });

      if (!res.ok) {
        const body = await res.json();
        alert(`[GATEKEEPER INTERCEPTION TRIGGERED]\n\nHTTP STATUS: ${res.status} ${res.statusText}\nERROR: ${body.error}\nCODE: ${body.code}\n\nThe access attempt was blocked at the API layer and logged in the Tamper-Evident Security Audit Stream.`);
        this.loadOverview();
      } else {
        this.showToast('Access allowed (You are authorized as Manager/Admin). Switch to STAFF role to observe a 403 block.', 'success');
      }
    } catch (err) {
      console.log('Test result:', err);
    }
  },

  // -------------------------------------------------------------
  // TAB 3: USER GOVERNANCE
  // -------------------------------------------------------------
  async loadUsers() {
    const tbody = document.getElementById('usersTableBody');
    tbody.innerHTML = '<tr><td colspan="7" class="text-center">Loading user records...</td></tr>';

    try {
      const data = await api.getUsers();
      tbody.innerHTML = data.users.map(u => {
        const isSelf = this.currentUser.id === u.id;
        const statusBadge = u.status === 'ACTIVE'
          ? '<span class="badge-success">ACTIVE</span>'
          : '<span class="badge-danger">SUSPENDED</span>';

        return `
          <tr>
            <td><strong>${u.name}</strong> ${isSelf ? '<small class="text-gold">(You)</small>' : ''}</td>
            <td>${u.email}</td>
            <td><span class="user-role-badge badge-${u.role.toLowerCase()}">${u.role}</span></td>
            <td>${u.department}</td>
            <td>${statusBadge}</td>
            <td>${u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'Never'}</td>
            <td>
              <div style="display:flex; gap:6px;">
                <button class="btn btn-xs btn-outline" onclick="window.app.openEditUserModal('${u.id}', '${encodeURIComponent(u.name)}', '${u.role}', '${u.status}', '${encodeURIComponent(u.department)}')">Edit</button>
                ${!isSelf ? `
                  <button class="btn btn-xs btn-danger-outline" onclick="window.app.deleteUser('${u.id}', '${u.name}')">Delete</button>
                ` : ''}
              </div>
            </td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center text-red">Failed to load users: ${err.error || err.message}</td></tr>`;
    }
  },

  openCreateUserModal() {
    document.getElementById('createUserAlert').classList.add('hidden');
    document.getElementById('createUserForm').reset();
    document.getElementById('createUserModal').classList.remove('hidden');
  },

  closeCreateUserModal() {
    document.getElementById('createUserModal').classList.add('hidden');
  },

  async handleCreateUser(event) {
    event.preventDefault();
    const name = document.getElementById('newUserName').value;
    const email = document.getElementById('newUserEmail').value;
    const password = document.getElementById('newUserPassword').value;
    const role = document.getElementById('newUserRole').value;
    const department = document.getElementById('newUserDept').value;
    const alertBox = document.getElementById('createUserAlert');

    try {
      const res = await api.createUser({ name, email, password, role, department });
      this.closeCreateUserModal();
      this.showToast(res.message, 'success');
      this.loadUsers();
      this.loadOverview();
    } catch (err) {
      alertBox.textContent = err.error || 'Failed to create user.';
      alertBox.classList.remove('hidden');
    }
  },

  openEditUserModal(id, name, role, status, department) {
    document.getElementById('editUserId').value = id;
    document.getElementById('editUserName').value = decodeURIComponent(name);
    document.getElementById('editUserRole').value = role;
    document.getElementById('editUserStatus').value = status;
    document.getElementById('editUserDept').value = decodeURIComponent(department);
    document.getElementById('editUserNewPassword').value = '';
    document.getElementById('editUserAlert').classList.add('hidden');
    document.getElementById('editUserModal').classList.remove('hidden');
  },

  closeEditUserModal() {
    document.getElementById('editUserModal').classList.add('hidden');
  },

  async handleEditUser(event) {
    event.preventDefault();
    const id = document.getElementById('editUserId').value;
    const name = document.getElementById('editUserName').value;
    const role = document.getElementById('editUserRole').value;
    const status = document.getElementById('editUserStatus').value;
    const department = document.getElementById('editUserDept').value;
    const newPassword = document.getElementById('editUserNewPassword').value;
    const alertBox = document.getElementById('editUserAlert');

    try {
      const payload = { name, role, status, department };
      if (newPassword) payload.newPassword = newPassword;

      const res = await api.updateUser(id, payload);
      this.closeEditUserModal();
      this.showToast(res.message, 'success');
      this.loadUsers();
      this.loadOverview();
    } catch (err) {
      alertBox.textContent = err.error || 'Failed to update user.';
      alertBox.classList.remove('hidden');
    }
  },

  async deleteUser(id, name) {
    if (!confirm(`Are you sure you want to permanently delete user account '${name}'?`)) {
      return;
    }
    try {
      const res = await api.deleteUser(id);
      this.showToast(res.message, 'success');
      this.loadUsers();
      this.loadOverview();
    } catch (err) {
      this.showToast(err.error || 'Failed to delete user.', 'danger');
    }
  },

  // -------------------------------------------------------------
  // TAB 4: ACTIVE SESSIONS
  // -------------------------------------------------------------
  async loadSessions() {
    const tbody = document.getElementById('sessionsTableBody');
    tbody.innerHTML = '<tr><td colspan="8" class="text-center">Inspecting active sessions...</td></tr>';

    try {
      const data = await api.getSessions();
      tbody.innerHTML = data.sessions.map(s => {
        const isSelf = this.currentSession && this.currentSession.id === s.id;
        const statusBadge = s.status === 'ACTIVE'
          ? '<span class="badge-success">ACTIVE</span>'
          : '<span class="badge-danger">LOG OUT</span>';

        return `
          <tr>
            <td>
              <strong>${s.user_name}</strong>
              <div style="font-size:0.72rem; color:var(--text-dim);">${s.user_email}</div>
            </td>
            <td><span class="user-role-badge badge-${s.user_role.toLowerCase()}">${s.user_role}</span></td>
            <td><code>${s.ip_address}</code></td>
            <td style="max-width:200px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${s.user_agent}">
              ${s.user_agent}
            </td>
            <td>${statusBadge}</td>
            <td>${new Date(s.created_at).toLocaleTimeString()}</td>
            <td>${new Date(s.last_active_at).toLocaleTimeString()}</td>
            <td>
              ${s.status === 'ACTIVE' ? `
                <button class="btn btn-xs btn-danger-outline" onclick="window.app.terminateSession('${s.id}')">
                  ${isSelf ? 'Force Log Out (Self)' : 'Force Log Out'}
                </button>
              ` : '<span style="color:var(--text-dim); font-size:0.75rem;">Logged Out</span>'}
            </td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="text-center text-red">Failed to inspect sessions: ${err.error || err.message}</td></tr>`;
    }
  },

  async terminateSession(sessionId) {
    if (!confirm('Are you sure you want to force log out this session? The user will immediately be signed out.')) {
      return;
    }
    try {
      const res = await api.terminateSession(sessionId);
      this.showToast(res.message, 'warning');
      this.loadSessions();
      this.loadOverview();
    } catch (err) {
      this.showToast(err.error || 'Failed to force log out session.', 'danger');
    }
  },

  // -------------------------------------------------------------
  // TAB 5: SYSTEM & STORAGE
  // -------------------------------------------------------------
  async loadSystemStats() {
    try {
      const data = await api.getSystemStats();
      const prov = data.provisioning;
      const net = data.network;
      const st = data.storage;

      document.getElementById('sysNodeVersion').textContent = prov.nodeVersion;
      document.getElementById('sysPlatform').textContent = prov.platform;
      document.getElementById('sysHostname').textContent = prov.hostname;
      document.getElementById('sysUptime').textContent = prov.uptimeFormatted;
      document.getElementById('sysMemoryRss').textContent = prov.memory.rss;

      // Endpoints
      const epList = document.getElementById('sysEndpointsList');
      epList.innerHTML = net.intranetEndpoints.map(ep => `
        <div class="endpoint-item">
          <div class="endpoint-info">
            <strong>${ep.type}</strong>
            <small><code>${ep.url}</code></small>
          </div>
          <button class="btn btn-xs btn-outline" onclick="navigator.clipboard.writeText('${ep.url}'); window.app.showToast('Copied to clipboard: ${ep.url}', 'success');">Copy Link</button>
        </div>
      `).join('');

      // Top nav intranet badge
      if (net.intranetEndpoints.length > 1) {
        document.getElementById('navIntranetIp').textContent = net.intranetEndpoints[1].address;
      }

      // Storage breakdown
      document.getElementById('sysTotalStorage').textContent = `Total Disk Footprint: ${(st.totalStorageBytes / 1024).toFixed(1)} KB`;
      const grid = document.getElementById('storagePathsGrid');

      const storageAreas = [
        { name: 'Confidential Vault Directory', obj: st.vaultConfidential, badge: 'RESTRICTED' },
        { name: 'Public Documents Directory', obj: st.vaultPublic, badge: 'STAFF SCOPE' },
        { name: 'Database Repository Path', obj: st.database, badge: 'OFFLINE WAL' },
        { name: 'Disaster Recovery Backups', obj: st.backups, badge: 'OFFLINE DUMPS' }
      ];

      grid.innerHTML = storageAreas.map(sa => `
        <div class="storage-path-card">
          <h4>${sa.name}</h4>
          <span class="storage-path-code">${sa.obj.path}</span>
          <div class="storage-stat-line"><strong>Files:</strong> ${sa.obj.count}</div>
          <div class="storage-stat-line"><strong>Size:</strong> ${sa.obj.readable}</div>
        </div>
      `).join('');

    } catch (err) {
      console.error('Error loading system stats:', err);
    }
  },

  // -------------------------------------------------------------
  // TAB 6: SECURITY AUDIT LOG
  // -------------------------------------------------------------
  async loadAuditLogs() {
    const tbody = document.getElementById('auditTableBody');
    tbody.innerHTML = '<tr><td colspan="10" class="text-center">Loading audit log stream...</td></tr>';

    const severity = document.getElementById('auditSeverityFilter').value;
    const role = document.getElementById('auditRoleFilter').value;
    const search = document.getElementById('auditSearchInput').value;

    try {
      const data = await api.getAuditLogs({ severity, role, search, limit: 100 });
      document.getElementById('auditTotalCount').textContent = `Total: ${data.total} records`;

      if (data.logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="10" class="text-center" style="padding: 24px; color: var(--text-dim);">No audit records matching filter criteria.</td></tr>';
        return;
      }

      tbody.innerHTML = data.logs.map(l => {
        let sevClass = 'badge-system';
        if (l.severity === 'DANGER') sevClass = 'badge-danger';
        if (l.severity === 'WARNING') sevClass = 'badge-gold';
        if (l.severity === 'SUCCESS') sevClass = 'badge-success';

        const hashShort = l.record_hash ? l.record_hash.substring(0, 14) + '...' : 'GENESIS';

        return `
          <tr>
            <td><code>#${l.id}</code></td>
            <td style="white-space:nowrap;">${new Date(l.timestamp).toLocaleString()}</td>
            <td><span class="${sevClass}">${l.severity}</span></td>
            <td><strong style="font-size:0.75rem;">${l.event_type}</strong></td>
            <td>${l.username}</td>
            <td><span class="user-role-badge badge-${(l.role || 'system').toLowerCase()}">${l.role}</span></td>
            <td><code>${l.ip_address}</code></td>
            <td><strong>${l.action}</strong></td>
            <td style="max-width:240px; font-size:0.75rem; color:var(--text-muted);">${l.details}</td>
            <td><span class="hash-cell" title="Full SHA-256 Hash: ${l.record_hash}">${hashShort}</span></td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="10" class="text-center text-red">Failed to load audit logs: ${err.error || err.message}</td></tr>`;
    }
  },

  async verifyAuditChain() {
    try {
      this.showToast('Computing SHA-256 blockchain verification over all historical records...', 'warning');
      const data = await api.verifyAuditChain();
      const v = data.verification;
      const box = document.getElementById('chainVerificationBox');
      const title = document.getElementById('chainVerificationTitle');
      const desc = document.getElementById('chainVerificationDesc');

      box.classList.remove('hidden');

      if (v.valid) {
        box.classList.remove('tampered');
        title.textContent = 'Cryptographic Hash Chain Verified (100% Tamper-Evident)';
        desc.textContent = `All ${v.count} audit log records match their sequential cryptographic parent hashes. Head Hash: ${v.headHash}`;
        this.showToast('Audit hash integrity verified: NO TAMPERING DETECTED.', 'success');
      } else {
        box.classList.add('tampered');
        title.textContent = 'SECURITY ALERT: AUDIT LOG TAMPERING DETECTED!';
        desc.textContent = `Integrity check failed at Record #${v.brokenAtId}. Reason: ${v.reason}`;
        this.showToast('Tamper detected in audit logs!', 'danger');
      }
    } catch (err) {
      this.showToast(err.error || 'Verification failed.', 'danger');
    }
  },

  exportAuditLog(format) {
    window.location.href = `/api/audit/export?format=${format}&token=${api.getToken()}`;
  },

  // -------------------------------------------------------------
  // TAB 7: BACKUP & RECOVERY
  // -------------------------------------------------------------
  async loadBackups() {
    this.loadDeletedFiles();

    const tbody = document.getElementById('backupsTableBody');
    tbody.innerHTML = '<tr><td colspan="5" class="text-center">Inspecting backup repository...</td></tr>';

    try {
      const data = await api.getBackups();
      if (data.backups.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="text-center" style="padding: 24px; color: var(--text-dim);">No backup snapshots found. Click Create Instant Backup above.</td></tr>';
        return;
      }

      tbody.innerHTML = data.backups.map(b => {
        const safeName = b.filename.replace(/'/g, "\\'");
        return `
          <tr>
            <td><strong>${b.filename}</strong></td>
            <td>${b.sizeReadable}</td>
            <td>${new Date(b.createdAt).toLocaleString()}</td>
            <td><span class="badge-success">OFFLINE INTEGRITY VERIFIED</span></td>
            <td>
              <div style="display:flex; gap:6px; flex-wrap:wrap;">
                <a href="/api/backup/download/${encodeURIComponent(b.filename)}?token=${api.getToken()}" class="btn btn-xs btn-outline">Download</a>
                <button class="btn btn-xs btn-primary" onclick="window.app.restoreBackup('${safeName}')">Restore</button>
                <button class="btn btn-xs btn-danger-solid" onclick="window.app.permanentlyDeleteBackup('${safeName}')">Delete Permanently</button>
              </div>
            </td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="5" class="text-center text-red">Failed to list backups: ${err.error || err.message}</td></tr>`;
    }
  },

  async loadDeletedFiles() {
    const tbody = document.getElementById('deletedFilesTableBody');
    const countBadge = document.getElementById('deletedFilesCountBadge');
    if (!tbody) return;

    tbody.innerHTML = '<tr><td colspan="7" class="text-center">Checking deleted files recovery queue...</td></tr>';

    try {
      const data = await api.getDeletedFiles();
      const files = data.files || [];

      if (countBadge) {
        countBadge.textContent = `${files.length} RECOVERABLE`;
      }

      if (data.autoPurgedCount > 0) {
        this.showToast(`${data.autoPurgedCount} expired file(s) past 30 days were automatically purged.`, 'warning');
      }

      if (files.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="text-center" style="padding: 24px; color: var(--text-dim);">No deleted files in recovery queue. Files deleted from the Vault will appear here for 30 days.</td></tr>';
        return;
      }

      tbody.innerHTML = files.map(f => {
        const isConf = f.classification === 'CONFIDENTIAL';
        const classBadge = isConf
          ? '<span class="badge-confidential-mini">&bull; CONFIDENTIAL</span>'
          : '<span class="badge-staff">PUBLIC</span>';
        const sizeStr = (f.file_size / 1024).toFixed(1) + ' KB';
        const deletedDate = new Date(f.deleted_at).toLocaleString();
        const expiresDate = new Date(f.expires_at).toLocaleDateString();
        const daysLeft = f.days_remaining;
        const pillClass = daysLeft <= 5 ? 'urgent' : 'safe';
        const safeName = f.original_name.replace(/'/g, "\\'");

        return `
          <tr>
            <td><strong>${f.original_name}</strong></td>
            <td>${classBadge}</td>
            <td>${sizeStr}</td>
            <td>${f.deleted_by_name}</td>
            <td>${deletedDate}</td>
            <td>
              <span class="retention-pill ${pillClass}" title="Auto-purges on ${expiresDate}">
                ${daysLeft} day${daysLeft === 1 ? '' : 's'} left
              </span>
            </td>
            <td>
              <div style="display:flex; gap:6px; flex-wrap:wrap;">
                <button class="btn btn-xs btn-primary" onclick="window.app.restoreDeletedFile('${f.id}', '${safeName}')">Restore</button>
                <button class="btn btn-xs btn-danger-solid" onclick="window.app.permanentlyDeleteFile('${f.id}', '${safeName}')">Delete Permanently</button>
              </div>
            </td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center text-red">Failed to load deleted files: ${err.error || err.message}</td></tr>`;
    }
  },

  async restoreDeletedFile(fileId, filename) {
    if (!confirm(`Restore '${filename}' back to the Confidential Vault with its original access permissions?`)) {
      return;
    }
    try {
      const res = await api.restoreDeletedFile(fileId);
      this.showToast(res.message, 'success');
      this.loadDeletedFiles();
      this.loadVaultFiles();
      this.loadOverview();
    } catch (err) {
      this.showToast(err.error || 'Failed to restore file.', 'danger');
    }
  },

  async permanentlyDeleteFile(fileId, filename) {
    if (!confirm(`WARNING: Permanently delete '${filename}'?\n\nThis action CANNOT be undone and the file will be erased immediately.`)) {
      return;
    }
    try {
      const res = await api.permanentlyDeleteFile(fileId);
      this.showToast(res.message, 'warning');
      this.loadDeletedFiles();
      this.loadOverview();
    } catch (err) {
      this.showToast(err.error || 'Failed to permanently delete file.', 'danger');
    }
  },

  async permanentlyDeleteBackup(filename) {
    if (!confirm(`WARNING: Permanently delete backup archive '${filename}'?\n\nThis action CANNOT be undone.`)) {
      return;
    }
    try {
      const res = await api.permanentlyDeleteBackup(filename);
      this.showToast(res.message, 'warning');
      this.loadBackups();
    } catch (err) {
      this.showToast(err.error || 'Failed to permanently delete backup archive.', 'danger');
    }
  },

  async createBackup() {
    try {
      this.showToast('Creating full offline snapshot...', 'warning');
      const res = await api.createBackup();
      this.showToast(res.message, 'success');
      this.loadBackups();
      this.loadOverview();
    } catch (err) {
      this.showToast(err.error || 'Failed to generate backup.', 'danger');
    }
  },

  async restoreBackup(filename) {
    if (!confirm(`CAUTION: Restoring from '${filename}' will overwrite current tables with the snapshot data. Proceed?`)) {
      return;
    }
    try {
      this.showToast(`Restoring system state from ${filename}...`, 'warning');
      const res = await api.restoreBackup(filename);
      this.showToast(res.message, 'success');
      this.refreshAllData();
    } catch (err) {
      this.showToast(err.error || 'Restore failed.', 'danger');
    }
  },

  // -------------------------------------------------------------
  // TOAST SYSTEM
  // -------------------------------------------------------------
  showToast(message, type = 'info') {
    const container = document.getElementById('toastContainer');
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(10px)';
      toast.style.transition = 'all 0.3s ease';
      setTimeout(() => toast.remove(), 300);
    }, 4000);
  }
};

// Initialize app when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
  window.app.init();
});

