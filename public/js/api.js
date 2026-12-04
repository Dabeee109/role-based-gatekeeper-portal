/**
 * Role-Based Gatekeeper API Client
 */
const api = {
  getToken() {
    return localStorage.getItem('gatekeeper_token');
  },

  setToken(token) {
    if (token) {
      localStorage.setItem('gatekeeper_token', token);
    } else {
      localStorage.removeItem('gatekeeper_token');
    }
  },

  async request(endpoint, options = {}) {
    const token = this.getToken();
    const headers = options.headers || {};

    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    if (!(options.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
    }

    try {
      const response = await fetch(endpoint, {
        ...options,
        headers
      });

      // Special handling for file blob downloads
      if (options.isBlob) {
        if (!response.ok) {
          const errorData = await response.json();
          throw errorData;
        }
        return await response.blob();
      }

      const data = await response.json();

      if (!response.ok) {
        if (response.status === 401 && !endpoint.includes('/login')) {
          this.setToken(null);
          if (window.app && window.app.showLogin) {
            window.app.showToast('Your session has expired or was terminated. Please authenticate again.', 'danger');
            window.app.showLogin();
          }
        }
        throw data;
      }

      return data;
    } catch (err) {
      throw err;
    }
  },

  // Auth endpoints
  async login(email, password) {
    const data = await this.request('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password })
    });
    if (data.token) {
      this.setToken(data.token);
    }
    return data;
  },

  async logout() {
    try {
      await this.request('/api/auth/logout', { method: 'POST' });
    } finally {
      this.setToken(null);
    }
  },

  async getMe() {
    return await this.request('/api/auth/me');
  },

  async getSessions() {
    return await this.request('/api/auth/sessions');
  },

  async terminateSession(sessionId) {
    return await this.request(`/api/auth/sessions/${sessionId}/terminate`, { method: 'POST' });
  },

  // Vault endpoints
  async getFiles() {
    return await this.request('/api/vault/files');
  },

  async getVaultAccessUsers() {
    return await this.request('/api/vault/access-users');
  },

  async updateFileAccess(fileId, accessData) {
    return await this.request(`/api/vault/files/${fileId}/access`, {
      method: 'PUT',
      body: JSON.stringify(accessData)
    });
  },

  async uploadFile(formData) {
    return await this.request('/api/vault/upload', {
      method: 'POST',
      body: formData
    });
  },

  async downloadFile(fileId) {
    return await this.request(`/api/vault/files/${fileId}/download`, { isBlob: true });
  },

  async previewFile(fileId) {
    return await this.request(`/api/vault/files/${fileId}/preview`);
  },

  async deleteFile(fileId) {
    return await this.request(`/api/vault/files/${fileId}`, { method: 'DELETE' });
  },

  // Admin endpoints
  async getOverview() {
    return await this.request('/api/admin/overview');
  },

  async getUsers() {
    return await this.request('/api/admin/users');
  },

  async createUser(userData) {
    return await this.request('/api/admin/users', {
      method: 'POST',
      body: JSON.stringify(userData)
    });
  },

  async updateUser(userId, userData) {
    return await this.request(`/api/admin/users/${userId}`, {
      method: 'PUT',
      body: JSON.stringify(userData)
    });
  },

  async deleteUser(userId) {
    return await this.request(`/api/admin/users/${userId}`, {
      method: 'DELETE'
    });
  },

  async getSystemStats() {
    return await this.request('/api/admin/system-stats');
  },

  // Audit endpoints
  async getAuditLogs(params = {}) {
    const searchParams = new URLSearchParams(params);
    return await this.request(`/api/audit/logs?${searchParams.toString()}`);
  },

  async verifyAuditChain() {
    return await this.request('/api/audit/verify-chain');
  },

  // Backup endpoints
  async getBackups() {
    return await this.request('/api/backup/list');
  },

  async createBackup() {
    return await this.request('/api/backup/create', { method: 'POST' });
  },

  async restoreBackup(filename) {
    return await this.request(`/api/backup/restore/${encodeURIComponent(filename)}`, { method: 'POST' });
  },

  async permanentlyDeleteBackup(filename) {
    return await this.request(`/api/backup/archives/${encodeURIComponent(filename)}`, { method: 'DELETE' });
  },

  async getDeletedFiles() {
    return await this.request('/api/backup/deleted-files');
  },

  async restoreDeletedFile(fileId) {
    return await this.request(`/api/backup/deleted-files/${encodeURIComponent(fileId)}/restore`, { method: 'POST' });
  },

  async permanentlyDeleteFile(fileId) {
    return await this.request(`/api/backup/deleted-files/${encodeURIComponent(fileId)}`, { method: 'DELETE' });
  }
};

