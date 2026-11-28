import {
  UserProfile,
  VaultDocument,
  DemoApplication,
  ConsentRequest,
  ConsentRecord,
  AccessLogEntry,
  ApplicationReadiness,
  DocumentCategory,
} from '@unified-vault/shared';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:5001/api';

class ApiClient {
  private getToken(): string | null {
    return localStorage.getItem('vault_token');
  }

  public setToken(token: string): void {
    localStorage.setItem('vault_token', token);
  }

  public clearToken(): void {
    localStorage.removeItem('vault_token');
  }

  private async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const token = this.getToken();
    const headers: Record<string, string> = {
      ...(options.headers as Record<string, string>),
    };

    if (token && !headers['Authorization']) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    if (!(options.body instanceof FormData) && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }

    const res = await fetch(`${API_BASE_URL}${endpoint}`, {
      ...options,
      headers,
    });

    if (!res.ok) {
      let errData: any;
      try {
        errData = await res.json();
      } catch {
        errData = { error: { message: res.statusText || 'An error occurred' } };
      }
      const error: any = new Error(errData?.error?.message || `Request failed with status ${res.status}`);
      error.status = res.status;
      error.code = errData?.error?.code;
      throw error;
    }

    const json = await res.json();
    return json.data;
  }

  // Auth
  public async register(email: string, password: string, full_name: string) {
    const res = await this.request<{ token: string; user: any }>('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, password, full_name }),
    });
    this.setToken(res.token);
    return res;
  }

  public async login(email: string, password: string) {
    const res = await this.request<{ token: string; user: any }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
    this.setToken(res.token);
    return res;
  }

  public async getMe() {
    return this.request<{ user: any }>('/auth/me');
  }

  public async logout() {
    try {
      await this.request('/auth/logout', { method: 'POST' });
    } catch (e) {
      console.warn('Backend logout failed or offline:', e);
    } finally {
      this.clearToken();
    }
  }

  // Profile
  public async getProfile() {
    return this.request<{ profile: UserProfile }>('/profile');
  }

  public async updateProfile(profileData: Partial<UserProfile>) {
    return this.request<{ profile: UserProfile }>('/profile', {
      method: 'PUT',
      body: JSON.stringify(profileData),
    });
  }

  // Documents
  public async uploadDocument(file: File, category: DocumentCategory, displayName?: string) {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('category', category);
    if (displayName) formData.append('display_name', displayName);

    return this.request<{ document: VaultDocument }>('/documents', {
      method: 'POST',
      body: formData,
    });
  }

  public async listDocuments() {
    return this.request<{ documents: VaultDocument[] }>('/documents');
  }

  public async deleteDocument(id: string) {
    return this.request<{ success: boolean; message: string }>(`/documents/${id}`, {
      method: 'DELETE',
    });
  }

  public getDocumentDownloadUrl(id: string): string {
    return `${API_BASE_URL}/documents/${id}`;
  }

  // Applications
  public async listApplications() {
    return this.request<{ applications: DemoApplication[] }>('/applications');
  }

  public async getApplication(id: string) {
    return this.request<{ application: DemoApplication }>(`/applications/${id}`);
  }

  public async getApplicationReadiness(id: string) {
    return this.request<{ readiness: ApplicationReadiness }>(`/applications/${id}/readiness`);
  }

  // Consent Requests
  public async createConsentRequest(data: {
    application_id: string;
    recipient_id: string;
    purpose: string;
    requested_fields: string[];
    requested_document_categories: string[];
  }) {
    return this.request<{ request: ConsentRequest }>('/consent-requests', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  public async getConsentRequest(id: string) {
    return this.request<{ request: ConsentRequest }>(`/consent-requests/${id}`);
  }

  public async grantConsent(
    id: string,
    selectedFields: string[],
    selectedDocumentIds: string[],
    expiresAt?: string | null
  ) {
    return this.request<{ consent: ConsentRecord }>(`/consent-requests/${id}/grant`, {
      method: 'POST',
      body: JSON.stringify({
        selected_fields: selectedFields,
        selected_document_ids: selectedDocumentIds,
        expires_at: expiresAt,
      }),
    });
  }

  public async denyConsent(id: string) {
    return this.request<{ success: boolean; message: string }>(`/consent-requests/${id}/deny`, {
      method: 'POST',
    });
  }

  // Consents
  public async listConsents() {
    return this.request<{ consents: ConsentRecord[] }>('/consents');
  }

  public async revokeConsent(id: string) {
    return this.request<{ success: boolean; message: string }>(`/consents/${id}/revoke`, {
      method: 'POST',
    });
  }

  // Activity
  public async getActivityLogs() {
    return this.request<{ logs: AccessLogEntry[] }>('/activity');
  }

  // Third-Party Simulated Retrieval API
  public async thirdPartyGetProfile(consentId: string, recipientId: string) {
    return this.request<{ profile: Partial<UserProfile> }>(`/third-party/consents/${consentId}/profile`, {
      headers: {
        'x-recipient-id': recipientId,
      },
    });
  }

  public getThirdPartyDocumentDownloadUrl(consentId: string, documentId: string, recipientId: string): string {
    return `${API_BASE_URL}/third-party/consents/${consentId}/documents/${documentId}?recipientId=${encodeURIComponent(recipientId)}`;
  }
}

export const api = new ApiClient();
