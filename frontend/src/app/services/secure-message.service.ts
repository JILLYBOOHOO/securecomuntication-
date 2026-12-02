import { Injectable, inject } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Observable } from 'rxjs';

export interface MessageStatusResponse {
  exists: boolean;
  isActivated: boolean;
  expiresAt: string;
}

export interface DecryptedMessageResponse {
  subject: string;
  secretText: string;
  expiresAt: string;
  burnToken: string;
}

export interface SendMessageRequest {
  recipientEmail: string;
  subject: string;
  secretText: string;
  expiresInDays: number;
}

export interface SendMessageResponse {
  id: number;
  portalLink: string;
  expiresAt: string;
  emailSent: boolean;
  dryRun?: boolean;
}

export interface DeleteMessageResponse {
  deleted: boolean;
  id: number;
  message: string;
}

@Injectable({
  providedIn: 'root',
})
export class SecureMessageService {
  private readonly http = inject(HttpClient);
  private readonly apiBase = '/api/secure-messages';

  getStatus(id: string): Observable<MessageStatusResponse> {
    return this.http.get<MessageStatusResponse>(
      `${this.apiBase}/status/${encodeURIComponent(id)}`
    );
  }

  activate(payload: {
    id: string;
    token: string;
    email: string;
    password: string;
  }): Observable<DecryptedMessageResponse> {
    return this.http.post<DecryptedMessageResponse>(
      `${this.apiBase}/activate`,
      payload
    );
  }

  unlock(payload: {
    id: string;
    email: string;
    password: string;
  }): Observable<DecryptedMessageResponse> {
    return this.http.post<DecryptedMessageResponse>(
      `${this.apiBase}/unlock`,
      payload
    );
  }

  burnMessage(id: string, burnToken: string): Observable<DeleteMessageResponse> {
    const headers = new HttpHeaders({
      'x-burn-token': burnToken,
    });
    return this.http.delete<DeleteMessageResponse>(
      `${this.apiBase}/${encodeURIComponent(id)}`,
      { headers }
    );
  }

  sendMessage(
    adminKey: string,
    payload: SendMessageRequest
  ): Observable<SendMessageResponse> {
    const headers = new HttpHeaders({
      'x-admin-key': adminKey,
    });
    return this.http.post<SendMessageResponse>(`${this.apiBase}/send`, payload, {
      headers,
    });
  }
}
