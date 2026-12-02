import { Component, OnDestroy, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpErrorResponse } from '@angular/common/http';
import {
  SecureMessageService,
  SendMessageResponse,
} from '../../services/secure-message.service';

interface ExpirationOption {
  label: string;
  days: number;
}

@Component({
  selector: 'app-admin-send-secret',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './admin-send-secret.component.html',
  styleUrl: './admin-send-secret.component.css',
})
export class AdminSendSecretComponent implements OnDestroy {
  private readonly secureMessageService = inject(SecureMessageService);
  private copyTimer?: ReturnType<typeof setTimeout>;

  readonly expirationOptions: ExpirationOption[] = [
    { label: '24 Hours (1 day)', days: 1 },
    { label: '7 Days', days: 7 },
    { label: '30 Days', days: 30 },
    { label: '76 Days', days: 76 },
  ];

  adminSecret = '';
  showAdminSecret = false;

  recipientEmail = '';
  subject = '';
  secretText = '';
  expiresInDays = 7;

  submitting = false;
  errorMessage = '';
  sentResult: SendMessageResponse | null = null;
  copiedLink = false;

  ngOnDestroy(): void {
    if (this.copyTimer) {
      clearTimeout(this.copyTimer);
    }
  }

  toggleAdminKeyVisibility(): void {
    this.showAdminSecret = !this.showAdminSecret;
  }

  onSubmit(): void {
    if (this.submitting) {
      return;
    }

    if (!this.adminSecret.trim()) {
      this.errorMessage = 'Admin Secret Key is required to authorize sending.';
      return;
    }
    if (!this.recipientEmail.trim() || !this.subject.trim() || !this.secretText.trim()) {
      this.errorMessage = 'Please complete recipient email, subject, and secret message.';
      return;
    }

    this.submitting = true;
    this.errorMessage = '';
    this.sentResult = null;
    this.copiedLink = false;

    this.secureMessageService
      .sendMessage(this.adminSecret.trim(), {
        recipientEmail: this.recipientEmail.trim(),
        subject: this.subject.trim(),
        secretText: this.secretText,
        expiresInDays: Number(this.expiresInDays),
      })
      .subscribe({
        next: (response) => {
          this.submitting = false;
          this.sentResult = response;
          this.secretText = '';
        },
        error: (err: HttpErrorResponse) => {
          this.submitting = false;
          this.errorMessage =
            err.error?.error ||
            'Failed to encrypt and send secure message. Verify your Admin Secret Key and server configuration.';
        },
      });
  }

  async copyPortalLink(): Promise<void> {
    const link = this.sentResult?.portalLink;
    if (!link) {
      return;
    }

    try {
      await navigator.clipboard.writeText(link);
    } catch {
      const input = document.createElement('input');
      input.value = link;
      document.body.appendChild(input);
      input.select();
      document.execCommand('copy');
      document.body.removeChild(input);
    }

    this.copiedLink = true;
    if (this.copyTimer) {
      clearTimeout(this.copyTimer);
    }
    this.copyTimer = setTimeout(() => {
      this.copiedLink = false;
    }, 2500);
  }

  resetForAnother(): void {
    this.sentResult = null;
    this.recipientEmail = '';
    this.subject = '';
    this.secretText = '';
    this.errorMessage = '';
    this.copiedLink = false;
  }

  formatExpiry(isoDate: string): string {
    if (!isoDate) {
      return '';
    }
    const date = new Date(isoDate);
    if (Number.isNaN(date.getTime())) {
      return isoDate;
    }
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(date);
  }
}
