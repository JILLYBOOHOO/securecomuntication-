import { Component, OnDestroy, OnInit, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { Subscription } from 'rxjs';
import {
  DecryptedMessageResponse,
  SecureMessageService,
} from '../../services/secure-message.service';

type PortalViewState =
  | 'loading'
  | 'missing-id'
  | 'not-found'
  | 'activate'
  | 'signin'
  | 'unlocked'
  | 'burned';

@Component({
  selector: 'app-secure-portal',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink],
  templateUrl: './secure-portal.component.html',
  styleUrl: './secure-portal.component.css',
})
export class SecurePortalComponent implements OnInit, OnDestroy {
  private readonly route = inject(ActivatedRoute);
  private readonly secureMessageService = inject(SecureMessageService);
  private routeSub?: Subscription;
  private copyTimer?: ReturnType<typeof setTimeout>;

  viewState: PortalViewState = 'loading';
  messageId = '';
  inviteToken = '';
  expiresAt = '';

  email = '';
  password = '';
  submitting = false;
  errorMessage = '';

  decryptedMessage: DecryptedMessageResponse | null = null;
  secretRevealed = false;
  copied = false;
  confirmingBurn = false;
  burning = false;

  ngOnInit(): void {
    this.routeSub = this.route.queryParamMap.subscribe((params) => {
      this.messageId = (params.get('id') || '').trim();
      this.inviteToken = (params.get('token') || '').trim();
      this.resetTransientState();

      if (!this.messageId) {
        this.viewState = 'missing-id';
        return;
      }

      this.checkMessageStatus();
    });
  }

  ngOnDestroy(): void {
    this.routeSub?.unsubscribe();
    if (this.copyTimer) {
      clearTimeout(this.copyTimer);
    }
  }

  private resetTransientState(): void {
    this.errorMessage = '';
    this.submitting = false;
    this.decryptedMessage = null;
    this.secretRevealed = false;
    this.copied = false;
    this.confirmingBurn = false;
    this.burning = false;
    this.password = '';
  }

  checkMessageStatus(): void {
    this.viewState = 'loading';
    this.errorMessage = '';

    this.secureMessageService.getStatus(this.messageId).subscribe({
      next: (status) => {
        if (!status.exists) {
          this.viewState = 'not-found';
          return;
        }
        this.expiresAt = status.expiresAt;
        this.viewState = status.isActivated ? 'signin' : 'activate';
      },
      error: (err: HttpErrorResponse) => {
        if (err.status === 404) {
          this.viewState = 'not-found';
          return;
        }
        this.errorMessage =
          err.error?.error || 'Unable to verify message status. Please try again.';
        this.viewState = 'not-found';
      },
    });
  }

  onActivateSubmit(): void {
    if (this.submitting) {
      return;
    }

    const cleanEmail = this.email.trim();
    if (!cleanEmail || !this.password) {
      this.errorMessage = 'Please enter your email address and create a portal password.';
      return;
    }
    if (!this.inviteToken) {
      this.errorMessage =
        'Activation token is missing from this URL. Please open the full link sent to your email.';
      return;
    }

    this.submitting = true;
    this.errorMessage = '';

    this.secureMessageService
      .activate({
        id: this.messageId,
        token: this.inviteToken,
        email: cleanEmail,
        password: this.password,
      })
      .subscribe({
        next: (response) => {
          this.submitting = false;
          this.password = '';
          this.decryptedMessage = response;
          this.expiresAt = response.expiresAt;
          this.secretRevealed = false;
          this.viewState = 'unlocked';
        },
        error: (err: HttpErrorResponse) => {
          this.submitting = false;
          if (err.status === 409) {
            this.errorMessage =
              err.error?.error ||
              'This message has already been activated. Please sign in with your password.';
            this.viewState = 'signin';
            return;
          }
          this.errorMessage =
            err.error?.error || 'Failed to activate message. Check your email and invite link.';
        },
      });
  }

  onUnlockSubmit(): void {
    if (this.submitting) {
      return;
    }

    const cleanEmail = this.email.trim();
    if (!cleanEmail || !this.password) {
      this.errorMessage = 'Please enter both your email address and portal password.';
      return;
    }

    this.submitting = true;
    this.errorMessage = '';

    this.secureMessageService
      .unlock({
        id: this.messageId,
        email: cleanEmail,
        password: this.password,
      })
      .subscribe({
        next: (response) => {
          this.submitting = false;
          this.password = '';
          this.decryptedMessage = response;
          this.expiresAt = response.expiresAt;
          this.secretRevealed = false;
          this.viewState = 'unlocked';
        },
        error: (err: HttpErrorResponse) => {
          this.submitting = false;
          if (err.status === 404) {
            this.viewState = 'not-found';
            return;
          }
          this.errorMessage =
            err.error?.error || 'Invalid email address or portal password.';
        },
      });
  }

  toggleSecretVisibility(): void {
    this.secretRevealed = !this.secretRevealed;
  }

  get maskedSecret(): string {
    const raw = this.decryptedMessage?.secretText || '';
    const dotCount = Math.min(Math.max(raw.length, 24), 48);
    return '•'.repeat(dotCount);
  }

  async copySecret(): Promise<void> {
    const text = this.decryptedMessage?.secretText;
    if (!text) {
      return;
    }

    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      document.body.removeChild(textarea);
    }

    this.copied = true;
    if (this.copyTimer) {
      clearTimeout(this.copyTimer);
    }
    this.copyTimer = setTimeout(() => {
      this.copied = false;
    }, 2500);
  }

  requestBurnConfirmation(): void {
    this.confirmingBurn = true;
    this.errorMessage = '';
  }

  cancelBurn(): void {
    this.confirmingBurn = false;
  }

  confirmBurnMessage(): void {
    if (this.burning || !this.decryptedMessage) {
      return;
    }

    this.burning = true;
    this.errorMessage = '';

    this.secureMessageService
      .burnMessage(this.messageId, this.decryptedMessage.burnToken)
      .subscribe({
        next: () => {
          this.burning = false;
          this.confirmingBurn = false;
          this.decryptedMessage = null;
          this.viewState = 'burned';
        },
        error: (err: HttpErrorResponse) => {
          this.burning = false;
          this.errorMessage =
            err.error?.error || 'Failed to delete message. Please try again.';
        },
      });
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
