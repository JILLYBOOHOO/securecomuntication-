import { Routes } from '@angular/router';
import { SecurePortalComponent } from './pages/secure-portal/secure-portal.component';
import { AdminSendSecretComponent } from './pages/admin-send-secret/admin-send-secret.component';

export const routes: Routes = [
  {
    path: 'secure-portal',
    component: SecurePortalComponent,
    title: 'Secure Portal — Unlock Your Secure Message',
  },
  {
    path: 'admin/send-secret',
    component: AdminSendSecretComponent,
    title: 'Secure Portal — Admin Send Secret',
  },
  {
    path: '',
    redirectTo: 'secure-portal',
    pathMatch: 'full',
  },
  {
    path: '**',
    redirectTo: 'secure-portal',
  },
];
