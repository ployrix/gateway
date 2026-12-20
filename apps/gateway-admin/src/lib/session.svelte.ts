import { api, onReauth, onUnauthorized, setCsrfToken, getCsrfToken } from './api';
import type { Me, Permission } from './types';

export type Phase = 'loading' | 'setup' | 'login' | 'mfa' | 'enroll' | 'app';

class SessionState {
  phase = $state<Phase>('loading');
  me = $state<Me | null>(null);
  emailRecovery = $state(false);
  error = $state('');

  can = (p: Permission) => this.me?.permissions.includes(p) ?? false;

  constructor() {
    onUnauthorized(() => void this.load());
  }

  /** Decides which screen to show from the server's view of this browser. */
  async load() {
    try {
      const s = await api.authState();
      this.emailRecovery = s.email_recovery;
      this.error = '';
      if (s.needs_setup) {
        setCsrfToken(null);
        this.me = null;
        this.phase = 'setup';
      } else if (s.session.signed_in) {
        this.me = await api.me();
        this.phase = 'app';
      } else {
        this.me = null;
        // Half-signed-in browsers can only go on if this page still holds the CSRF token.
        const next = s.session.next;
        this.phase = getCsrfToken() && (next === 'mfa' || next === 'enroll') ? next : 'login';
      }
    } catch (e) {
      this.error = e instanceof Error ? e.message : String(e);
      this.phase = 'login';
    }
  }

  /** After a step that returns `next` ("mfa" or "enroll"). */
  step(next: string) {
    this.phase = next === 'mfa' ? 'mfa' : next === 'enroll' ? 'enroll' : 'login';
  }

  async signedIn() {
    this.me = await api.me();
    this.phase = 'app';
  }

  async signOut() {
    try {
      await api.logout();
    } finally {
      this.me = null;
      this.phase = 'login';
    }
  }
}

export const session = new SessionState();

/** The reauth dialog registers itself here (see PasswordPrompt). */
export const reauthRequest = $state<{ open: boolean; resolve: ((ok: boolean) => void) | null }>({ open: false, resolve: null });
onReauth(
  () =>
    new Promise<boolean>((resolve) => {
      reauthRequest.resolve = resolve;
      reauthRequest.open = true;
    }),
);
