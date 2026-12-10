import type { Cert, CertStatus } from './api';

const DAY = 86_400_000;

export const statusClass: Record<CertStatus, string> = { ok: 'ok', warning: 'warn', critical: 'err', expired: 'err', revoked: '' };

export const statusLabel: Record<CertStatus, string> = {
  ok: 'valid',
  warning: '< 30 days',
  critical: '< 7 days',
  expired: 'expired',
  revoked: 'revoked',
};

/** "in 84 days", "in 5 h", "3 days ago" */
export function expiresIn(notAfter: number, now = Date.now()): string {
  const ms = notAfter - now;
  const abs = Math.abs(ms);
  const v = abs >= 2 * DAY ? `${Math.floor(abs / DAY)} days` : abs >= DAY ? '1 day' : `${Math.max(1, Math.round(abs / 3_600_000))} h`;
  return ms >= 0 ? `in ${v}` : `${v} ago`;
}

/** Share of the lifetime already used, 0..1. */
export function used(c: Pick<Cert, 'not_before' | 'not_after'>, now = Date.now()): number {
  const life = c.not_after - c.not_before;
  if (life <= 0) return 1;
  return Math.min(1, Math.max(0, (now - c.not_before) / life));
}

export function date(ms: number): string {
  return new Date(ms).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function names(c: Cert): string[] {
  return [...c.info.dns, ...c.info.ips];
}

export const profileLabel: Record<string, string> = {
  server: 'server',
  client: 'client',
  'server+client': 'server + client',
  root: 'root CA',
  intermediate: 'intermediate CA',
};

/** Pretty-print a hex fingerprint as AB:CD:… */
export function colonHex(h: string): string {
  return (h.match(/.{1,2}/g) ?? []).join(':').toUpperCase();
}

/** Starts a browser download of a same-origin URL. */
export function fetchFile(path: string) {
  const a = document.createElement('a');
  a.href = path;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
}
