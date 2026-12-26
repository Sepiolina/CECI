export function ago(ms: number | null | undefined, now = Date.now()): string {
  if (!ms) return '—';
  const s = Math.round((now - ms) / 1000);
  if (s < 5) return 'just now';
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)}d ago`;
  return new Date(ms).toLocaleDateString();
}

export function stamp(ms: number): string {
  const d = new Date(ms);
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

/** Remaining time until ms as "3h 12m", "45s", or "expired". */
export function remaining(ms: number | null, now = Date.now()): string {
  if (ms === null) return '∞';
  let s = Math.floor((ms - now) / 1000);
  if (s <= 0) return 'expired';
  const d = Math.floor(s / 86400);
  s -= d * 86400;
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  s -= m * 60;
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${s}s`;
  return `${s}s`;
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function preview(v: unknown, max = 80): string {
  let s = typeof v === 'string' ? v : JSON.stringify(v);
  if (s === undefined) return '';
  s = s.replace(/\s+/g, ' ');
  return s.length > max ? s.slice(0, max) + '…' : s;
}

export async function copy(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return copyOldWay(text);
  }
}

// Browsers offer navigator.clipboard only on https:// and localhost. On a plain
// http:// address in the home network this older way still works.
function copyOldWay(text: string): boolean {
  const back = document.activeElement as HTMLElement | null;
  const el = document.createElement('textarea');
  el.value = text;
  el.readOnly = true;
  el.style.cssText = 'position:fixed;top:0;left:0;opacity:0';
  document.body.append(el);
  el.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {}
  el.remove();
  back?.focus();
  return ok;
}

export function download(name: string, content: string | Blob, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const formats = ['dotenv', 'json', 'yaml', 'toml', 'text'];

export function guessFormat(name: string): string {
  const n = name.toLowerCase();
  if (n.endsWith('.json')) return 'json';
  if (n.endsWith('.yaml') || n.endsWith('.yml')) return 'yaml';
  if (n.endsWith('.toml')) return 'toml';
  if (n.endsWith('.env') || n.startsWith('.env')) return 'dotenv';
  return 'text';
}

const mac = /Mac|iPhone|iPad/.test(navigator.platform);
/** How this computer writes the shortcut: "⌘K" on a Mac, "Ctrl K" elsewhere. */
export const keyLabel = (key: string) => (mac ? '⌘' : 'Ctrl ') + key;

export function shortcut(e: KeyboardEvent, key: string): boolean {
  return (e.metaKey || e.ctrlKey) && e.key.toLowerCase() === key;
}
