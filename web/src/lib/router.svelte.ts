// Minimal history-API router.

export const route = $state({ path: location.pathname, search: location.search });

function sync() {
  route.path = location.pathname;
  route.search = location.search;
}
window.addEventListener('popstate', sync);

export function navigate(to: string, replace = false) {
  if (to === location.pathname + location.search) return;
  if (replace) history.replaceState(null, '', to);
  else history.pushState(null, '', to);
  sync();
  window.scrollTo(0, 0);
}

export function query(): URLSearchParams {
  return new URLSearchParams(route.search);
}

export function setQuery(params: Record<string, string | null>) {
  const u = new URLSearchParams(location.search);
  for (const [k, v] of Object.entries(params)) {
    if (v === null || v === '') u.delete(k);
    else u.set(k, v);
  }
  const s = u.toString();
  navigate(location.pathname + (s ? '?' + s : ''), true);
}

/** match('/configs/:env/:name', path) -> { env, name } | null */
export function match(pattern: string, path: string): Record<string, string> | null {
  const p = pattern.split('/').filter(Boolean);
  const s = path.split('/').filter(Boolean);
  const out: Record<string, string> = {};
  for (let i = 0; i < p.length; i++) {
    if (p[i].endsWith('?')) {
      if (s[i] !== undefined) out[p[i].slice(1, -1)] = decodeURIComponent(s[i]);
      continue;
    }
    if (s[i] === undefined) return null;
    if (p[i].startsWith(':')) out[p[i].slice(1)] = decodeURIComponent(s[i]);
    else if (p[i] !== s[i]) return null;
  }
  return s.length <= p.length ? out : null;
}

/** use:link on <a href> for client-side navigation */
export function link(node: HTMLAnchorElement) {
  const onClick = (e: MouseEvent) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const href = node.getAttribute('href');
    if (!href || !href.startsWith('/') || node.target) return;
    e.preventDefault();
    navigate(href);
  };
  node.addEventListener('click', onClick);
  return { destroy: () => node.removeEventListener('click', onClick) };
}
