// Minimal history-API router.
//
// Pages inside a project live under /p/<project>/... . Links and navigate()
// may use the short form (/configs/dev/api.env); it gets the current
// project's prefix. route.path is the path without the prefix.

const projectPages = ['/overview', '/configs', '/compare', '/collections', '/approvals', '/signing', '/fleet'];

/** A hand-typed or cut-off URL can hold a broken % sequence; show it as it is. */
function decode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function split(pathname: string): { project: string; path: string } {
  const m = pathname.match(/^\/p\/([^/]+)(\/.*)?$/);
  if (!m) return { project: '', path: pathname };
  return { project: decode(m[1]), path: m[2] && m[2] !== '/' ? m[2] : '/overview' };
}

const first = split(location.pathname);
export const route = $state({ path: first.path, project: first.project, search: location.search });

let currentProject = first.project;
/** Set the project used to expand short links (called by the app when it changes). */
export function setRouteProject(name: string) {
  currentProject = name;
}

export function isProjectPath(path: string) {
  return projectPages.some((p) => path === p || path.startsWith(p + '/') || path.startsWith(p + '?'));
}

/** Expand a short project page link to /p/<project>/... */
export function href(to: string, project = currentProject): string {
  return project && isProjectPath(to) ? `/p/${encodeURIComponent(project)}${to}` : to;
}

function sync() {
  const s = split(location.pathname);
  route.path = s.path;
  route.project = s.project;
  route.search = location.search;
}
window.addEventListener('popstate', sync);

export function navigate(to: string, replace = false) {
  to = href(to);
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
      if (s[i] !== undefined) out[p[i].slice(1, -1)] = decode(s[i]);
      continue;
    }
    if (s[i] === undefined) return null;
    if (p[i].startsWith(':')) out[p[i].slice(1)] = decode(s[i]);
    else if (p[i] !== s[i]) return null;
  }
  return s.length <= p.length ? out : null;
}

/** use:link on <a href> for client-side navigation */
export function link(node: HTMLAnchorElement) {
  const onClick = (e: MouseEvent) => {
    const h = node.getAttribute('href');
    if (!h || !h.startsWith('/') || node.target || e.button === 2) return; // a right click opens the menu
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) {
      // Modified/middle clicks open a new tab: give it the full project URL.
      if (isProjectPath(h) && !e.defaultPrevented) {
        e.preventDefault();
        window.open(href(h), '_blank');
      }
      return;
    }
    e.preventDefault();
    navigate(h);
  };
  node.addEventListener('click', onClick);
  node.addEventListener('auxclick', onClick);
  return { destroy: () => { node.removeEventListener('click', onClick); node.removeEventListener('auxclick', onClick); } };
}
