import { api, setApiProject, setCsrf, type Env, type Feature, type FeatureName, type FeaturesResponse, type LicenseResponse, type LicenseStatus, type Me, type Project } from './api';
import { setRouteProject } from './router.svelte';

// ---- session ----
export const session = $state<{ me: Me | null; loaded: boolean }>({ me: null, loaded: false });

export function setMe(me: Me | null) {
  session.me = me;
  setCsrf(me?.csrf ?? '');
}

export async function loadMe() {
  try {
    setMe(await api.get<Me>('/v1/auth/me'));
  } catch {
    setMe(null);
  } finally {
    session.loaded = true;
  }
}

export const can = (perm: string) => !!session.me?.can[perm];

// ---- optional features (Settings → Features) ----
export const features = $state<{ map: Partial<Record<FeatureName, Feature>>; config: FeaturesResponse['config'] }>({ map: {}, config: undefined });

export async function loadFeatures() {
  const r = await api.get<FeaturesResponse>('/v1/features');
  features.map = r.features;
  features.config = r.config;
}

/** Whether a feature is on. The server decides; this only hides what it would refuse. */
export const featureOn = (name: FeatureName) => features.map[name]?.on !== false;

// ---- license (for the banner and Settings → License) ----
export const license = $state<{ status: LicenseStatus | null; message: string }>({ status: null, message: '' });

export async function loadLicense() {
  try {
    setLicense(await api.get<LicenseResponse>('/v1/license'));
  } catch {
    /* the banner is optional */
  }
}

export function setLicense(r: LicenseResponse | null) {
  license.status = r?.license ?? null;
  license.message = r?.message ?? '';
}

// ---- projects ----
export const projects = $state<{ list: Project[]; current: string; loaded: boolean }>({
  list: [],
  current: localStorage.getItem('ceci-project') ?? '',
  loaded: false,
});

export async function loadProjects() {
  projects.list = await api.get<Project[]>('/v1/projects');
  projects.loaded = true;
  if (!projects.list.some((p) => p.name === projects.current)) setProject(projects.list[0]?.name ?? '');
}

/** Make name the current project: API calls and short links use it. */
export function setProject(name: string) {
  projects.current = name;
  setApiProject(name || 'default');
  setRouteProject(name);
  if (name) localStorage.setItem('ceci-project', name);
}
setProject(projects.current);

export const currentProject = () => projects.list.find((p) => p.name === projects.current);
export const projectTitle = (name: string) => projects.list.find((p) => p.name === name)?.title || name;

// ---- environments (of the current project) ----
export const envs = $state<{ list: Env[] }>({ list: [] });

export async function loadEnvs() {
  envs.list = await api.get<Env[]>('/v1/envs');
}

export const envByName = (name: string) => envs.list.find((e) => e.name === name);

// ---- ui ----
const storedTheme = localStorage.getItem('ceci-theme');
export const ui = $state({
  theme: storedTheme === 'light' ? 'light' : 'dark',
  paletteOpen: false,
  newProjectOpen: false,
  activeEnv: '' as string, // env currently being viewed/edited (tints the top bar)
});

export function toggleTheme() {
  ui.theme = ui.theme === 'dark' ? 'light' : 'dark';
  localStorage.setItem('ceci-theme', ui.theme);
}

// ---- toasts ----
export type Toast = { id: number; msg: string; kind: 'ok' | 'err' | 'info'; action?: { label: string; fn: () => void } };
export const toasts = $state<Toast[]>([]);
let tid = 0;

export function toast(msg: string, kind: Toast['kind'] = 'ok', action?: Toast['action'], ms = 4500) {
  const id = ++tid;
  toasts.push({ id, msg, kind, action });
  setTimeout(() => dismiss(id), action ? 8000 : ms);
}
export function dismiss(id: number) {
  const i = toasts.findIndex((t) => t.id === id);
  if (i >= 0) toasts.splice(i, 1);
}
export function toastError(e: unknown) {
  toast(e instanceof Error ? e.message : String(e), 'err');
}

// ---- dialogs (confirm / prompt) ----
export type DialogOpts = {
  title: string;
  message?: string;
  confirm?: string;
  danger?: boolean;
  input?: { label: string; placeholder?: string; required?: boolean; match?: string; value?: string };
};
type DialogState = DialogOpts & { resolve: (v: string | null) => void };
export const dialog = $state<{ current: DialogState | null }>({ current: null });

/** Resolves to the input value ('' when no input) or null when cancelled. */
export function ask(opts: DialogOpts): Promise<string | null> {
  return new Promise((resolve) => {
    dialog.current = { ...opts, resolve };
  });
}

/** Ask for a reason when the environment is protected; returns '' when not needed, null when cancelled. */
export async function reasonFor(envName: string, what: string): Promise<string | null> {
  const env = envByName(envName);
  if (!env?.protected) return '';
  return ask({
    title: `${envName} is protected`,
    message: `Changes to ${envName} need a reason. It is stored in the audit log.`,
    confirm: what,
    input: { label: 'Reason', placeholder: 'e.g. rotate API key after incident #42', required: true },
  });
}
