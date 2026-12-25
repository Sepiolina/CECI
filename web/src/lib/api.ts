// Thin client for the CECI REST API (same API that services use).

export class ApiError extends Error {
  status: number;
  body: Record<string, any>;
  constructor(status: number, message: string, body: Record<string, any> = {}) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

let csrf = '';
let onUnauthorized: () => void = () => {};

// Paths that belong to a project. The UI calls them without a project
// (`/v1/envs/prod/...`) and the client adds the current one.
let project = 'default';
const projectPaths = ['/v1/envs', '/v1/configs', '/v1/compare', '/v1/collections', '/v1/events', '/v1/changes', '/v1/signing', '/v1/hosts', '/v1/fleet-tokens'];

export function setApiProject(name: string) {
  project = name;
}
export function scoped(path: string): string {
  return projectPaths.some((p) => path === p || path.startsWith(p + '/') || path.startsWith(p + '?'))
    ? `/v1/projects/${encodeURIComponent(project)}` + path.slice(3)
    : path;
}

export function setCsrf(token: string) {
  csrf = token;
}
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

type Opts = { headers?: Record<string, string>; raw?: boolean; blob?: boolean; allProjects?: boolean };

async function request<T = any>(method: string, path: string, body?: unknown, opts: Opts = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json', ...opts.headers };
  const form = typeof FormData !== 'undefined' && body instanceof FormData;
  if (body !== undefined && !form) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf;
  if (!opts.allProjects) path = scoped(path);
  const res = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : form ? (body as FormData) : JSON.stringify(body),
  });
  if (res.status === 401 && !path.startsWith('/v1/auth/login') && !path.startsWith('/v1/auth/passkey/login/')) {
    onUnauthorized();
  }
  if (!res.ok) {
    let msg = res.statusText;
    let p: Record<string, any> = {};
    try {
      p = await res.json();
      msg = p.detail || p.title || msg;
    } catch {
      /* not json */
    }
    throw new ApiError(res.status, msg, p);
  }
  if (opts.blob) return (await res.blob()) as T;
  if (opts.raw) return (await res.text()) as T;
  if (res.status === 204) return undefined as T;
  const etag = res.headers.get('ETag');
  const data = await res.json();
  if (etag && data && typeof data === 'object' && !Array.isArray(data)) {
    Object.defineProperty(data, '_etag', { value: etag, enumerable: false });
  }
  const next = res.headers.get('X-Next-Cursor');
  if (next !== null && Array.isArray(data)) {
    Object.defineProperty(data, '_next', { value: next, enumerable: false });
  }
  return data as T;
}

export const api = {
  get: <T = any>(p: string, o?: Opts) => request<T>('GET', p, undefined, o),
  post: <T = any>(p: string, b?: unknown, o?: Opts) => request<T>('POST', p, b ?? {}, o),
  put: <T = any>(p: string, b?: unknown, o?: Opts) => request<T>('PUT', p, b, o),
  patch: <T = any>(p: string, b?: unknown, o?: Opts) => request<T>('PATCH', p, b, o),
  del: <T = any>(p: string, o?: Opts) => request<T>('DELETE', p, undefined, o),
};

export const enc = encodeURIComponent;
/** The next-page cursor of a paged list answer ('' on the last page). */
export const nextCursor = (list: unknown): string => ((list as { _next?: string })?._next ?? '');
export const q = (params: Record<string, string | number | undefined | null>) => {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') u.set(k, String(v));
  const s = u.toString();
  return s ? '?' + s : '';
};

// ---- types ----
export type ProjectEnv = { name: string; color: string; protected: boolean };
export type Project = { id: number; name: string; title: string; description: string; color: string; position: number; created_at: number; envs: ProjectEnv[]; configs: number; collections: number; services: string[] };
export type Binding = { role: string; scope: string };
export type Principal = { id: number; kind: string; name: string; display_name: string; auth_method: string; bindings: Binding[]; setup_only?: boolean };
export type Me = { principal: Principal; csrf?: string; can: Record<string, boolean>; totp?: { enabled: boolean; required: boolean } };
export type Passkey = { id: number; name: string; origin: string; synced: boolean; created_at: number; last_used_at: number | null };
export type NetPolicy = { allow_cidrs: string[]; deny_cidrs: string[]; require_mtls: boolean; auto_map_cidrs?: string[] };
export type Env = { id: number; name: string; color: string; protected: boolean; position: number; created_at: number; configs: number; collections: number; network_policy?: NetPolicy; four_eyes?: boolean };
export type ConfigFile = { id: number; project: string; env: string; name: string; format: string; secret_keys: string[]; interpolate: boolean; head_version: number; size: number; sha256: string; created_at: number; updated_at: number; updated_by: string };
export type ConfigVersion = { version: number; sha256: string; size: number; author: string; message: string; created_at: number };
export type Collection = { id: number; project: string; env: string; name: string; mode: 'persistent' | 'expiring' | 'mixed'; default_ttl: string; max_ttl: string; value_type: 'json' | 'string' | 'bytes'; encrypted: boolean; audit_reads: string; description: string; created_at: number; keys: number; rls?: RLS | null };
export type RLS = { read?: string; create?: string; write?: string; delete?: string };
export type Item = { key: string; value?: any; rev: number; labels: Record<string, string>; owner: string; access: 'shared' | 'private'; expires_at: number | null; created_at: number; updated_at: number };
export type AuditEvent = { id: number; ts: number; class: string; request_id: string; actor_id: number; actor_name: string; actor_kind: string; auth_method: string; ip: string; user_agent: string; action: string; resource: string; env: string; outcome: string; reason: string; detail?: Record<string, any>; count: number; prev_hash: string; hash: string };
export type FeatureName = 'passkeys' | 'backup_downloads' | 'acme' | 'code_signing' | 'fleet';
export type Feature = { on: boolean; fixed: boolean; in_use?: number };
export type FeaturesResponse = { features: Record<FeatureName, Feature>; config?: Record<'oidc' | 'totp_required' | 'mtls' | 'backups' | 'metrics', boolean> };
export type LicenseState = 'unlicensed' | 'not_yet_valid' | 'active' | 'grace' | 'expired';
export type LicenseStatus = {
  state: LicenseState; reason?: string; license_id?: string; customer?: string; customer_id?: string;
  issued_at?: number; not_before?: number; not_after?: number; grace_period_days: number; grace_end?: number; days_left: number;
  features: string[]; max_agents: number; seats_used: number | null; instance?: string; notes?: string; sha256?: string;
  vendor_key_ids?: string[]; uploaded_by?: string; uploaded_at?: number; trust_source: 'built-in' | 'config' | 'none';
  trusted_key_ids: string[]; now: number; clock_skew: boolean; clock_high_water: number;
};
export type LicenseResponse = { license: LicenseStatus; message: string };
export type LicenseHistoryRow = { id: number; license_id: string; customer: string; sha256: string; vendor_key_ids: string[]; issued_at: number; not_before: number; not_after: number; grace_period_days: number; active: boolean; uploaded_by: string; uploaded_at: number; replaced_at: number | null };
export type AuditSettings = { reads: string; read_sample_window: string; retention_events: string; retention_reads: string; max_rows: number };
export type PrincipalInfo = { id: number; kind: string; name: string; display_name: string; disabled: boolean; created_at: number; bindings: Binding[]; has_password: boolean; group_bindings?: Binding[]; groups?: string[]; oidc?: boolean };
export type Perm = 'read' | 'reveal' | 'write' | 'admin' | 'audit' | 'use' | 'sign';
export type RoleInfo = { name: string; description: string; perms: Perm[]; builtin: boolean; bindings: number; created_by: string; created_at: number; updated_by: string; updated_at: number };
export type TokenInfo = { id: string; principal_id: number; principal_name: string; name: string; scopes: string[]; expires_at: number | null; last_used_at: number | null; created_at: number };
export type CertCapabilities = {
  subject: string; project?: string; environment?: string; roles?: string[]; scopes?: string[]; entitlements?: string[];
  license?: { id: string; state: 'active' | 'grace' | 'expired'; not_after: string; grace_until: string }; host?: string;
};
export type CertInfo = { subject: string; common_name: string; issuer: string; serial: string; fingerprint: string; key_type: string; not_before: number; not_after: number; dns: string[]; ips: string[]; uris: string[]; emails: string[]; usages: string[]; is_ca: boolean; self_signed: boolean; short_lived?: boolean; capabilities?: CertCapabilities };
export type CertProfile = { name: string; base: 'server' | 'client' | 'server+client'; ttl?: string; renew_at?: number; capabilities?: boolean; short_lived?: boolean; builtin: boolean; uses?: { certificates: number; enroll_tokens: number; fleet_tokens: number } };
export type CertParams = { profile?: string; service?: string; common_name?: string; sans?: string[]; ttl?: string; key_type?: string; enrolled?: boolean; acme_account?: string; acme_profile?: string; acme_solver?: string };
export type CertStatus = 'ok' | 'warning' | 'critical' | 'expired' | 'revoked';
export type Cert = {
  id: number; name: string; source: 'issued' | 'imported' | 'ca' | 'acme'; profile: string; service: string; principal_id: number | null; info: CertInfo;
  serial: string; fingerprint: string; not_before: number; not_after: number; has_key: boolean; keep_key: boolean; auto_renew: boolean;
  params: CertParams; chain_status: string; revoked_at: number | null; revoke_reason: string; notes: string; created_by: string;
  created_at: number; updated_at: number; bindings: number; status: CertStatus; cert_pem?: string; chain_pem?: string;
};
export type CertBinding = { id: number; cert_id: number; kind: string; dir: string; owner?: string; group?: string; key_mode?: string; reload?: string; applied_serial: string; applied_at: number | null; last_error: string; last_output: string; created_at: number };
export type CertDetail = Cert & { binding_list: CertBinding[]; binding_files: string[] };
export type DownloadLink = { path: string; expires_at: number };
export type EnrollToken = { id: string; service: string; cert_name: string; params: CertParams; allow_cidr: string; expires_at: number; used_at: number | null; used_ip: string; created_by: string; created_at: number };
export type HostStatus = 'ok' | 'renew-due' | 'expired' | 'stale' | 'revoked';
export type Host = { id: number; project: string; service: string; fleet_token?: string; hostname: string; os: string; arch: string; agent_version: string; serial: string; not_after: number; last_ip: string; last_seen_at: number | null; check_every_s: number; uptime_s: number; labels: Record<string, string>; enrolled_at: number; revoked_at: number | null; revoke_reason?: string; status: HostStatus };
export type HostPage = { hosts: Host[]; next_cursor: string; counts?: Record<HostStatus, number> };
export type FleetToken = { id: string; name: string; project: string; service: string; env: string; cert_profile: string; allow_cidrs: string[]; max_uses: number; uses: number; expires_at: number; revoked_at: number | null; created_by: string; created_at: number; status: 'active' | 'used-up' | 'expired' | 'revoked' };
export type FleetTokenCreated = { token: string; info: FleetToken; server: string; ca_fingerprint: string; commands: { linux: string; windows: string } };
export type HostFilter = { q?: string; ip?: string; serial?: string; expires_before?: string; seen_before?: string; state?: string };
export type PKIInfo = { ca: { root: CertInfo; intermediate: CertInfo; fingerprint: string }; service_url: string; mtls_listen: string; client_auth: string; allowed_dirs: string[]; allow_hooks: boolean; default_ttl: string; server_cert?: { names: string[]; not_after: number; serial: string } };
export type AcmeAccount = { id: number; name: string; directory: string; contact: string; terms_url: string; created_by: string; created_at: number; certs: number };
export type AcmeDirectory = { url: string; terms: string; website: string; profiles: Record<string, string>; external_account_required: boolean };
export type AcmeSolver = {
  id: number; name: string; kind: 'http-01' | 'dns-01-hook' | 'dns-01-rfc2136'; domains: string[]; nameservers?: string[]; propagation_timeout?: string;
  command?: string; args?: string[]; server?: string; zone?: string; tsig_name?: string; tsig_algorithm?: string; ttl?: number;
  env_keys?: string[]; has_tsig_secret?: boolean; certs: number;
};
export type AcmeOrder = {
  id: number; cert_name: string; account: string; kind: 'order' | 'renew' | 'convert' | 'test'; status: 'awaiting_csr' | 'pending' | 'valid' | 'invalid';
  names: string[]; profile: string; serial: string; problem: string; created_by: string; created_at: number; finished_at: number | null;
};
export type AcmeRenewal = { auto_renew: boolean; ari_start?: number; ari_end?: number; renew_at?: number; failures: number; next_try_at?: number; last_error?: string };
export type Webhook = { url: string; format: 'json' | 'slack' | 'discord' | 'ntfy' };
export type NotifySettings = { expiry_days: number[]; webhooks: Webhook[] };
export type SigningPolicy = { enabled: boolean; four_eyes?: boolean; max_ttl?: string };
export type SigningRequest = {
  id: number; project: string; kind: 'cert' | 'digest'; request: Record<string, string>; requested_by: string; requested_by_kind: string;
  reason: string; status: 'pending' | 'issued' | 'rejected' | 'cancelled' | 'expired'; decided_by?: string; decision_note?: string;
  result?: string; certificate?: string; chain?: string; created_at: number; expires_at: number; decided_at: number | null;
};
export type SignerCert = { serial: string; subject: string; project: string; not_after: number; issuer_kid?: string; revoked_at: number | null; revoke_reason?: string; created_at?: number };
export type SigningReceipt = {
  id: number; project: string; name: string; version: string; digest_alg: string; digest: string; signer: string; cert_serial: string;
  approved_by: string; request_id?: string; attested: boolean; revoked_at: number | null; revoke_reason?: string; created_at: number;
};
