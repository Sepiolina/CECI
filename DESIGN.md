# CECI — Design Document

**C**ertificate · **E**nvironment · **C**ollections · kv **I**nterface
A self-hosted, single-binary, minimalist control plane for configs, KV data and certificates.

Status: 2026-12-24 · milestones 1 to 5 are built. Parts marked *(not built)* are design only; [§16](#16-roadmap) has them in one list.

---

## 1. Goals and non-goals

### Goals
1. **One binary, one SQLite file.** No external services required. `./ceci serve` and it works.
2. **Environment configs**: store `.env`, YAML, JSON, TOML and other config files per environment, versioned, and **compare them side by side** (env vs env, version vs version).
3. **Network locking**: choose which IPs/CIDRs can reach each environment (prod, test, staging…), and optionally map caller IPs to an environment automatically.
4. **KV collections**: expiring (TTL) and non-expiring collections with full CRUD over REST, plus optional **row-level security**.
5. **Auth**: built-in users *or* any OIDC/OAuth2 server you run (Keycloak, Authentik, Zitadel, Dex, Authelia…). API tokens and mTLS client certificates for machines.
6. **Audit**: every action logged, tamper-evident, traceable by request ID across services.
7. **Certificates**: upload and track external certificates (expiry alerts), run an **internal CA**, issue certs to services, and **inject** them into microservices on the same host.
8. **mTLS bootstrap**: download a CECI-issued client cert bundle from the web UI (or enroll by token) so services talk to CECI over mTLS.
9. **Easy distribution**: release binaries, `install.sh`, pm2 ecosystem file, systemd unit, Docker image.

### Non-goals (v1)
- Clustering / multi-node consensus. (Single node; replicate with Litestream if needed.)
- Being a public ACME CA. (The internal CA is for internal mTLS. ACME *client* for public certs: [RFC-007](docs/rfc/RFC-007-ACME-CLIENT.md).)
- Replacing a full secrets engine like Vault (dynamic DB creds, transit encryption, etc.).

---

## 2. Technology choices

| Concern | Choice | Why |
|---|---|---|
| Language | **Go** | Static single binary, cross-compiles easily, the standard library has full X.509/TLS/mTLS support, `embed` puts the UI inside the binary. |
| SQLite driver | `modernc.org/sqlite` (pure Go) | No CGO, so `GOOS/GOARCH` cross-builds just work. (Use `mattn/go-sqlite3` only if you need maximum speed.) |
| HTTP | `net/http` + `chi` router | Small and has no magic. |
| UI | **Single-page app: Svelte 5 + Vite + TypeScript**, built to static files and embedded with `embed.FS`. **CodeMirror 6** (editor + merge view), loaded lazily on the config pages. | App-like feel with small bundles (about 200–300 KB gzipped). Node is needed only at build time; the shipped binary is still single and self-contained. |
| Policy language | **CEL** (`google/cel-go`) | Safe, fast, non-Turing-complete expressions for RLS. (IP rules in CEL are not built.) |
| OIDC | `coreos/go-oidc` + `golang.org/x/oauth2` | Standard. |
| Password hashing | argon2id | Current best practice. |
| Encryption at rest | AES-256-GCM, envelope encryption | See §9. |
| Release | GoReleaser | Binaries, checksums and Docker image from one config. |

---

## 3. Architecture

```
                        ┌──────────────────────────── ceci (single binary) ───────────────────────────┐
 Browser ──HTTPS──────▶ │  Listener :8443  (TLS, client cert OPTIONAL: VerifyClientCertIfGiven)       │
 Service ──mTLS───────▶ │     │                                                                       │
 CLI/curl ──token─────▶ │     ▼                                                                       │
                        │  Middleware chain:                                                          │
 Local svc ──unix sock─▶│   RequestID/traceparent → RealIP(trusted proxies) → IP Policy → AuthN       │
   (/run/ceci.sock,     │   (session | bearer token | client cert | OIDC) → AuthZ (RBAC + CEL RLS)    │
    SO_PEERCRED)        │   → Audit writer                                                            │
                        │     │                                                                       │
                        │     ▼                                                                       │
                        │  ┌──────────┐ ┌───────────┐ ┌───────────┐ ┌──────────┐ ┌─────────────────┐  │
                        │  │ Configs  │ │ KV Colls  │ │ PKI / CA  │ │ Identity │ │ Audit / Events  │  │
                        │  └────┬─────┘ └────┬──────┘ └────┬──────┘ └────┬─────┘ └───────┬─────────┘  │
                        │       └────────────┴──── Crypto (envelope enc) ─┴───────────────┘            │
                        │                              │                                               │
                        │                   SQLite (WAL) ceci.db  ◀── backup / Litestream             │
                        │                                                                              │
                        │  Background workers: TTL sweeper · cert expiry scanner · renewer ·           │
                        │                      file-sink writer · webhook notifier · backup            │
                        └──────────────────────────────────────────────────────────────────────────────┘
                                   │ file sinks (/var/lib/ceci/out/<svc>/…) + reload hooks
                                   ▼
                         microservices on the same host (pm2 / systemd / docker)
```

The diagram is the original design. As built, there is no Unix socket, no `traceparent` and no OIDC bearer sign-in, the network policy runs after authentication (§5.2), and services have a listener of their own (§5.5).

**One port, two modes.** The HTTPS listener *asks for* a client certificate but does not *require* one. Browsers sign in with sessions/OIDC; services present a CECI-issued cert. Per-route and per-environment policy can then *require* mTLS (for example "prod configs only over mTLS").

**Unix socket** *(planned, not built: there is no Unix socket listener yet)* (`/run/ceci/ceci.sock`, mode 0660, group `ceci`): for microservices on the same host. Identity comes from `SO_PEERCRED` (uid/gid/pid) mapped to a service principal. No certificates are needed locally.

---

## 4. Domain model

```
Instance (single-tenant: one CECI per person/team; no workspaces)
 ├── Environment  (dev, test, staging, prod, … user-defined; color + protection flag)
 │     ├── NetworkPolicy   (allowed CIDRs, require_mtls, auto-map CIDRs)
 │     ├── ConfigFile      (name, format, versions[])
 │     └── Collection      (KV; ttl policy; RLS policy)
 ├── Certificate          (imported | issued; tracked expiry; bindings to services)
 ├── CA                   (root + intermediate; internal)
 ├── Principal            (user | service | group)
 │     └── Credentials    (password, OIDC link, API token, client cert, unix uid)
 ├── RoleBinding          (principal → role @ scope)
 └── AuditEvent           (append-only, hash-chained)
```

A **resource path** names every object, and permissions and audit records use it:

```
env/prod/config/api.env
env/prod/kv/sessions/user:123
cert/api-gateway
ca/internal
```

---

## 4a. Projects

One instance holds many **projects**. A project owns its environments (dev, staging, prod by
default; prod protected), and through them its config files and collections. Certificates, the CA,
users, services and the audit log are shared by all projects.

- A project has a fixed short name (slug, used in URLs and access rules) and an editable title.
- API: `/v1/projects/{p}/envs/{env}/…`. The unprefixed paths (`/v1/envs/…`) mean project `default`;
  migration 0003 moves existing environments there.
- Resources and scopes: `proj/<p>/env/<env>/config/<name>`, `…/kv/<coll>/<key>`. Legacy scopes
  `env/…` are rewritten to `proj/default/env/…` (stored rows by the migration, new input on write).
- Services are global; a service belongs to a project by having a binding inside it. The project
  page's *Connect an app* creates the service, binds it to one environment and issues a token
  (read + reveal scopes unless "read and change" is chosen), or hands over to certificate issuing.
- UI: project pages live under `/p/<project>/…`; the sidebar switcher changes the current project,
  and short links (`/configs/…`) expand to it.

## 5. Feature design

### 5.1 Environment configs and side-by-side view

- **ConfigFile**: `(env, name, format)`, for example `prod / api.env / dotenv`.
- Every save creates an immutable **version** (content, author, message, sha256). Rollback creates a new version that copies an old one.
- **Parsing**: dotenv, JSON, YAML and TOML are parsed into a flat key map so the diff can be *semantic*, not only textual:
  - **Text diff**: CodeMirror merge view, two environments side by side, read-only. The config page uses the same view to compare an older version with the current draft. Three columns are *not built*; the key matrix compares up to 8 environments.
  - **Key matrix**: rows = keys, columns = environments, with cells flagged as `missing`, `differs` or `same`. This is the most useful view for catching "forgot to add `REDIS_URL` in prod".
- **Secret masking**: keys that match patterns (`*_KEY`, `*_SECRET`, `*PASSWORD*`, `*_TOKEN`) or are marked secret are shown as `••••` until the user clicks reveal. A reveal is audited.
- **Templates and references**: `${kv:<collection>/<key>}` (same project and environment), opt-in per file and resolved at fetch time with the reader's permissions (RFC-005 section 10.1, M5). Cross-environment and `${cert:…}` references remain later work.
- **Output formats**: `GET .../config/api.env?format=dotenv|json|yaml|export` so the same data can feed `source <(curl …)` or a JSON loader.
- **Protected environments** (prod): edits need a `reason` field and can optionally require a second approver (four-eyes). Both are recorded in the audit log.
- **Four-eyes** ✅ (`environments.four_eyes`): config put, delete and rollback are stored as a `change_requests` row (the original request, envelope-encrypted; a key-name summary in clear) and answered with 202. Approval needs a different person (`kind = user`) with write on the config, from an address the environment allows (seeing or rejecting a request needs that too). The request is then replayed through the normal handler as its author (so permissions and validation run again), with `base_version` forced to the version it was made on; if the config moved on, the request is marked `failed`. The applied change's audit event carries `approved_by`. Enabling needs two people who can write; disabling needs a reason. Requests expire after 7 days. KV writes are not held.

### 5.2 IP choose / lock per environment

Each environment has a `NetworkPolicy`:

```yaml
environment: prod
allow_cidrs: [10.0.1.0/24, 203.0.113.7/32]   # empty = no IP restriction
deny_cidrs:  []
require_mtls: true                            # prod reads only with a client cert
auto_map_cidrs: [10.0.1.0/24]                 # callers from here default to env=prod
ui_allow_cidrs: [192.168.1.0/24]              # not built: who may open prod in the web UI
```

- **Lock**: the request is rejected (403, audited as `ip_denied`) if the client IP is not allowed for the target environment.
- **Auto-map**: `GET /v1/config/api.env` (no env in the path) resolves the environment from the caller IP. A service then needs no `ENV=prod` variable; where it runs decides its environment. An explicit env in the path always wins and is still checked against `allow_cidrs`.
- **Real client IP**: `X-Forwarded-For` / `X-Real-IP` are honoured **only** from `trusted_proxies` CIDRs in CECI's own config. All `X-Forwarded-For` lines count as one list, read from the end, so it does not matter whether a proxy extends the client's line or adds its own. Otherwise the socket peer address is used.
- **Global listener control**: `listen: 127.0.0.1:8443` vs `0.0.0.0:8443`, plus a separate optional admin listener bound to a management interface *(not built)*.
- Optional **CEL rule** for advanced cases *(not built)*: `ip in cidr("10.0.0.0/8") && principal.kind == "service"`.
- An IP is a weak identity. The UI shows a hint suggesting `require_mtls` together with any IP lock on prod.

**As built (M3):** `network_policy` on each environment holds `allow_cidrs`, `deny_cidrs` and `require_mtls`, set with `PATCH /v1/envs/{env}` (a protected environment needs a reason). The policy guards the environment's configs and collections (all `/envs/{env}/configs…`, `/collections…` and `/kv…` routes). Cross-environment lists and compare leave the environment out for callers it refuses. Managing the environment itself (rename, protect, policy) is not guarded, so a wrong policy can always be fixed. The check runs after authentication, so `require_mtls` can see how the caller signed in. Auto-map is built: `auto_map_cidrs` in the same policy; `/config/{name}`, `/kv/{coll}[/{key}]` and `/env` (in a project or the legacy root) pick the environment whose range is the most specific match for the caller, set `X-CECI-Env`, then run the same network guard. The same range cannot map two environments of a project (409). `ui_allow_cidrs` and CEL IP rules are not built yet.

### 5.3 KV collections

A **collection** lives in an environment and has a type:

| Setting | Values |
|---|---|
| `mode` | `persistent` (no expiry) · `expiring` (every key has a TTL) · `mixed` (optional per-key TTL) |
| `default_ttl` | for example `1h` (expiring/mixed) |
| `max_ttl` | upper bound clients cannot exceed |
| `value_type` | `json` (validated) · `string` · `bytes` (base64 over the API) |
| `schema` *(not built)* | optional JSON Schema that values must match |
| `encrypted` | encrypt values at rest (default on) |
| `rls` | `off` · `on` with a CEL policy (see §6.3) |
| `max_value_size` | default 1 MiB; one setting for all collections (`kv.max_value_size` in `ceci.yaml`) |

**Semantics**
- Every row has `rev` (a monotonic integer) returned as an `ETag`. `If-Match` gives optimistic concurrency, and `If-None-Match: *` gives create-only (a simple distributed lock primitive).
- **Expiry**: reads check `expires_at` *lazily* (an expired key = 404 immediately), and a background sweeper deletes expired rows in batches every N seconds. Deletions by expiry are counted, not audited one by one (to avoid audit spam). A per-collection `audit_expiry` switch is *not built*.
- **TTL ops**: `PATCH` with `{"ttl":"30m"}` to extend, `{"ttl":null}` to make it persistent (mixed mode only).
- **Listing**: prefix scan (`?prefix=user:`), cursor pagination, `?label=team=payments`.
- **Atomic ops** (small but useful): `POST .../incr`, compare-and-swap via `If-Match`, and a batch endpoint (`POST .../_batch`) that runs inside one SQLite transaction.
- **Watch** ✅: `GET .../kv/{coll}?watch=1[&values=1][&prefix=]` as Server-Sent Events (`put`, `delete`, `expire`, `reload`, `reconnect`), fed from an in-process change bus after each transaction commits. Each event is checked as a read of that key by the watcher (roles, private rows, RLS with the collection re-read, network policy). A slow stream gets `reload` instead of blocking writers; streams end after 15 minutes so revocations apply. `GET /v1/projects/{p}/events` streams config (never content) and KV changes for the web app.

### 5.4 Certificates

**Two sources, one inventory.**

**ACME** ([RFC-007](docs/rfc/RFC-007-ACME-CLIENT.md), guide: [docs/guides/acme.md](docs/guides/acme.md)): public certificates ordered from Let's Encrypt or any RFC 8555 CA through an owner-managed account, answered with http-01 (on `listen` or `acme.http_listen`) or dns-01 (a hook command, or RFC 2136 updates signed with TSIG; wildcards included), stored as source `acme` and delivered through the same bindings. With auto-renew, renewal follows the CA's ARI window (or 2/3 of the lifetime), backs off after failures and sends a `cert.acme_failed` notice. Imported certificates can be converted, revoking also revokes at the CA, and with `key_on_host` the key never leaves the service host (`ceci agent` sends a CSR). With `tls.acme` CECI's own `listen` uses such a certificate. Solvers can be dry-run against a staging CA.

1. **Imported**: upload a PEM/PFX (cert, chain, optional private key). CECI parses subject, SANs, issuer, serial, fingerprints (SHA-256), key type and `NotBefore`/`NotAfter`, then validates the chain. It is useful just for **tracking** (for example the public Let's Encrypt cert of your website, with no key uploaded).
2. **Issued** by the **internal CA**:
   - `ceci init` creates a **root CA** and an **intermediate CA**. Both keys stay on the server, encrypted with the master key, so issuing a cert is one click and needs no extra step. The intermediate signs all leaf certs and can be replaced on its own (`ceci ca rotate-intermediate`) without re-trusting anything. Optional hardening for later *(not built)*: `ceci ca export-root` → store it offline → `ceci ca remove-root-key`.
   - Profiles: `server`, `client`, `server+client`, with default lifetimes (for example 90 days, or 24 hours for agent-renewed certs).
   - Identity is encoded in a SAN URI: `ceci://svc/<name>` (SPIFFE-style; no workspace segment since CECI is single-tenant). The certificate's serial maps to the service principal when it connects over mTLS.
   - Revocation: a CRL served at `/pki/crl.pem`, plus an internal deny-list checked on every mTLS handshake (`VerifyConnection`), so revocation takes effect immediately for CECI itself.

**Expiry tracking**
- The dashboard groups certs as `expired` · `< 7 d` · `< 30 d` · `ok`, with colour bands.
- Notifier: webhook (Slack/Discord/ntfy/generic JSON) and Prometheus metric `ceci_cert_expiry_seconds{name=…}`. E-mail (SMTP) is *not built*.
- Auto-renew for issued certs at 2/3 of their lifetime when a binding exists (see injection).

**Injection to microservices on the same server.** A cert can have one or more **bindings**:

| Binding type | How it works |
|---|---|
| **File sink** | CECI writes `cert.pem`, `key.pem`, `chain.pem`, `fullchain.pem` and `ca.pem` to `/var/lib/ceci/out/<svc>/` with chosen owner/mode (`0640 svc:svc`). It writes atomically (temp file + rename), then runs a **reload hook**: `pm2 reload api`, `systemctl reload nginx`, `kill -HUP <pidfile>`. A `.p12` file and a webhook as the hook are *not built*. |
| **Unix socket API** *(not built)* | `GET /v1/certs/api-gateway/bundle` over `/run/ceci/ceci.sock`; the peer uid must be bound to that service. |
| **`ceci run`** | `ceci run --env prod --config api.env --cert api -- node server.js` fetches config and certs, writes certs to a private temporary dir (tmpfs where `XDG_RUNTIME_DIR` is set), exports `CECI_TLS_CERT=…/cert.pem` etc. and the config vars, then starts the command. Works naturally inside pm2. |
| **`ceci agent`** | A small sidecar mode of the same binary on another host: holds its mTLS identity, renews before expiry and maintains file sinks locally. |

### 5.5 mTLS bootstrap: getting your own cert from CECI

Two paths. The UI offers both on the "Services → Add service" screen.

**A. Download bundle (simplest)**
1. Admin creates service `billing` → *Issue client certificate*.
2. CECI generates the key pair server-side and offers a **one-time download** (link valid for 10 minutes, single use), containing:
   ```
   billing/
     cert.pem  key.pem  ca.pem  bundle.p12 (random password shown once)
     README.md            # connection snippets
     examples/curl.sh  node.js  go.go  python.py  nginx.conf
   ```
3. CECI stores only the cert and *not* the private key after the download (configurable). This is audited as `cert.issue` + `cert.download`.

Both paths are allowed in every environment. Path A is the default in the UI because it is the most convenient; path B is one click away for when you want the key to never travel.

**B. Enrollment token (key never leaves the service host; recommended for prod)**
1. Admin creates service `billing` → *Create enrollment token* (single use, TTL 15 min, bound to optional CIDR).
2. On the service host:
   ```bash
   ceci enroll --server https://ceci.internal:8443 --token ENR-xxxx --out /etc/billing/tls
   ```
   This generates the key locally, sends a CSR, receives the signed cert + CA, and pins the CA fingerprint printed by the UI (`--ca-fingerprint sha256:…`) to avoid trust-on-first-use.
3. Optionally `ceci agent` keeps it renewed.

**Calling CECI with the cert**
```bash
curl --cert cert.pem --key key.pem --cacert ca.pem \
     https://ceci.internal:8443/v1/envs/prod/configs/billing.env?format=dotenv
```

CECI's own **server** certificate is issued by the same internal CA by default (or supply your own with `tls.cert_file`, or order a public one with `tls.acme`), so services only need `ca.pem` to trust it.

**As built (M2).**
- Two listeners. `listen` serves the web app and API (plain HTTP on localhost, or TLS with `tls.internal` / `tls.acme` / `tls.cert_file`). `mtls_listen` (default `127.0.0.1:8443`, `off` to disable) always uses the internal certificate `ceci-server`; it is re-issued at 2/3 of its lifetime or when its host names change (localhost, the hostname, `tls.hosts`, the listen and `public_url` hosts).
- Client certificates are *requested*, not required (`tls.client_auth: require` makes them mandatory). Verification runs in `VerifyConnection`: chain to the root, client-auth EKU, not on the deny-list. Each handshake advertises the root and every intermediate as acceptable CAs, so clients still present certificates issued before an intermediate rotation.
- Request authentication order: bearer token, then session cookie, then client certificate. A certificate that verifies but is not mapped to an enabled service is rejected with 401 and an `auth.mtls` audit denial.
- Private keys of issued certificates are stored encrypted. With *keep key* off, the key is dropped once the one-time download link is used or expires and no file binding needs it.
- `ceci enroll` refuses to overwrite an existing `key.pem`; `ceci renew` posts a new CSR over mTLS (`/v1/pki/renew`) and the old serial cannot be renewed twice.
- File sinks only write inside `inject.allowed_dirs` (default `<data_dir>/out`, symlinks resolved), only when content changed, then run the reload hook through `sh -c` with a 60 s timeout and `CECI_CERT_NAME`, `CECI_CERT_DIR`, `CECI_CERT_SERIAL` set. `inject.allow_hooks: false` disables hooks.
- A background loop (every 5 minutes) renews the server certificate, auto-renews issued certificates at 2/3 of their lifetime, reconciles file sinks, sends expiry notices (one per certificate, serial and threshold) and drops keys that are no longer needed.

---

## 6. Identity and access

### 6.1 Authentication methods

| Method | For | Notes |
|---|---|---|
| Local users | humans | argon2id, lockout after N failures. Default mode. **TOTP** ✅ (RFC 6238, SHA-1, 6 digits, ±30 s): secret envelope-encrypted in `totp`, each code used once (`last_step`), 10 recovery codes stored as SHA-256. Login sends `totp`; without it the answer is 401 `totp_required`. `auth.totp: required` gives users without it a session limited to setting it up. Owners reset it in the UI or with `ceci admin reset-totp`. |
| **Passkeys** ✅ | humans | WebAuthn discoverable credentials for users who have a password, up to 20 each. User verification is required, so one counts as both steps and skips TOTP; adding one needs the password, and a TOTP code when that is on. No attestation. Each passkey is stored with the exact origin it was added at, and sign-in must come from the same one: browsers bind a passkey only to the host name, which would let another service on another port of the host (common on localhost) relay a sign-in. The page says which origin it is at; this needs no trust, because the browser signs the real one. A signature counter that goes backwards is refused. `auth.local_login: false` leaves passkeys to owners only, like passwords. `ceci admin reset-passkeys` removes a user's. |
| **OIDC** ✅ | humans | Authorization code flow with PKCE (S256), `state` and `nonce`. Users are linked by issuer + subject (never by name or e-mail), and created on first sign-in. `group_bindings: {group: [{role, scope}]}` are stored as role bindings with source `group` and replaced at every sign-in. `allowed_domains` needs a verified e-mail; `allowed_groups` limits who may sign in. `auth.local_login: false` leaves password sign-in to owners only (break-glass). Any provider. Configure `issuer`, `client_id`, `client_secret`, `scopes`, a `groups_claim` → CECI groups mapping, and an optional `allowed_domains`. JIT user provisioning. Local login can be disabled once OIDC works (keep a break-glass admin). |
| API tokens | scripts, CI | `ceci_pat_<id>_<secret>`; only the SHA-256 hash is stored; scoped (`env/test/**:read`), expiring. Limiting a token to IP ranges is *not built*. |
| mTLS client cert | services | Principal = SAN URI `ceci://svc/<name>`. |
| Unix peer creds *(not built)* | local services | uid/gid → service principal mapping. |
| OIDC **as resource server** *(not built)* | services that already hold tokens from your IdP | Validate the JWT `Bearer` against the IdP JWKS; map `sub`/`client_id` to a principal. |

### 6.2 RBAC

Built-in roles, plus custom roles (M5, RFC-005 10.2):

| Role | Permissions |
|---|---|
| `owner` | everything, including CA and auth settings. An owner's token with scopes does owner-only actions only where its scopes give `admin` |
| `admin` | manage envs, collections, certs, principals; not the root CA, and only as far as their own access (see below) |
| `editor` | read/write configs and KV |
| `viewer` | read; secrets stay masked |
| `service` | read configs; KV per binding; fetch own certs |
| `auditor` | read audit log only |
| `signer` | code signing only (`sign` on `proj/<p>/signing`): signer certificates, digest signatures, artifact receipts, and approving or rejecting others' four-eyes requests (users only); no revoke or policy (M5, RFC-005 7) |

**Custom roles** are named sets of the seven perms (`read reveal write admin audit use sign`), managed in Settings → Services & tokens → Roles or `/v1/roles` by admins of `principals`. Built-in names cannot be reused or changed. A role that grants `admin` or `sign` can only be created, changed or deleted by an owner. A role that is still bound cannot be deleted. Changes apply from the next request.

**Nobody gives more than they have.** Granting a role, adding perms to a role in use, setting someone's password, and getting a token, certificate, download link or enrollment token that acts as a principal all need the caller to hold every perm involved on the whole scope, within the scopes of the token they use. Only an owner grants `owner`. So an admin of `cert/**` can issue client certificates only for services with no access beyond `cert/**`, and an admin of `principals` needs access to a project to give others access to it. A fleet token needs the service's access inside the project.

A **RoleBinding** is `(principal|group, role, scope)` where scope is a resource-path glob: `*`, `env/test/**`, `env/prod/kv/sessions`.

### 6.2a Project isolation

A principal sees a project, or an environment in it, only when one of its bindings could reach something inside it. For an API token with scopes, one of the token's scopes must reach it as well, so a token scoped to `proj/shop/**` sees only `shop`, even when its principal is an instance owner.

- A project the caller cannot see answers **404 "not found"**, exactly like a project that does not exist, on every `/v1/projects/{project}/…` route and the legacy routes. Each refusal is audited as a denial.
- Project lists, a project's environment list and its counts include only the environments the caller can see.
- `/v1/stats` counts only visible projects and environments. Instance-wide numbers (audit events, certificates) and the recent audit trail are only for principals with `audit` on `audit` or `read` on `cert/*`.
- Being admin of one project does not make a principal an instance admin: listing or revoking other principals' tokens, and seeing the master key ID and data folder in `/v1/info`, need `admin` on `principals`.
- Comparing configs shows masked secrets with a mark instead of the value: an HMAC with a random key made for each answer. Equal marks mean equal values in that answer, and a mark cannot be used to guess a weak secret.

### 6.2b Private KV rows

Every KV row has an **owner** (the principal that created it) and an **access** setting:

- `shared` (default): the collection's access rules apply, as before.
- `private`: only the owner and principals with `admin` on the collection can read, write, increment or delete it. To everyone else the key does not exist: `GET` and `DELETE` answer 404 and lists skip it. Writing to it answers 403, because the key is taken. Every refusal is audited.

Set it with `"access": "private"` in the body of `PUT`/`PATCH` (or a `_batch` put). Only the owner or an admin can change it. An admin's write keeps the row's owner and access. The web UI has an Access field in the key editor, and a lock badge on private rows.

### 6.3 Row-level security (optional per collection)

Each KV row carries `owner_id` (principal that created it) and `labels` (a JSON map). When `rls: on`, the collection holds CEL policies per action:

```yaml
rls:
  read:   'row.owner == principal.id || "ops" in principal.groups'
  write:  'row.owner == principal.id'
  delete: 'row.owner == principal.id || principal.role == "admin"'
  create: 'request.labels.team in principal.groups'
```

Available CEL variables: `principal{id, kind, groups, role, attrs}`, `row{key, owner, labels, created_at, expires_at}`, `request{ip, env, method, labels}`, `now`.

**As built (M3):**

- Stored as JSON in `collections.rls_policy`, set with `"rls": {read, create, write, delete}` on create or PATCH. An empty expression allows that action; `{}` turns RLS off. Every expression is compiled on save, and a broken one is refused with the compiler's message.
- Variables: `principal{id, name, kind, groups, roles, admin}` (`roles` are the caller's roles that cover this collection; `admin` is admin on it), `row{key, owner, owner_name, labels, access, created_at, updated_at, expires_at}`, `request{ip, project, env, collection, action, labels}`, `now` (ms). For `create`, `row` is the key as it would be created.
- `create` applies to new keys, `write` to existing ones (PUT, PATCH, batch put, incr). `incr` also needs `read`, because it returns the value. Admins do **not** bypass a policy; write `principal.admin || …` to let them. They can always edit or remove the policy itself.
- Refused reads and deletes answer 404, and refused writes 403. Every refusal is audited with the reason. Private rows (§6.2b) are checked first.
- **Lists** post-filter in batches of 200 until the page is full (at most 5000 rows per request; then `next_cursor` continues). No SQL push-down yet.
- Programs are compiled once and cached, with a CEL cost limit. Evaluation errors **deny**.
- The test panel (`POST …/collections/{coll}/rls/test`) evaluates a draft or saved policy for any principal, key and labels, without changing anything.

---

## 7. Audit, logs and tracing

- **Every request** gets a `request_id` (accepted from `X-Request-ID` if present) which is returned in the response header and stored with audit events, so calls can be followed across services. W3C `traceparent` is *not built*.
- **Audit events** (append-only table):
  `id, ts, request_id, actor_id, actor_kind, auth_method, ip, user_agent, action, resource, env, outcome (allow|deny|error), reason, diff_summary, prev_hash, hash`
- **Tamper evidence**: `hash = SHA256(prev_hash || canonical_json(event))`. `ceci audit verify` walks the chain. *Not built:* a daily signed "anchor" (the head hash signed with the CA key), optionally pushed to an external webhook/file, so that truncation is detectable too.
- **Secrets are never written to the log.** Config changes record changed *key names* and value hashes, not values.
- **What gets logged** (keeps the log small):
  | Event class | Default |
  |---|---|
  | Writes (create/update/delete), auth events, denials, settings changes, cert issue/revoke/download, secret reveals in the UI | **always** logged, one row each |
  | Service reads (config fetch, KV get/list, cert bundle fetch) | **sampled**: the first read per *(principal, resource)* in each window (default 10 min) is logged, with a `count` of the reads that followed it. You still see who read what and roughly how often, without one row per request. |
  | Denied reads | always logged (these matter) |
  | Refusals of callers who are not signed in (wrong password or token, metrics) | the first 20 per action and address (IPv6: per /64) in 10 minutes, then one row with a `count` of the rest. From 200 addresses on, new ones are counted together. |
  The sampling window and mode can be changed globally or per collection/config: `reads: sampled \| all \| none`.
- **Two hash chains**, one per class (`event` and `read`), so each class can be pruned on its own retention
  without breaking the other chain.
- **Retention is configurable** (settings page or `ceci.yaml`), separately per class:
  `audit.retention.events: 365d`, `audit.retention.reads: 30d`, plus an optional size cap `audit.max_rows`. A daily job deletes old rows in small batches.
  - **Pruning vs the hash chain**: before deleting, the job stores the hash of the last deleted row in `settings`. `ceci audit verify` starts from it, so pruning old rows does not look like tampering.
- **Export**: `audit.stream` writes every event as JSONL to stdout or a file, for Loki/ELK or if you want to keep more than the retention window elsewhere. A `ceci audit export` command is *not built*.
- **App logs**: structured JSON (`log/slog`) to stdout, which suits pm2/journald.
- **Metrics**: `/metrics` (Prometheus) — request counts and latency, KV ops, sweeper stats, cert expiry, auth failures.
- **UI**: audit page filterable by actor, resource, env, outcome and request ID. Filtering by one request ID shows everything that request did.

---

## 8. REST API (v1)

All JSON. Errors use RFC 9457 `application/problem+json`. Base path `/v1`.

```
# Environments & network
GET    /v1/envs
POST   /v1/envs
PATCH  /v1/envs/{env}                       # incl. network policy
DELETE /v1/envs/{env}

# Configs
GET    /v1/envs/{env}/configs
PUT    /v1/envs/{env}/configs/{name}        # body: content, format, message
GET    /v1/envs/{env}/configs/{name}        # ?format=raw|json|dotenv|yaml|export &version=N
GET    /v1/envs/{env}/configs/{name}/versions
POST   /v1/envs/{env}/configs/{name}/rollback   {"version": 7}
GET    /v1/config/{name}                    # env auto-resolved from caller IP
GET    /v1/compare?name=api.env&envs=dev,staging,prod   # key matrix, up to 8 environments

# KV collections
GET    /v1/envs/{env}/collections
POST   /v1/envs/{env}/collections
PATCH  /v1/envs/{env}/collections/{coll}
DELETE /v1/envs/{env}/collections/{coll}

GET    /v1/envs/{env}/kv/{coll}             # ?prefix=&label=k=v&cursor=&limit=
GET    /v1/envs/{env}/kv/{coll}/{key}       # ETag: "rev"
PUT    /v1/envs/{env}/kv/{coll}/{key}       # {value, ttl?, labels?}  If-Match / If-None-Match
PATCH  /v1/envs/{env}/kv/{coll}/{key}       # partial: ttl, labels, value
DELETE /v1/envs/{env}/kv/{coll}/{key}       # If-Match
POST   /v1/envs/{env}/kv/{coll}/{key}/incr  {"by": 1}
POST   /v1/envs/{env}/kv/{coll}/_batch      # atomic list of ops

# Certificates & PKI
GET    /v1/certs                            # ?status=&source=imported|issued|acme; paged with &limit=&cursor=&sort=not_after|name (next cursor in X-Next-Cursor)
POST   /v1/certs/import                     # JSON: pem, or p12 as base64 (+password)
POST   /v1/certs/issue                      # {name, profile, sans[], ttl, service}; profile may be short-client-24h|8h|4h (fixed ttl, capabilities extension)
GET    /v1/cert-profiles                    # profiles (built-in: client, server, server+client, short-client-*); any signed-in principal
GET    /v1/certs/{id}
GET    /v1/certs/{id}/bundle                # ?format=json|pem|zip (authz: owner service / admin)
POST   /v1/certs/{id}/renew
POST   /v1/certs/{id}/revoke
GET|POST /v1/certs/{id}/bindings            # file sinks / reload hooks; PUT|DELETE …/bindings/{n}, POST …/bindings/{n}/apply
POST   /v1/enroll                           # {token, csr} → cert + chain (no auth other than token); ceci_flt_ fleet tokens add {hostname, machine_hash, os, arch, agent_version} (RFC-005 9.6)
GET    /pki/ca.pem   /pki/crl.pem           # public; crl.pem: current intermediate's revocations + legacy rows
GET    /pki/crl/{issuer-kid}.pem            # public; one CRL per intermediate, signed by it (RFC-005 7.4)
GET    /pki/codesign-ca.pem /pki/codesign-crl.pem   # public; code-signing CAs (current first) and the current one's CRL (RFC-005 7)
GET|PUT /v1/projects/{p}/signing/policy     # {enabled, four_eyes, max_ttl}; PUT needs admin on proj/<p>
POST   /v1/projects/{p}/signing/certs       # {csr, ttl, reason} → signer cert, or 202 + request with four-eyes (sign on proj/<p>/signing; 402 without feature:codesign)
POST   /v1/projects/{p}/signing/artifacts   # {name, version, digest_alg, digest, cert_serial} → receipt
POST   /v1/projects/{p}/signing/{certs/{serial}|artifacts/{id}}/revoke  # sign + admin; trust events
POST   /v1/pki/rotate-codesign              # owner
POST   /v1/projects/{p}/signing/digests     # {name, version, digest_alg, digest, reason} → receipt + release attestation (path B), or 202 with four-eyes
GET    /v1/projects/{p}/signing/artifacts/{id}/attestation   # the .ceciatt envelope (read or sign)
GET    /v1/projects/{p}/signing/requests[?status=pending|issued|rejected|cancelled|expired]   # four-eyes requests (read or sign)
POST   /v1/projects/{p}/signing/requests/{id}/{approve|reject|cancel}   # approve/reject: another user with sign; cancel: the requester
GET    /pki/release-keys.json                # public; CECI's release keys (what verifiers pin)
GET    /v1/pki/release-keys                  # owner; every release key with its state
POST   /v1/pki/release-keys/rotate | /{kid}/withdraw   # owner, {reason}; acts on the whole key set; rotated sets stay published, withdrawn ones do not
GET    /v1/trust/events                     # SSE: revocations, CRL/CA/license changes, jwks.rotated; Last-Event-ID replay (read on trust)
POST   /v1/agent/heartbeat                  # mTLS only; {agent_version, os, arch, hostname, uptime_s, check_every_s}; buffered, flushed every 60 s (RFC-005 9.5)
GET    /v1/projects/{p}/hosts               # ?q=&ip=&serial=&expires_before=&seen_before=&state=active|revoked|expired|stale&sort=hostname|not_after|last_seen&cursor=&limit= (read on proj/<p>/hosts)
GET    /v1/projects/{p}/hosts/{id}
DELETE /v1/projects/{p}/hosts/{id}                # admin; revoked hosts only (the machine may enroll again)
POST   /v1/projects/{p}/hosts/revoke                # admin; {ids | filter, reason, dry_run?, expect_count?}, ≤ 5,000 hosts, one transaction
GET    /v1/projects/{p}/fleet-tokens                # admin
POST   /v1/projects/{p}/fleet-tokens                # admin + feature:fleet; {name, service, env?, cert_profile?, allow_cidrs, max_uses, expires_in?} → token shown once
POST   /v1/projects/{p}/fleet-tokens/{id}/revoke    # admin; {reason}
GET    /v1/roles                            # admin on principals; built-in and custom roles with binding counts
POST   /v1/roles   PATCH/DELETE /v1/roles/{name}   # {name, description?, perms}; owner when the role grants admin or sign; 409 while bound

# Service tokens for downstream services (M5, RFC-005 section 6)
POST   /v1/auth/token                       # services only: {audience, project, env?, scopes?, entitlements?, ttl?} → EdDSA JWT
GET    /.well-known/jwks.json               # public; next, active and retiring keys (max-age 300)
GET    /v1/auth/jwt-keys                    # kids, states, dates; never key material (admin on jwt-keys)
POST   /v1/auth/jwt-keys/rotate             # emergency: {reason}; retires every published key at once (owner)
GET    /v1/audiences                        # (read on audiences)
POST   /v1/audiences   PATCH/DELETE /v1/audiences/{name}   # scope/feature ceilings, max_ttl, require_mtls (admin on audiences)

# Identity
GET/POST/PATCH/DELETE  /v1/principals ...   # role bindings are part of the principal
GET/POST/DELETE        /v1/tokens ...       # {principal_id, name, scopes, ttl}
GET/POST/DELETE        /v1/enroll-tokens ...

# License (M5, RFC-005 section 5)
GET    /v1/license                          # state, dates, features; never the file itself (any signed-in principal)
PUT    /v1/license                          # the signed file (raw or multipart "file"); ?force=1&reason=…  (admin on license)
DELETE /v1/license?reason=…                 # back to UNLICENSED, the file stays in the history (owner)
GET    /v1/license/history                  # (audit)

# Optional features
GET    /v1/features                         # which are on (any signed-in principal)
PUT    /v1/features/{name}                  # {on} (owner); 409 when ceci.yaml sets it

# Audit & ops
GET    /v1/audit                            # ?actor=&resource=&request_id=&since=
GET    /v1/audit/verify
GET    /healthz  /readyz  /metrics
```

---

## 9. Security of stored data

- **Envelope encryption**: a **KEK** (master key) encrypts per-record **DEKs**; values are AES-256-GCM with the resource path as AAD, so ciphertext cannot be moved between rows.
- **KEK source** (choose one in config):
  `env:CECI_MASTER_KEY` · `file:/etc/ceci/master.key` (0400) · `cred:master.key` (Linux: a `systemd-creds` credential sealed to the TPM and host key, handed to the service by `LoadCredentialEncrypted=`) · `dpapi:C:\ProgramData\CECI\master.dpapi` (Windows: DPAPI, machine or service-account scope). All four load unattended at start ([RFC-006](docs/rfc/RFC-006-MASTER-KEY-SEALING.md)). Sealing is opt-in: `ceci kek seal --to systemd-creds|dpapi --out FILE` proves the sealed copy opens to the same key and the database before writing it, then prints the config line (and unit override); `ceci kek unseal` writes a plain copy for moving to new hardware. A sealed key does not open on other hardware, so keep an offline copy first (`ceci kek split`, Shamir K-of-N). `ceci doctor` names the key source and nudges a plain `file:` key on a host that can seal; `/v1/info` shows instance admins `master_key_source` (never the path). No PCR binding (updates never lock CECI out) and no direct TPM code. A `passphrase` prompt is **not planned**: RFC-005 (decision C13) keeps start-up unattended.
- **Encrypted**: config versions marked secret (default: all config content), KV values in `encrypted` collections, private keys (CA and leaf), OIDC client secret, webhook secrets.
- **Not encrypted** (needed for queries): KV keys, labels, expiry, cert metadata.
- **Changing the master key** ✅: `ceci kek rotate`, with CECI stopped, makes a new key and re-wraps every DEK in one transaction; the records themselves are untouched. It needs the database to itself (a running CECI makes it refuse), refuses if any record does not open or if it finds encrypted data it does not know, and reads every DEK back with the new key before it commits. It then compacts the file, so no DEK wrapped by the old key stays in free pages or the WAL, and adds a `system.master_key.rotate` audit event. A `file:` key is replaced where it is, and the old one is kept as `master.key.old-<id>`; `env:`, `cred:` and `dpapi:` keys need `--out FILE`, and the operator then switches (or seals) the new key. The new key is on disk before the database needs it and the key file is replaced last, so an interrupted run is finished by running the command again. Backups made before the change stay under the old key: `ceci restore --backup-key SPEC` opens one with it and moves the copy to the current key. A new key does not undo a leak: whoever has the old key and an old copy of the database can still read that copy.
- **Hardening**: TLS 1.2+ (1.3 preferred), HSTS, CSRF tokens on UI forms, `SameSite=Strict` cookies, strict CSP (no inline scripts), a limit on failed sign-ins, wrong passwords or codes in the account settings, and fleet enrollments (10 in 15 minutes), and on passkey sign-ins started per address. A try counts from the moment it starts, so parallel tries do not get around the limit, and only as many passwords as there are CPU cores (at least 2) are checked at once. The limit per user does not apply to addresses that user signed in from before (30 days, or an open session), so guessing from elsewhere does not lock them out there. Stored security settings that cannot be read (network policy, row-level policy, token scopes) refuse access, and an unknown key in `ceci.yaml` is an error. General per-IP and per-principal rate limits are *not built*.
- **Backups** ✅: `VACUUM INTO` a `.partial` file, `PRAGMA integrity_check` plus a master-key-check row, then rename; on `backup.schedule` (cron) into `backup.dir`, keeping `backup.keep`. The result is stored in `settings` (`backup.last`) and shown in Settings → Backups, `/v1/stats`, `/metrics` and `ceci doctor` (stale = no good copy for twice the schedule's gap). `ceci restore` refuses while CECI listens, verifies the file and that the current master key opens it, keeps the current database, then swaps. `POST /v1/backups/{name}/download` (owners only, audited as `system.backup.download`) sends a copy encrypted with a password from the request body (age format, scrypt), which `ceci restore` asks for. The password is not stored. `PUT /v1/backups/password` (owners only, `system.backup.password`) turns on a password for the copies in `backup.dir`: an age post-quantum hybrid key that `POST /v1/backups/password` generates. Only its public half is kept (`settings`, `backup.password`), so scheduled backups can be encrypted unattended and the server cannot open them. The unencrypted copy is made beside the database, never in `backup.dir`. Backups stay encrypted with the same KEK, so **back up the KEK separately**.

### 9.1 Post-quantum baseline

The threat is a future quantum computer. Shor's algorithm breaks RSA and elliptic curves, and Grover's algorithm halves the strength of symmetric keys. Data recorded today can be decrypted later ("harvest now, decrypt later"). CECI follows the NIST PQC (FIPS 203) and CNSA 2.0 baseline:

| Area | What CECI uses | Quantum status |
|---|---|---|
| Values at rest (configs, KV, private keys, webhook secrets) | AES-256-GCM, a fresh 256-bit data key per record, wrapped by a 256-bit master key | Safe: about 128-bit security against Grover. No RSA or EC is involved at rest. |
| Master key and data keys | Exactly 32 bytes, enforced. A data key of any other size is never used to decrypt | Safe |
| KV collections | Encrypted by default. Unencrypted collections need `kv.allow_unencrypted: true`, and `ceci doctor` warns about them | — |
| Traffic to CECI (HTTPS, mTLS) | Hybrid key exchange X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 (ML-KEM, FIPS 203, combined with a classical curve), offered first and listed explicitly | Safe against recorded-traffic attacks for TLS 1.3 clients that support it (Go 1.24+, current Chrome, Firefox, Edge and OpenSSL 3.5+) |
| `tls.post_quantum` | `prefer` (default): hybrid first, classical clients still connect. `require`: TLS 1.3 with hybrid ML-KEM only | — |
| Passwords | argon2id | Safe (memory-hard, symmetric) |
| Tokens and sessions | 256-bit random secrets, stored as SHA-256 | Safe (preimage resistance stays about 128-bit) |
| Audit hash chain | SHA-256 | Collision search about 2^85 with quantum algorithms; acceptable for tamper evidence |
| Certificates from the internal CA | ECDSA and RSA signatures | **Classical.** Forging a signature needs a quantum computer at the time of the attack, not later, so recorded traffic stays safe. ML-DSA certificates (FIPS 204) will follow once common TLS clients accept them (Go 1.27 does). |
| License files and release attestations | Two signatures, Ed25519 and ML-DSA-65 (FIPS 204); both must verify | Safe. Release keys from before ML-DSA-65 sign with Ed25519 only until an owner rotates them (`ceci doctor` says so) |

`ceci doctor` prints a **Post-quantum** line and an **Encryption** line. `/v1/info` reports the same under `crypto`.

---

## 10. SQLite schema (core tables)

This is the first design. The tables as built are in `internal/store/migrations`, and differ in places (for example, there is no `trace_id` or `json_schema` column).

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA synchronous = NORMAL;

CREATE TABLE environments (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, color TEXT,
  protected INTEGER NOT NULL DEFAULT 0,
  network_policy TEXT NOT NULL DEFAULT '{}',          -- JSON
  created_at INTEGER NOT NULL
);

CREATE TABLE config_files (
  id INTEGER PRIMARY KEY, env_id INTEGER NOT NULL REFERENCES environments(id),
  name TEXT NOT NULL, format TEXT NOT NULL, secret_patterns TEXT,
  head_version INTEGER NOT NULL DEFAULT 0,
  UNIQUE(env_id, name)
);
CREATE TABLE config_versions (
  file_id INTEGER NOT NULL REFERENCES config_files(id), version INTEGER NOT NULL,
  content BLOB NOT NULL, dek BLOB, sha256 TEXT NOT NULL,
  author_id INTEGER, message TEXT, created_at INTEGER NOT NULL,
  PRIMARY KEY(file_id, version)
);

CREATE TABLE collections (
  id INTEGER PRIMARY KEY, env_id INTEGER NOT NULL REFERENCES environments(id),
  name TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode IN ('persistent','expiring','mixed')),
  default_ttl INTEGER, max_ttl INTEGER, value_type TEXT NOT NULL,
  json_schema TEXT, encrypted INTEGER NOT NULL DEFAULT 1,
  rls_policy TEXT, settings TEXT NOT NULL DEFAULT '{}',
  UNIQUE(env_id, name)
);
CREATE TABLE kv (
  coll_id INTEGER NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
  key TEXT NOT NULL, value BLOB NOT NULL, dek BLOB,
  rev INTEGER NOT NULL, owner_id INTEGER, labels TEXT NOT NULL DEFAULT '{}',
  expires_at INTEGER,                                 -- NULL = never
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY(coll_id, key)
) WITHOUT ROWID;
CREATE INDEX kv_expiry ON kv(expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX kv_owner  ON kv(coll_id, owner_id);

CREATE TABLE certificates (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('imported','issued','ca')),
  service_id INTEGER, subject TEXT, sans TEXT, issuer TEXT, serial TEXT,
  fingerprint_sha256 TEXT UNIQUE, not_before INTEGER, not_after INTEGER NOT NULL,
  cert_pem TEXT NOT NULL, chain_pem TEXT, key_enc BLOB, dek BLOB,
  revoked_at INTEGER, auto_renew INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX certs_expiry ON certificates(not_after);
CREATE TABLE cert_bindings (
  id INTEGER PRIMARY KEY, cert_id INTEGER NOT NULL REFERENCES certificates(id),
  kind TEXT NOT NULL, config TEXT NOT NULL,           -- path, owner, mode, reload hook
  last_applied_at INTEGER, last_error TEXT
);

CREATE TABLE principals (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('user','service','group')),
  name TEXT UNIQUE NOT NULL, display_name TEXT, attrs TEXT NOT NULL DEFAULT '{}',
  disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE TABLE credentials (
  id INTEGER PRIMARY KEY, principal_id INTEGER NOT NULL REFERENCES principals(id),
  kind TEXT NOT NULL,          -- password|totp|oidc|token|cert|unix_uid|enroll
  lookup TEXT, secret_hash TEXT, scopes TEXT, allow_cidrs TEXT,
  expires_at INTEGER, last_used_at INTEGER, UNIQUE(kind, lookup)
);
CREATE TABLE passkeys (
  id INTEGER PRIMARY KEY, principal_id INTEGER NOT NULL REFERENCES principals(id),
  name TEXT NOT NULL, origin TEXT NOT NULL, cred_id BLOB NOT NULL UNIQUE, public_key BLOB NOT NULL,
  aaguid BLOB NOT NULL, transports TEXT NOT NULL, flags INTEGER NOT NULL, sign_count INTEGER NOT NULL,
  created_at INTEGER NOT NULL, last_used_at INTEGER
);
CREATE TABLE group_members (group_id INTEGER, member_id INTEGER, PRIMARY KEY(group_id, member_id));
CREATE TABLE role_bindings (
  id INTEGER PRIMARY KEY, principal_id INTEGER NOT NULL, role TEXT NOT NULL, scope TEXT NOT NULL
);

CREATE TABLE audit (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, request_id TEXT, trace_id TEXT,
  actor_id INTEGER, actor_kind TEXT, auth_method TEXT, ip TEXT, user_agent TEXT,
  action TEXT NOT NULL, resource TEXT, env TEXT, outcome TEXT NOT NULL,
  reason TEXT, detail TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE INDEX audit_ts ON audit(ts);
CREATE INDEX audit_req ON audit(request_id);
CREATE INDEX audit_resource ON audit(resource, ts);

CREATE TABLE sessions (id TEXT PRIMARY KEY, principal_id INTEGER, csrf TEXT, ip TEXT, expires_at INTEGER);
CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT);   -- schema_version, CA ids, OIDC config, ...
```

**Write path**: SQLite allows one writer, so all writes go through a single writer connection; reads use a pool of read-only connections. Audit inserts join the same transaction as the change they describe (a change and its record are stored together or not at all).

---

## 11. Web UI (single-page app)

**Stack**: Svelte 5 + Vite + TypeScript, compiled to `web/dist` and embedded in the binary. The Go server serves `index.html` for every non-API path (client-side routing) and the hashed assets with long cache headers. The SPA uses the same `/v1` REST API as everyone else, so there is no hidden UI-only API.

**App-like behaviour**
- Instant navigation (client-side router), no full page reloads.
- **Command palette** (`⌘K` / `Ctrl+K`): jump to any config, collection, key or cert; run actions ("issue cert for…", "compare api.env").
- **Live updates** over Server-Sent Events (`/v1/projects/{p}/events`): config and KV changes appear without refreshing. Live audit rows and cert renewals are *not built*.
- An edit based on an old version is refused with a "someone changed this" message and a *Reload* button. A diff of the two edits is *not built*.
- Keyboard shortcuts, dark/light theme, toasts with undo for deletes.
- Installable as a **PWA** (opens in its own window like a desktop app).

**Session security for the SPA**: an `HttpOnly`, `Secure`, `SameSite=Strict` session cookie plus a CSRF header on every mutating request; no tokens in `localStorage`.

```
┌ CECI ────────────────────────────────────── [env: ● prod ▾]  [⌘K search]  admin ▾ ┐
│ Dashboard │ Configs │ Collections │ Certificates │ Services │ Audit │ Settings  │
├───────────────────────────────────────────────────────────────────────────────────┤
│ Configs › api.env                  Compare: [dev ✓] [staging ✓] [prod ✓]  Keys|Text │
│ ┌──────────────┬───────────────┬────────────────┬─────────────────┐                 │
│ │ KEY          │ dev           │ staging        │ prod            │                 │
│ │ DATABASE_URL │ postgres://l… │ postgres://s…  │ ••••••• (reveal)│                 │
│ │ REDIS_URL    │ redis://loc…  │ redis://stg…   │ ⚠ missing       │                 │
│ │ LOG_LEVEL    │ debug         │ info           │ info            │                 │
│ └──────────────┴───────────────┴────────────────┴─────────────────┘                 │
└───────────────────────────────────────────────────────────────────────────────────┘
```

Pages:
- **Dashboard**: expiring certs, recent changes, denied requests, KV collection sizes.
- **Configs**: editor, version history, compare (key matrix or read-only text merge view). Copying a key to other envs is *not built*.
- **Collections**: table browser with key/value/TTL/labels, inline edit, a "time left" column, an RLS policy editor with a test panel.
- **Certificates**: inventory with expiry bands, import, issue, download bundle, bindings, revoke.
- **Services**: service principals, enrollment tokens, issued certs, connection snippets.
- **Audit**: filterable log, chain-verify button.
- **Settings**: optional features (on or off), environments and network policies, auth (local/OIDC), notifications, backups, CA.

Prod is always tinted (red top border) so you know which environment you are editing.

---

## 12. CLI (same binary)

```
ceci init                     # create db, KEK, CA, first admin, server cert
ceci serve [--config ceci.yaml]
ceci doctor | health
ceci service install | start | stop | status | remove   # Windows
ceci admin reset-password NAME | reset-totp NAME | reset-passkeys NAME
ceci ca show | rotate-intermediate | rotate-codesign
ceci kek rotate | split | combine | seal | unseal
ceci license show | apply FILE [--force --reason R] | verify FILE [--keys F] | reset-clock --reason R
ceci enroll --server URL --token T --out DIR [--ca-fingerprint sha256:…]   # fleet tokens: [--agent-config FILE] [--machine-id ID]
ceci renew  --server URL --dir DIR [--if-expiring 30d]
ceci sign-cert --project P [--ttl 1h] [--out DIR] [--wait] | --request ID   # code-signing certificate for a key made here (CECI_TOKEN or CECI_CERT/KEY)
ceci verify-bundle --digest ALG:HEX (--attestation F --release-keys F | --sig F --cert F --ca F --root F [--crl F]) [--online URL]   # offline check of either path
ceci agent  --config agent.yaml           # renew certs + file sinks on remote hosts; short-lived identities renew at 50% ± 10%; trust_stream: true reacts to CA rotations/revocations at once; sends a heartbeat after each check
ceci run --env ENV [--config NAME]... [--cert NAME] -- CMD...   # inject config + certs, run CMD
ceci audit verify | prune
ceci backup --out FILE
ceci restore [--yes] [--backup-key SPEC] FILE
ceci version
```

*Not built:* `ceci kv`, `ceci config`, `ceci cert`, `ceci audit export`, `ceci admin create-user` and `disable-local-login`. Use the web app or the API for the first three; `auth.local_login: false` turns password sign-in off for everyone but owners.

The client commands read `CECI_SERVER`, `CECI_TOKEN` or `CECI_CERT/CECI_KEY/CECI_CA` from the environment. A profile file is *not built*.

---

## 13. Configuration file (`ceci.yaml`)

```yaml
data_dir: /var/lib/ceci
listen: 0.0.0.0:8443
# unix_socket: /run/ceci/ceci.sock    # planned, not built
public_url: https://ceci.internal:8443
trusted_proxies: [127.0.0.1/32]

mtls_listen: 127.0.0.1:8443     # service listener with CECI's internal cert; "off" disables

tls:
  internal: false                # true: serve `listen` with a cert from the internal CA
  hosts: [ceci.internal]         # extra names for CECI's own certificate
  # cert_file: /etc/ceci/tls/cert.pem
  # key_file:  /etc/ceci/tls/key.pem
  client_auth: optional          # optional | require

pki:
  default_ttl: 90d
  server_ttl: 90d
  crl_distribution_points: true  # new leaves name their CRL under public_url (only when public_url is set)
  release_keys: hybrid           # new release keys: Ed25519 + ML-DSA-65; or ed25519, for verifiers without ML-DSA-65

inject:
  allowed_dirs: [/var/lib/ceci/out]
  allow_hooks: true

master_key: file:/etc/ceci/master.key   # or env:CECI_MASTER_KEY, cred:master.key, dpapi:PATH

auth:
  local_login: true              # false once OIDC works: then only owners can use a password
  totp: optional                 # optional | required
  oidc:
    enabled: false
    issuer: https://auth.example.com/realms/main
    client_id: ceci
    client_secret: env:CECI_OIDC_SECRET
    scopes: [openid, profile, email, groups]
    groups_claim: groups
    group_bindings:
      ceci-admins: [{ role: admin, scope: "**" }]
      devs: [{ role: editor, scope: "proj/shop/env/dev/**" }]
  jwt:
    rotate_every: 7d             # JWT signing key; the next one is in the JWKS 24h before it signs (minimum 2d)

audit:
  reads: sampled                 # sampled | all | none
  read_sample_window: 10m
  retention:
    events: 365d                 # writes, auth, denials, reveals
    reads: 30d                   # sampled service reads
  max_rows: 0                    # 0 = no cap
  stream: none                   # none | stdout | file:/var/log/ceci/audit.jsonl

kv:
  sweep_interval: 30s

notify:
  cert_expiry_days: [30, 7, 1]
  webhooks: [ { url: env:CECI_WEBHOOK_URL, format: slack } ]

backup:
  schedule: "0 3 * * *"
  keep: 14

features:                        # optional parts, all on by default; one named here cannot be changed in the web app
  # passkeys, backup_downloads, acme, code_signing, fleet: true | false

license:
  trust_bundle: ""               # vendor keys for license files; only read by builds without built-in keys
```

The common keys can also be set with an environment variable: `CECI_LISTEN`, `CECI_AUTH_OIDC_ISSUER`, … (`applyEnv` in `internal/config/config.go` has the full list).

---

## 14. Distribution

**Release artifacts** (GoReleaser): `ceci_<ver>_{linux,darwin,windows}_{amd64,arm64}.tar.gz` (`.zip` on Windows), checksums and `ghcr.io/sepiolina/ceci:<ver>` (distroless). A cosign signature and `.deb`/`.rpm` packages are *not built*.

**`install.sh`**: installs a program you built or downloaded yourself (`BIN=…`) → `/usr/local/bin/ceci` → create the `ceci` user and `/var/lib/ceci` → run `ceci init` → install and start the systemd unit, or print the pm2 command. Downloading a release and checking its checksum is *not built*.

**pm2 — `ecosystem.config.js`**
```js
module.exports = {
  apps: [{
    name: "ceci",
    script: "/usr/local/bin/ceci",
    args: "serve --config /etc/ceci/ceci.yaml",
    interpreter: "none",          // native binary, not node
    exec_mode: "fork",            // single instance: SQLite has one writer
    instances: 1,
    autorestart: true,
    max_restarts: 10,
    kill_timeout: 10000,          // allow graceful shutdown + WAL checkpoint
    env: { CECI_MASTER_KEY_FILE: "/etc/ceci/master.key" },
  }]
};
```
Services under pm2 use CECI like this:
```js
{ name: "billing", script: "ceci", interpreter: "none",
  args: "run --env prod --config billing.env --cert billing -- node /srv/billing/server.js" }
```

**systemd** (`ceci.service`): `User=ceci`, `RuntimeDirectory=ceci`, `StateDirectory=ceci`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`. Changed settings need a restart.

**Docker**: `docker run -v ceci-data:/data -p 8080:8080 -p 8443:8443 -e CECI_TLS_INTERNAL=true ghcr.io/sepiolina/ceci`.

**`cecipack` (release wizard)**: a separate binary (`cmd/cecipack`, Charm huh/lipgloss/bubbletea) started with `build.bat` or `build.sh`, that builds one archive (`release/CECI.tar.gz` for Linux, `release/CECI.zip` otherwise) for a chosen OS/arch and runner (script, pm2, systemd, Windows service). It asks for the address and extra names, ports, HTTPS and optional features, which become `ceci.yaml`. It builds the web app when that is missing or older than its source. It cross-compiles `ceci` (CGO-free), renders the templates in `internal/pack/templates` (CRLF for Windows), and writes `release.json` and `SHA256SUMS`. It can also seed a *prefilled* release: projects, app principals, tokens and mTLS certificates are created in-process, and the secrets go to a file outside the archive. `cecipack gui` is the same in the browser: a loopback-only HTTP server on a random port with an embedded page, no build step and no extra dependency. API calls need a random token from the URL fragment, and requests with another `Host` are refused. `cecipack test` unpacks a release, checks it, and, when it targets the current platform, starts it on free ports, signs in, round-trips a config, and calls the API with an app token and over mTLS. `ceci serve` binds every port before it prints its "CECI is running" box in a terminal, and explains a busy port in plain words (Winsock error codes included).

**`ceci doctor`**: a read-only health check with one line per area (settings, data folder, master key, database `quick_check`, audit chain, owners, leftover first-start password, CA and certificate expiry, ports, HTTPS on a network address, Windows service state). A busy port is reported as "CECI is running" when `/readyz` answers with CECI's `X-Request-ID`, otherwise as another program. It never creates the data folder, key or database, and as root it does not open a database owned by another user (that could leave root-owned WAL files). Every release has `check.bat`/`check.sh`, and `cecipack test` runs it against the live instance.

**Windows service** (`ceci service`, `golang.org/x/sys/windows/svc`): `install` registers `ceci.exe serve --config <abs> --env-file <abs>` (automatic, delayed start, restart on failure 3× after 5 s) and updates an existing registration. Under the service manager `serve` changes to the config's folder (relative `data_dir` keeps working), redirects stdout/stderr to `ceci.log` (rotated at 10 MB) and reports *running* only after the ports are bound. `--env-file` loads `.env` without overriding variables that are already set. Default account is LocalSystem; `--account` picks another. The cecipack runner `service` adds `install-service.bat` (asks for elevation, installs, starts, shows the first-start password) and `remove-service.bat`.

**Security checks** (`.github/workflows/security.yml`): `govulncheck` and `npm audit` on every pull request, on `main` and once a week. Actions, tools and base images are pinned to exact versions or digests. A release signs its files and its image with GitHub artifact attestations (keyless, in Sigstore's public log); `gh attestation verify` checks them.

**CI** (`.github/workflows/ci.yml`): Ubuntu and Windows run web build, `go vet`, `go test`, `cecipack build --test` (live), and on Windows a real service install → start → `/readyz` → doctor → stop → remove. The `deploy` job installs a Linux release that the Windows runner made as a systemd service, signs in and updates it. `release.yml` publishes zips and `cecipack` binaries for `v*` tags.

**Graceful lifecycle**: SIGTERM → stop accepting → drain (10 s) → WAL checkpoint → exit. Reloading settings on SIGHUP is *not built*.

---

## 15. Project layout

```
cmd/
  ceci/          # the program: server and command line
  ceci-license/  # makes vendor keys and signs license files (not shipped)
  cecipack/      # release wizard
internal/
  server/        # router, middleware, every API handler
  store/         # SQLite, migrations (embedded .sql), single writer
  config/ app/   # ceci.yaml, wiring
  crypto/ shamir/        # master key and data keys, argon2id, offline key shares
  auth/ policy/          # users, tokens, roles, scopes; CEL for row-level security
  configs/ interp/       # config formats, secrets; ${kv:…} references
  pki/ certs/ dnsupd/    # CA, certificates, ACME, file sinks, notices; DNS updates
  sigenv/ license/ attest/ tokens/ trust/   # signed envelope, license, release keys, JWTs, trust events
  fleet/ agent/          # hosts and fleet tokens; `ceci agent`
  audit/ backup/ pack/   # hash chains, backups, release zips
  webui/                 # the built web app, embedded
pkg/verify/      # checks CECI's tokens, certificates and attestations in other programs
web/             # Svelte 5 + Vite app
deploy/  docs/  Makefile  .goreleaser.yaml
```

---

## 16. Roadmap

| Milestone | Scope |
|---|---|
| **M1: core** ✅ | `init`/`serve`, SQLite + migrations, envelope encryption, local auth + API tokens, environments, configs with versions + key-matrix compare, KV CRUD with TTL + sweeper, audit hash chain, minimal UI, pm2/systemd files. |
| **M2: PKI and mTLS** ✅ | Internal CA, issue/import/track certs, expiry notifier, bundle download, `enroll`, mTLS auth, CRL/deny-list, file sinks + reload hooks, `ceci run`. |
| **Projects + easy mode** ✅ | Projects with their own environments, project switcher, all-projects home, getting-started checklist, New project and Connect an app dialogs. |
| **Release wizard** ✅ | `cecipack`: wizard + `build`/`test` commands, plug-and-play `CECI.zip` for Windows/Linux with script, pm2, systemd or a Windows service, optional prefilled secrets, live self-test; `ceci doctor`; CI on Linux + Windows and tagged releases. |
| **M3: access** ✅ | Per-environment network policies (allow/deny CIDRs, require mTLS), OIDC sign-in with PKCE, JIT users and group → role bindings, `local_login: false` with owner break-glass, RLS with CEL per action + test panel. Then: IP auto-map, four-eyes approval for config changes, TOTP with recovery codes. Later: passkeys. Not built: CEL IP rules, OIDC as resource server. |
| **M4: polish** ✅ | Scheduled backups (cron schedule, integrity-checked copies, keep N, status in UI/doctor/metrics) + `ceci restore`; `/metrics` (Prometheus text format, no client library); live updates over SSE (`?watch=1` per collection, `/events` per project, every event re-checked against roles, private rows, RLS and network policy); `ceci agent` (identity renewal, owned-certificate sync, reload hooks, systemd unit, Windows service). Then: GoReleaser (archives for 6 platforms, SHA256SUMS, multi-arch image on ghcr.io, one GitHub release with the cecipack zips) and a hardened image (distroless, non-root, `ceci health` HEALTHCHECK, `CECI_TLS_INTERNAL`/`CECI_TLS_HOSTS`). Also built: the text merge view (two columns, read-only) and `install.sh` for a program you built. |
| **M5: zero-trust control plane** ✅ | Designed in [`docs/rfc/RFC-005-ZERO-TRUST-CONTROL-PLANE.md`](docs/rfc/RFC-005-ZERO-TRUST-CONTROL-PLANE.md), tracked in [`docs/rfc/M5-PROGRESS.md`](docs/rfc/M5-PROGRESS.md). Built: OID registry and release guard, signed envelope (`internal/sigenv`, `ceci-license`), license controller (`internal/license`, `/v1/license`, `ceci license`, Settings → License, banner, metrics; the first gate is `feature:codesign` for new signer certificates), trust event stream (`/v1/trust/events`) and per-issuer CRLs with CRL Distribution Points in new leaves, service JWTs for downstream services (`POST /v1/auth/token`, `/.well-known/jwks.json`, audiences, key rotation, `pkg/verify`). Capability certificates: short-lived client profiles (`short-client-24h/8h/4h`, `GET /v1/cert-profiles`) whose non-critical `id-ceci-ce-capabilities` extension records the service's roles, scopes, place, entitlements and license state at issue time, plus the `id-ceci-cp-shortLived-v1` policy; the agent renews them at 50% ± 10% and can follow the trust stream. Code signing, path A: a separate code-signing CA (never trusted for mTLS), short-lived signer certificates for keys that stay with the signer (`ceci sign-cert`, 15 min–24 h, gated by `feature:codesign`), artifact receipts, revocation with trust events and CRLs, and a built-in `signer` role. Four-eyes code signing (a second person approves each certificate or signature), path B release attestations signed with CECI's release keys (`/pki/release-keys.json`, rotation and withdrawal), `ceci verify-bundle` for offline checks, and a per-project Code signing page. Host inventory: a `hosts` table, agent heartbeats over mTLS (`POST /v1/agent/heartbeat`, flushed once a minute), `GET /v1/projects/{p}/hosts` with search, filters, stale/renew-due status and keyset paging, paging for `/v1/certs`, `seats_used` in the license status and the `ceci_hosts` metric. Fleet enrollment: reusable fleet tokens limited by networks, uses and time (`ceci_flt_`, gated by `feature:fleet` and the seat cap), one certificate per host with `ceci://host/<id>`, reinstall handling, bulk revoke of up to 5,000 hosts in one transaction, and a per-project Fleet page. Custom roles (`/v1/roles`, Settings → Roles), checked by perm everywhere a role is looked up. KV references in configs (`${kv:…}`). Offline Shamir shares of the master key (`ceci kek split`/`combine`). CECI's OIDs use its IANA enterprise number, 68178. A database written by a newer CECI is now refused at start and by `ceci restore`. |
| **After M5** ✅ | ACME client for public certificates (RFC-007), master key sealed with systemd-creds or DPAPI (RFC-006), ML-DSA-65 signatures on licenses and release attestations (RFC-005 §4.7), built-in license vendor keys, changing the master key (`ceci kek rotate`, §9). |

**Described in this document but not built** (checked against the code on 2026-12-24):

| Area | Not built |
|---|---|
| Access | CEL IP rules, `ui_allow_cidrs` and a separate admin listener (§5.2); OIDC as resource server and API tokens limited to IP ranges (§6.1); general rate limits (§9) |
| Same-host services | Unix socket listener and peer credentials (§3, §5.4, §6.1) |
| Configs | Three-column merge view, copying a key to other environments, `${cert:…}` and cross-environment references (§5.1) |
| Collections | JSON Schema for values, `audit_expiry` (§5.3) |
| Certificates | Offline root key, SMTP notices, `.p12` in file sinks, webhooks as reload hooks (§5.4) |
| Audit | Signed daily anchors, `traceparent`, `ceci audit export` (§7) |
| Web app | Live audit rows and renewals, a diff on edit conflicts (§11) |
| CLI | `ceci kv`, `ceci config`, `ceci cert`, `ceci admin create-user`, profile file (§12) |
| Distribution | `.deb`/`.rpm`, an installer that downloads releases, reload on SIGHUP (§14) |
| Guides | Backups with Litestream |

---

## 17. Decisions

| # | Question | Decision |
|---|---|---|
| 1 | Multi-tenant? | **Single-tenant.** One instance, mostly one user. No workspaces. RBAC stays (it is what keeps *services* apart), but the first user is `owner` and the UI hides role management until a second person is added. |
| 2 | Who creates a service's private key? | **Both ways allowed everywhere.** Download bundle (CECI creates the key, one-time link) is the default; enrollment token (the service creates its key) is available. |
| 3 | Audit volume | **Sample reads**, always log writes/denials/reveals. **Retention is configurable**, separately for writes and reads, with an optional row cap (§7). |
| 4 | Root CA | **Keep root + intermediate on the server**, encrypted, for one-click issuing. Offline root is an optional hardening step later. |
| 5 | UI | **App-like SPA** (Svelte 5), embedded in the binary (§11). |
