# RFC-007: ACME client for public certificates

| | |
|---|---|
| Status | **Built**. Section 10 decided as recommended (section 11). Operations guide: [docs/guides/acme.md](../guides/acme.md). |
| Follows | DESIGN.md §1 non-goals ("ACME *client* for public certs is a later option"), §5.4 certificates, §11 roadmap "Later" |
| Scope | CECI orders, renews and delivers certificates from a public (or private) ACME CA such as Let's Encrypt. CECI does **not** become an ACME server. |

## 1. Problem

CECI already tracks public certificates (imported, usually without a key) and alerts before they expire. But
someone still renews them by hand, or runs certbot or acme.sh next to CECI and copies files around. The
renewal deadline is getting tighter every year:

| When | Public TLS certificate lifetime (Let's Encrypt default) | Source |
|---|---|---|
| today | 90 days (`classic`), 45 days opt-in (`tlsserver`), ~6 days (`shortlived`) | LE profiles page |
| 10 Feb 2027 | 64 days | LE upcoming features |
| 15 Mar 2027 | CA/Browser Forum ceiling 100 days, authorization reuse 100 days | LE profiles page |
| 16 Feb 2028 | 45 days | LE upcoming features |
| 15 Mar 2029 | CA/B ceiling 47 days, authorization reuse 10 days | LE profiles page |

Let's Encrypt also stopped sending expiry e-mails in June 2025. With 45-day certificates, renewing by hand
stops being realistic. CECI already has what an ACME client needs around it: encrypted key storage, an
inventory, expiry alerts, file sinks with reload hooks, `ceci run`, `ceci agent`, and an audit log. Only the
ordering is missing.

## 2. Goals and non-goals

Goals:

- Order, renew and revoke certificates from any RFC 8555 directory: Let's Encrypt (production and staging),
  ZeroSSL, Google Trust Services, Buypass, or a private `step-ca`. External account binding (EAB) is supported
  where the CA requires it.
- Renew **unattended**, following the CA's renewal window (ARI, RFC 9773) when offered, otherwise at 2/3 of the
  lifetime, with jitter and backoff.
- Deliver through the **existing** bindings: file sink plus reload hook, `ceci run`, `ceci agent`. A service
  does not care whether its certificate came from the internal CA or from ACME.
- Optionally serve CECI's own `listen` HTTPS with an ACME certificate.
- Pure Go, `CGO_ENABLED=0`, Linux and Windows, **no new module dependency**.

Non-goals:

- Being an ACME server (unchanged non-goal).
- **Public client certificates.** Let's Encrypt removed the TLS client-auth EKU in 2026 (the `tlsclient`
  profile ended on 8 July 2026), and other public CAs are doing the same. mTLS identities stay on the internal CA.
- Built-in API drivers for dozens of DNS providers (see 4.2 and Q2).
- Wildcards through `http-01`, which the protocol does not allow.

## 3. Constraints that shape the design

1. **On-prem hosts are often not reachable from the internet.** `http-01` and `tls-alpn-01` need the CA to
   connect to the name being validated. For internal names on a public domain (`git.example.com` that only
   resolves inside), only `dns-01` works. So `dns-01` is a first-class path, not an extra.
2. **Certificate Transparency makes every name public.** A publicly trusted certificate puts its names in CT
   logs, so `jira-legacy.corp.example.com` becomes world-readable. CECI warns on the order form and in the
   API response. A wildcard (`*.corp.example.com`, `dns-01` only) is the usual answer.
3. **Rate limits.** Let's Encrypt allows 5 certificates per exact set of names per 7 days, 5 failed
   authorizations per name per account per hour, and 50 certificates per registered domain per 7 days. ARI
   renewals that name the certificate they replace are exempt. A broken DNS hook that retries every minute
   would lock a name out, so retries back off (6.3) and a "test against staging" button exists.
4. **Authorization reuse shrinks** to 10 days in 2029, so every renewal will need a fresh challenge. The
   challenge path must be just as unattended as the renewal.
5. **`dns-persist-01`** (a persistent TXT record naming the account, so no per-order DNS change) is an IETF
   draft. Let's Encrypt has it in staging, and production is not dated (it was still blocked in June 2026).
   This RFC leaves room for it (4.2) but does not depend on it.

## 4. Design

### 4.1 The ACME library

`golang.org/x/crypto/acme` is already in `go.mod` (v0.61.0, the same module as `x/crypto`). It covers RFC 8555
orders, EAB, IP identifiers and ACME profiles (`WithOrderProfile`). It does **not** cover ARI: there is no
`renewalInfo` call and no `replaces` field on new orders (golang/go#60958).

- ARI *lookup* is an unauthenticated GET of `renewalInfo/<AKI>.<serial>`. CECI does that itself (about 60 lines,
  reading the `renewalInfo` URL from the directory JSON).
- ARI *replaces* (needed for the rate-limit exemption) needs a field in the signed new-order request, and the
  option type in `x/crypto/acme` is sealed. See Q1 for the choice.

### 4.2 Challenges

| Type | How CECI answers it | When to use it |
|---|---|---|
| `http-01` | CECI serves `/.well-known/acme-challenge/<token>` on its normal listener **and** on an optional `acme.http_listen` (for example `:80`). That listener serves only challenges and redirects everything else to `public_url`. A reverse proxy in front can forward that one path to CECI instead. | public names that point at CECI or its proxy |
| `dns-01` via a **hook** | CECI runs an operator-configured command with `CECI_ACME_ACTION=present\|cleanup`, `CECI_ACME_DOMAIN`, `CECI_ACME_FQDN` (`_acme-challenge.…`) and `CECI_ACME_VALUE`. It then waits until the TXT record is visible on the zone's authoritative servers before telling the CA to validate. The same contract as certbot's `--manual-auth-hook` and lego's `exec` provider, so existing scripts (acme.sh `dnsapi`, `lego` and the like) plug in. | internal names, wildcards, any DNS provider |
| `dns-01` via **RFC 2136** (built in) | dynamic DNS update with TSIG (HMAC-SHA256) to BIND, Knot, PowerDNS or Windows DNS, written against the standard library (no `miekg/dns`). | on-prem DNS servers |
| `dns-01` **manual** | shows the TXT record in the web app and waits for "I added it". Useful for a first try; never for renewals. | trying it out |
| `tls-alpn-01` | not offered: it needs port 443 owned by CECI, which is rare on a host that runs other services. | — |
| `dns-persist-01` | later, once a CA has it in production: one TXT record at setup, then no DNS change per order. | later |

Hooks run under the same switch as reload hooks (`inject.allow_hooks`, owner-only configuration, every run audited
with its exit code and the first 4 KB of output). A hook's secrets (a DNS API token, for example) come from KV
through the RFC-005 interpolation (`${kv:…}`) into its environment, so they are encrypted at rest and audited
when read.

### 4.3 Data model (one migration)

```sql
CREATE TABLE acme_accounts (
  id          INTEGER PRIMARY KEY,
  name        TEXT UNIQUE NOT NULL,         -- "letsencrypt", "letsencrypt-staging", "zerossl"
  directory   TEXT NOT NULL,                -- directory URL
  account_url TEXT NOT NULL DEFAULT '',     -- kid, after registration
  contact     TEXT NOT NULL DEFAULT '',     -- optional mailto:
  key_enc     BLOB NOT NULL, dek BLOB NOT NULL,   -- account key (ECDSA P-256), envelope-encrypted
  eab_kid     TEXT NOT NULL DEFAULT '',     -- the HMAC key is used once at registration and not kept
  tos_agreed  TEXT NOT NULL DEFAULT '',     -- terms URL the owner accepted, and when (audit)
  created_by  TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE acme_solvers (                 -- how to answer challenges, reusable by many certificates
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('http-01','dns-01-hook','dns-01-rfc2136','dns-01-manual')),
  config TEXT NOT NULL,                     -- JSON; secrets as ${kv:…} references only
  created_at INTEGER NOT NULL
);
```

`certificates.source` gains `'acme'` (the CHECK constraint is rebuilt in the migration, the SQLite way).
`params` holds `{account, solver, profile, names, key_type, must_staple:false}` and is reused on renewal, as
for issued certificates. The last order's state (`pending`, `valid`, `invalid` and the CA's problem document)
goes into a small `acme_orders` log so the UI can show why a renewal failed. Everything else (key encryption,
chain, bindings, notices, expiry metrics) is the existing certificate machinery.

### 4.4 Ordering and renewing

1. An owner creates an **ACME account**: picks a directory (Let's Encrypt and its staging are presets), sees the
   CA's terms URL and accepts them explicitly (recorded with the URL and time), optionally gives an EAB key.
2. A principal with `admin` on `cert/<name>` (the permission that issues internal certificates today) orders a certificate: names, account, solver, ACME profile (Q3) and key type
   (ECDSA P-256 by default, RSA 2048/3072 or P-384 on request). CECI generates the key, sends the CSR and
   stores the result as source `acme`.
3. The renewal loop (the existing `run.go` ticker) picks up `acme` certificates as well. For each one it asks ARI
   for the suggested window (cached per the `Retry-After` header) and picks a random time inside it. Without
   ARI it renews at 2/3 of the lifetime. A new key is generated each time unless `reuse_key` is set.
4. On success the bindings apply exactly as for internal certificates, so the file sink writes and the reload
   hook runs. An `op: renew` event goes on the bus.
5. Revoking an `acme` certificate in CECI also revokes it at the CA (reason `superseded` or the one given).
6. `ceci agent` can hold the key itself: the agent sends a CSR, CECI orders and returns the chain. This uses the
   same agent channel as internal certificates (phase 3).

### 4.5 CECI's own HTTPS certificate

`tls.acme: {account: letsencrypt, solver: …, names: [ceci.example.com]}` makes `listen` use an ACME
certificate. It is mutually exclusive with `tls.internal` and `tls.cert_file`. Until the first certificate
arrives, CECI serves the internal certificate so it is never down for lack of one. `mtls_listen` keeps the
internal CA (clients authenticate against it).

### 4.6 Failure handling

- A failed order is retried with backoff: 15 min, 1 h, 4 h, then every 12 h. It never retries faster than the
  CA's own `Retry-After`. Failed authorizations count against the 5-per-hour limit, so CECI stops a name
  after 3 failures in an hour.
- The cert notices (webhook, SMTP, `ceci_cert_expiry_seconds`) already cover "renewal keeps failing". A new
  notice kind `acme_failed` carries the CA's problem `type` and `detail`.
- `ceci doctor` reports ACME accounts that cannot reach their directory, solvers whose hook is missing or not
  executable, `http_listen` not bindable, and any `acme` certificate within 1/3 of its lifetime with a failed
  last order.

## 5. API and UI

| Endpoint | Who | What |
|---|---|---|
| `GET/POST/DELETE /v1/acme/accounts` | owner | register (with terms acceptance) or deactivate |
| `GET/POST/PUT/DELETE /v1/acme/solvers` | owner (hooks run commands) | solver configuration |
| `POST /v1/acme/solvers/{name}/test` | owner | dry run against the **staging** directory for a given name |
| `POST /v1/certs` with `"source":"acme"` | `admin` on `cert/<name>` | order; the response lists the CT warning |
| `POST /v1/certs/{name}/renew` | `admin` on `cert/<name>` | renew now (ARI or not) |
| `GET /v1/certs/{name}/acme` | `read` on `cert/<name>` | last orders and problems |

Web app: Certificates → New → "Public (ACME)", with the CT warning shown inline. Settings → ACME holds
accounts and solvers.

Audit events: `acme.account.create`, `acme.account.deactivate`, `acme.solver.*`, `cert.acme.order`,
`cert.acme.renew`, `cert.acme.fail`, `cert.acme.revoke`, and `acme.hook.run` with its exit code.

## 6. Security

| Risk | Mitigation |
|---|---|
| Account key theft lets someone revoke our certificates or order new ones for names whose authorizations are still valid | the key is envelope-encrypted like every CECI key; owner-only access; no export API |
| DNS API token in a hook | stored in KV (encrypted), injected per run, never logged; the hook output is truncated to 4 KB and the token value is masked in it before it is stored |
| Hook = command execution | only with `inject.allow_hooks`, owner-only, the command path must be absolute and, on Linux, not group- or world-writable (a new check, also applied to reload hooks) |
| Internal hostnames leaking via CT | warning at order time; wildcard via `dns-01` recommended in the docs |
| `http_listen` on :80 exposed | serves only `/.well-known/acme-challenge/*` (and a redirect); no API, no web app |
| A compromised CECI orders certificates for any name its solver can answer | per-solver allow-list of domain suffixes (`domains: [example.com]`); orders outside it are refused |

## 7. Compatibility

- One migration (new tables, `source` CHECK widened). No change to existing certificates or APIs.
- Old binaries refuse the newer schema as they do today (`NewerSchemaError`).
- Imported public certificates stay as they are. "Convert to ACME" re-orders with the same names and switches
  the bindings once the new certificate is valid.

## 8. Plan (one PR each, same working loop as M5)

1. **Core**: migration, accounts, `http-01` solver (CECI listener plus `acme.http_listen`), order and renew
   on request, storage as source `acme`, existing bindings, audit, API. Tests against **Pebble**
   (Let's Encrypt's test CA, run in CI with `go run github.com/letsencrypt/pebble/v2/cmd/pebble@<pinned>`, so
   `go.mod` is unchanged) plus unit tests with an in-process fake directory.
2. **Unattended**: ARI lookup, the renewal loop with jitter and backoff, the `acme_failed` notice, doctor
   checks, the `dns-01` hook and RFC 2136 solvers with the propagation check, and the staging dry run.
3. **Edges**: `tls.acme` for CECI's own listener, agent CSR orders, revoke at the CA, "convert to ACME", web
   app screens, docs (operations guide plus DESIGN.md §5.4).

## 9. Testing

- Pebble in the Linux CI job: order, renew, revoke, an invalid challenge, profiles and ARI (Pebble supports
  both). The Windows job runs the unit tests only.
- Fake directory (`httptest`): nonce handling, `badNonce` retry, `rateLimited` with `Retry-After`, EAB, terms
  change.
- Hook contract: a test hook script records its environment; the propagation check against a fake DNS server.
- RFC 2136: wire format against known-good packets, TSIG signing against RFC 8945 test vectors.
- A manual run against Let's Encrypt **staging**, recorded in the PR.

## 10. Open questions for Mai

1. **Library:** use `x/crypto/acme` and add the ARI `replaces` field once Go supports it (recommended: it is
   maintained by the Go team and needs no new code for JWS or nonces; losing the ARI rate-limit exemption only
   matters past 5 renewals of one name per week), or write CECI's own small RFC 8555 client on `go-jose`
   (already a dependency, about 800 lines) to get `replaces` now?
2. **DNS providers:** hook plus RFC 2136 plus manual only (recommended: covers every provider through existing
   scripts, no dependencies), or also built-in Cloudflare and Route 53 drivers?
3. **Default ACME profile:** `tlsserver` (45 days, recommended: matches where the industry lands in 2028, so
   renewal problems show up now and not later) or `classic` (90 days, today's default)?
4. **CECI's own HTTPS through ACME** (`tls.acme`): in phase 3 as planned (recommended), or earlier?
5. **Scope of who can order:** anyone with `admin` on the certificate, with owner-managed accounts and solvers (recommended), or
   owner-only for anything public?

## 11. Decisions and as built

Mai chose the recommended answer to every question in section 10: `x/crypto/acme` (ARI `replaces` once Go has
it), DNS through a hook plus RFC 2136 plus manual, `tlsserver` as the default profile, `tls.acme` in phase 3,
and ordering for anyone with `admin` on the certificate while owners manage accounts.

### Phase 1 (built)

- Migration 0017: `certificates.source` allows `acme` (table rebuilt, columns unchanged), `acme_accounts`,
  and `acme_orders` with one pending order per certificate name (a partial unique index).
  `acme_solvers` is left for phase 2, when there is more than one solver.
- Accounts (`/v1/acme/accounts`, owner-only; listing is open to anyone signed in so they can pick one):
  directory presets `letsencrypt` and `letsencrypt-staging` or any `https://` URL; `GET /v1/acme/directory`
  shows the terms URL, profiles and whether EAB is required. Registration needs `agree_terms` to repeat the
  CA's terms URL exactly, which is recorded with the account and in the audit event. The ECDSA P-256 account
  key is envelope-encrypted (AAD `acmeacct/<name>`). The EAB HMAC key is used once and never stored. Deleting an
  account deactivates it at the CA (best effort, the outcome is audited) and is refused while a certificate
  renews through it or an order is running.
- Orders (`POST /v1/certs/acme`, `admin` on `cert/<name>`): DNS names only (wildcards and IPs are refused
  until dns-01 and the `shortlived` profile arrive), at most 25. The profile is checked against the directory,
  and `tlsserver` is chosen when the CA offers it and none is given. Orders run in the background, so the
  request answers `202` with the order, or with `?wait=30s` (at most 45 s) `201` with the certificate, or `502`
  with the CA's problem. Every answer carries the Certificate Transparency warning.
- `http-01` is answered at `/.well-known/acme-challenge/{token}` on every listener, and on the optional
  `acme.http_listen` (for example `:80`), which serves nothing else and redirects other paths to `public_url`.
  Tokens live in memory only while their authorization is being validated.
- The result is checked before it is stored: the key matches, every name is covered, and the chain status is
  recorded as for imports. It is stored as source `acme` with the key kept (bindings need it), and
  `params.acme_account` / `params.acme_profile` are reused on renewal.
- Renew on request: `POST /v1/certs/{name}/renew` on an `acme` certificate starts a renewal order (new key,
  same names) and applies the bindings when it succeeds. **There is no automatic renewal yet**: that needs the
  backoff and ARI of phase 2, so the auto-renew loop still only picks up internal certificates.
- Failures go to `acme_orders.problem` (the CA's problem type and detail, including per-name subproblems),
  shown at `GET /v1/certs/{name}/acme` and `GET /v1/acme/orders/{id}`. Orders left pending by a restart are
  closed as interrupted when CECI starts.
- Audit: `acme.account.create`, `acme.account.delete`, `cert.acme.order`, `cert.acme.renew` (requested),
  `cert.acme.issue`, `cert.acme.renewed` (done), `cert.acme.fail`.
- Doctor checks the `acme.http_listen` port. The web app labels ACME certificates and explains how to renew them;
  the order and account screens come in phase 3.
- Tests: an in-process fake RFC 8555 CA (`internal/server/acme_test.go`) that registers accounts, enforces
  terms and EAB, issues http-01 challenges that it validates by fetching CECI's answer, and signs the CSR. It
  covers order, renew, a failed validation, refusals, permissions and account deletion.

### Phase 2 (built)

- Migration 0018: `acme_solvers`, `acme_renewals`, and `acme_orders.kind` gains `test`.
- **Solvers** (`/v1/acme/solvers`, owner-only to change; anyone signed in sees names, kinds and domains):
  `http-01`, `dns-01-hook` and `dns-01-rfc2136`, each with an optional allow-list of domain suffixes that orders
  must stay inside. Orders name a solver with `solver`; without one CECI answers http-01 itself. Wildcards are
  accepted with dns-01 solvers.
  - Secrets (the TSIG key, the hook's environment) are envelope-encrypted per solver (AAD
    `acmesolver/<name>`) and never returned; a replace that leaves them empty keeps them. **Deviation:** hook
    secrets are stored in the solver rather than read from KV through `${kv:…}`, so a background renewal needs no
    project or environment context.
  - Hook: absolute path, a regular executable file not writable by group or others (Unix), only with
    `inject.allow_hooks`, 2-minute timeout, environment `CECI_ACME_ACTION` (`present`/`cleanup`),
    `CECI_ACME_DOMAIN`, `CECI_ACME_FQDN`, `CECI_ACME_VALUE`, `CECI_ACME_SOLVER` plus `PATH` and the solver's
    variables. Each run is audited (`acme.hook.run`, exit code, first 4 KB of output with secret values masked).
    The path check applies to solver hooks only; reload hooks stay shell commands as before.
  - RFC 2136: a new package `internal/dnsupd` writes UPDATE messages and TSIG (HMAC-SHA256 or HMAC-SHA512) with
    the standard library, sends them over TCP, and checks the signed answer. Its MAC is pinned in a test against
    an independent implementation (miekg/dns). Updates are only sent signed.
  - Propagation: before telling the CA to validate, CECI asks every authoritative server of the zone (or the
    solver's `nameservers`) over TCP until all return the value, polling every 5 s up to
    `propagation_timeout` (default 3 m, at most 30 m). For an internal zone that public DNS does not know, an
    RFC 2136 solver falls back to its own primary. The record is removed after validation, whatever the outcome.
- **Dry run** (`POST /v1/acme/solvers/{name}/test {account, name}`, owner-only): the solver proves control of
  one name with the account's CA, then the authorizations are deactivated and nothing is issued. Use a staging
  account to stay clear of production limits.
- **Automatic renewal** for `acme` certificates with `auto_renew` (now allowed for them): every 5 minutes the
  loop reads the CA's ARI window (`renewalInfo`, RFC 9773 cert ID from the AKI and serial; re-read after
  `Retry-After`, clamped to 1–24 h) and picks a random time inside it, or 2/3 of the lifetime plus up to 2 %
  when the CA has no ARI. A moved window is picked again. Failed automatic renewals back off 15 min, 1 h, 4 h,
  then 12 h, and each one sends a `cert.acme_failed` notice through the existing webhooks with the CA's
  problem. Success clears the schedule. The schedule is shown at `GET /v1/certs/{name}/acme` (`renewal`).
  `replaces` (the ARI rate-limit exemption) still waits for `x/crypto/acme` (Q1).
- **Doctor**: directory reachable per account, solver problems (hook path, hooks disabled, secrets unreadable),
  certificates whose automatic renewal is failing, and certificates with auto-renew off.
- **Tests**: the fake CA gained dns-01, wildcards, ARI and authorization deactivation; tests cover RFC 2136
  (wildcard order, dry run, records removed, secret not stored in clear), the hook (Unix), automatic renewal
  inside an ARI window, backoff and the failure notice. `TestACMEPebble` runs against **Pebble** v2.10.3 in the
  Linux CI job (real JWS, nonces, profiles, chain and ARI; `PEBBLE_VA_ALWAYS_VALID`, so challenge answering is
  covered by the fake CA tests).
- **Not done**: a run against Let's Encrypt staging. It needs a public DNS name and an RFC 2136 or hook-capable
  DNS zone (or port 80 reachable from the internet), which the build environment does not have. The dry run
  endpoint is the way to do it on a real install.

### Phase 3a (built)

Phase 3 is split in two. 3a is the server side and the agent; 3b is `tls.acme`, the web screens and the guide.

- Migration 0019: `acme_orders` gains kind `convert`, status `awaiting_csr` and `csr` (the host's CSR, kept only
  while the order runs).
- **Revoke at the CA.** `POST /v1/certs/{name}/revoke` and `DELETE /v1/certs/{name}` revoke an `acme` certificate at
  its CA first, with the account key. If the CA refuses or cannot be reached the answer is 502 and nothing changes
  here; `local_only: true` (`?local_only=true` on delete) skips the CA, for one that is gone for good. An expired
  certificate is not sent. Audited as `cert.acme.revoke` (or `cert.delete`) with what the CA did.
  **Deviation from 4.4:** a reason that is no RFC 5280 reason is sent as `unspecified`, not `superseded`, because
  CECI does not know that it was superseded. A deleted certificate is sent as `cessationOfOperation`.
- **Convert** (`POST /v1/certs/{name}/convert-acme {account, solver, profile, key_type, auto_renew}`, `admin` on the
  certificate): orders the DNS names of an `imported` certificate with a new key and replaces it in the same row, so
  bindings, service and notes stay. Certificates with IP, e-mail or URI names are refused. Until the order succeeds
  the imported certificate is untouched; if it is replaced meanwhile the order fails. Auto-renew is on unless the
  request turns it off. Audited as `cert.acme.convert` and `cert.acme.converted`.
- **The key stays on the host.** An admin orders with `key_on_host: true` and a `service`; the order waits
  (`awaiting_csr`, 7 days at most, `DELETE /v1/acme/orders/{id}` withdraws it) until the service's host sends a CSR.
  - `GET /v1/agent/acme/{name}` tells the host the names, whether a CSR is due, the state of the last order and the
    current certificate. `POST /v1/agent/acme/{name} {csr}` starts the order. Both need the host's client certificate
    (mTLS) and only work for the service the certificate belongs to. The CSR must have exactly the names the admin
    set. **Deviation from the plan:** the host reads this one resource instead of polling an order by id.
  - `ceci agent`: a certificate with `acme: true` in `agent.yaml`. The new key waits in `.key.pending.pem` (0600) next
    to the live files and replaces them only together with its certificate, so a restart or a slow CA loses nothing.
  - The server keeps the ARI schedule but never orders for such a certificate. Failures back off and notify as in
    phase 2, and a CSR during the backoff is refused (429). A certificate that is not due can be replaced once in
    24 hours (a host that lost its key), so two hosts that share one certificate cannot run into the CA's rate limit.
  - If CECI stops during a first order, the order goes back to `awaiting_csr`.
  - Doctor warns when such a certificate has been due for more than a day (**deviation:** it does not name the host).
- **Tests**: the fake CA gained revocation; tests cover the reasons, refusals and `local_only`, conversion with a
  binding and a failed one, and the agent end to end (first order, renewal, backoff, lost key, foreign service, wrong
  names, revoked). `TestACMEPebble` also revokes at Pebble.

### Phase 3b (built)

- **`tls.acme: {account, names, solver, profile}`** (also `CECI_TLS_ACME_*`), exclusive with `tls.internal` and
  `tls.cert_file`. The certificate is an ordinary `acme` certificate called `ceci-acme`, ordered a few seconds after
  the start by the 5-minute loop and used at once, without a restart, as is each renewal.
  - `listen` picks by server name: the public certificate for the names it covers, the internal one for anything else
    (other names, IP addresses) and until the public one exists, when it has expired or when it is revoked.
    `mtls_listen` keeps the internal one.
  - A change of names, account, solver or profile in `ceci.yaml` orders again, with the old certificate in use until
    then. So does revoking `ceci-acme`. Failed orders back off as in phase 2; a changed `ceci.yaml` ends the wait.
  - `ceci-acme` cannot be deleted and its auto-renew cannot be turned off while `tls.acme` is set. Doctor shows its
    state and the CA's last problem.
- **`GET /v1/acme/orders`**: orders for names that have no certificate yet (running, waiting for a host, or failed in the
  last 7 days), limited to the names the caller may read.
- **Web app**: Settings → ACME (accounts with the CA's terms, solvers, dry run; owners only), *Order public* and the open
  orders on Certificates, and on a certificate *Convert to ACME*, *Renew*, its orders and the renewal schedule. When the
  CA does not revoke, the app asks before it goes on with `local_only`.
- **Tests**: `listen` over TLS before, during and after orders, renewal, changed names and a revocation; the order list and
  its permissions; the configuration rules. The screens were clicked through against Pebble.
- **Not done**: a run against Let's Encrypt itself (see phase 2), and ARI `replaces` (Q1).

## Sources

- RFC 8555 (ACME): <https://www.rfc-editor.org/rfc/rfc8555>
- RFC 9773 (ACME Renewal Information): <https://rfc-editor.org/rfc/rfc9773.html>
- Let's Encrypt profiles: <https://letsencrypt.org/docs/profiles>
- Let's Encrypt upcoming features (64 and 45 days): <https://letsencrypt.org/upcoming-features>
- Let's Encrypt rate limits: <https://letsencrypt.org/docs/rate-limits/>
- Ending TLS client authentication: <https://letsencrypt.org/2025/05/14/ending-tls-client-authentication/>
- Expiration e-mails ended: <https://letsencrypt.org/2025/06/26/expiration-notification-service-has-ended.html>
- dns-persist-01 status: <https://community.letsencrypt.org/t/dns-persist-01-deployment-status-and-timeline/246468>
- ARI in Go's ACME package: <https://golang.org/issue/60958>
- `golang.org/x/crypto/acme` v0.61.0 (profiles, EAB, IP identifiers; no ARI): read from the module source
