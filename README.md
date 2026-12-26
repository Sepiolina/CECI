# CECI

**C**ertificate · **E**nvironment · **C**ollections kv **I**nterface — a self-hosted, single-binary
control plane for environment configs, key-value collections and certificates.

- **Projects**: one CECI holds many projects (a shop, a blog, an API…). Each has its own
  environments, config files and data, and apps connected to one cannot see another.
- **Made to be easy**: a *New project* dialog, a getting-started checklist, and *Connect an app*,
  which creates the app's login and shows copy-paste code (curl, `ceci run`, Node.js, Python).
- **One binary, one SQLite file.** The web app is built into the binary. No other services needed.
- **Configs per environment** (`.env`, JSON, YAML, TOML, text), versioned, **compared side by side**
  as a key matrix or a text diff, with secrets masked until revealed.
- **KV collections**: persistent, expiring (TTL) or mixed; REST CRUD with ETags, compare-and-swap,
  atomic batches and counters.
- **Encrypted at rest** (AES-256-GCM, per-record keys wrapped by a master key).
- **Audit log**: append-only and hash-chained; writes, sign-ins, denials and reveals are always kept,
  service reads are sampled; retention is configurable.
- **Services & tokens** with role + scope access (`env/prod/**`), optional per-token scopes.
- **Certificates**: a built-in CA issues server/client certificates in one click; imported
  certificates (PEM or PKCS#12) are tracked too. Expiry alerts go to webhooks (JSON, Slack, Discord,
  ntfy). Certificates auto-renew and can be written to files on this server with a reload command.
- **mTLS for services**: a service enrolls with `ceci enroll` (its key never leaves its host) or
  downloads a ready bundle, then calls CECI with its certificate instead of a token.

See [DESIGN.md](DESIGN.md) for the full design and roadmap.

![Compare](docs/screenshots/compare-keys.png)

## Status

| Milestone | State |
|---|---|
| M1 core: configs, compare, KV, encryption, local auth, tokens, audit, web app, pm2/systemd | **done** |
| M2 certificates: internal CA, tracking + expiry alerts, bundle download, mTLS, file injection | **done** |
| M3 access: IP allow-lists per env, OIDC sign-in, row-level security, IP auto-map, four-eyes approval, TOTP, passkeys | **done**. Not built: custom IP rules written in CEL, and services signing in with a token from another OIDC provider |
| M4 polish: scheduled backups + restore, Prometheus metrics, live updates (SSE), `ceci agent`, GoReleaser + Docker image | **done** |
| M5 zero-trust control plane: license, short-lived JWTs for services, code signing, fleet enrollment, custom roles, `${kv:…}` references, master key backup shares | **done** |

Since M5: public certificates through ACME, a master key sealed to the machine, and ML-DSA-65 signatures.
[DESIGN.md §16](DESIGN.md#16-roadmap) lists what the design describes but CECI does not have yet.

## Quick start

Requirements to build: Go 1.27.5+, Node 20+.

```bash
make            # builds the web app, then bin/ceci
```

```bash
bin/ceci init --data-dir ./data      # creates master key, database, owner "admin" (password printed once), ceci.yaml
```

```bash
bin/ceci serve                       # http://127.0.0.1:8080
```

**Back up `data/master.key` separately.** Without it the database cannot be decrypted.

If you run `ceci serve` without `init`, it creates the key and the `admin` user on first start and
writes the password to `data/initial-admin-password`.

## Using it from a service

The easy way: open a project, click **Connect an app**, pick an environment and copy what it shows.

By hand: create a service in **Settings → Services & tokens** (e.g. `billing` with access to
`proj/shop/env/prod/**`), create a token for it, then:

```bash
# config as .env / JSON / YAML / shell exports
curl -H "Authorization: Bearer $CECI_TOKEN" "http://127.0.0.1:8080/v1/projects/shop/envs/prod/configs/api.env?format=dotenv"
```

```bash
# write a key that expires in 30 minutes
curl -X PUT -H "Authorization: Bearer $CECI_TOKEN" -d '{"value": {"user": 42}, "ttl": "30m"}' \
  http://127.0.0.1:8080/v1/envs/prod/kv/sessions/user:42
```

```bash
# live: each change to the collection as it happens (Server-Sent Events); values=1 adds the new value
curl -N -H "Authorization: Bearer $CECI_TOKEN" "http://127.0.0.1:8080/v1/envs/prod/kv/flags?watch=1&values=1"
# event: put     data: {"key":"dark-mode","rev":3,"value":true,...}
# event: delete  /  event: expire  /  event: reload (list again)  /  event: reconnect
```

A watcher only receives changes it could read anyway: roles, private keys, row-level security and the
environment's network policy all apply, re-checked for each event. A stream ends after 15 minutes so
that revoked access takes effect; reconnect (browsers' `EventSource` does this by itself). The web app
uses the same streams: collection and config pages update as changes happen.

```bash
# create only if absent (a simple lock); 412 if it exists
curl -X PUT -H "Authorization: Bearer $CECI_TOKEN" -H 'If-None-Match: *' -d '{"value": "worker-1", "ttl": 60}' \
  http://127.0.0.1:8080/v1/envs/prod/kv/locks/nightly-job
```

## Certificates and mTLS

`ceci init` creates an internal CA (ECDSA P-384 root, P-256 intermediate) and prints its
fingerprint. Besides the main listener, CECI serves an **mTLS listener** (`mtls_listen`, default
`127.0.0.1:8443`) with its own certificate from that CA, renewed automatically.

Give a service its own identity (certificate SAN `ceci://svc/billing`) in one of two ways:

- **Enroll** (recommended): *Certificates → Enroll a service* gives a one-time command to run on the
  service host. The key is generated there; only a signing request is sent.

  ```bash
  ceci enroll --server https://127.0.0.1:8443 --token ceci_enr_… --ca-fingerprint sha256:… --out ./tls
  ```

- **Download**: *Issue certificate* → one-time link to a zip with `cert.pem`, `key.pem`, chain,
  `bundle.p12`, README and connection examples (curl, Node, Python, Go, nginx).

For certificates that browsers trust, *Certificates → Order public* orders and renews them at Let's Encrypt or
another ACME CA: [docs/guides/acme.md](docs/guides/acme.md).

Then call CECI with the certificate instead of a token:

```bash
curl --cert tls/cert.pem --key tls/key.pem --cacert tls/ca.pem \
  https://127.0.0.1:8443/v1/envs/prod/configs/billing.env?format=dotenv
```

```bash
# from cron: renew over mTLS when less than 30 days are left
ceci renew --server https://127.0.0.1:8443 --dir ./tls --if-expiring 30d
```

```bash
# start a process with configs and certificate paths in its environment
ceci run --project shop --env prod --config billing.env --cert billing -- ./billing-server
```

**`ceci agent`** keeps a host's certificates up to date without cron: it renews the host's own
identity before it expires (the new key is made on the host), and writes the files of certificates
the service owns in CECI (issued "for service" in the web app) to local folders, running a reload
command when they change. It only downloads a key when CECI holds a newer certificate.

```bash
ceci agent --example > agent.yaml      # then set server, identity (from ceci enroll) and certs
ceci agent --config agent.yaml --once  # try it
ceci agent --config agent.yaml --systemd | sudo tee /etc/systemd/system/ceci-agent.service
#   Windows: ceci service install --agent --config agent.yaml
```

For services on the same machine, add **Files on this server** to a certificate: CECI writes
`cert.pem`, `key.pem`, `chain.pem`, `fullchain.pem` and `ca.pem` to a directory under
`inject.allowed_dirs`, rewrites them on renewal, and runs an optional reload command
(`systemctl reload nginx`). Revoked certificates are listed in `/pki/crl.pem` and rejected at once.

### API overview (v1)

Project data lives under `/v1/projects/{project}/…`. The same paths without the project prefix
(`/v1/envs/prod/…`) refer to the project named `default`, so links from before projects keep working.
Access rules follow the same shape: `proj/<project>/env/<env>/config/<name>`; an old rule written
`env/prod/**` means `proj/default/env/prod/**`.

| | |
|---|---|
| `GET/POST /v1/projects`, `GET/PATCH/DELETE /v1/projects/{project}` | projects (delete needs `?confirm=<name>`) |
| `GET/POST /v1/envs`, `PATCH/DELETE /v1/envs/{env}` | environments |
| `PATCH /v1/envs/{env}` with `network_policy` | who can reach an environment (IP ranges, mTLS, auto-map) |
| `GET /v1/config/{name}`, `/v1/kv/{coll}[/{key}]`, `GET /v1/env` | the same, environment picked from the caller's address |
| `GET /v1/changes`, `GET .../{id}`, `POST .../{id}/approve\|reject` | four-eyes change requests |
| `GET /v1/auth/totp`, `POST /v1/auth/totp/setup\|enable\|disable\|recovery-codes` | two-factor sign-in |
| `GET /v1/auth/passkeys`, `POST .../start\|finish`, `PATCH/DELETE .../{id}`; `POST /v1/auth/passkey/login/start\|finish` | your passkeys; signing in with one |
| `GET /v1/auth/methods`, `GET /v1/auth/oidc/start`, `.../callback` | sign-in options, single sign-on |
| `POST .../collections/{coll}/rls/test` | try a row-level security policy |
| `GET/PUT/DELETE /v1/envs/{env}/configs/{name}` | config content (`?format=raw\|json\|yaml\|dotenv\|export`, `?version=N`) |
| `GET .../configs/{name}/versions`, `POST .../rollback` | history |
| `GET /v1/compare?name=api.env&envs=dev,prod` | key matrix (secrets masked; equal marks mean equal values, within one answer) |
| `GET .../configs/{name}/reveal?key=K` | one secret value (audited) |
| `GET/POST /v1/envs/{env}/collections`, `PATCH/DELETE .../{coll}` | collections |
| `GET /v1/envs/{env}/kv/{coll}?prefix=&label=k=v&cursor=` | list keys |
| `GET/PUT/PATCH/DELETE /v1/envs/{env}/kv/{coll}/{key}` | key CRUD (`ETag`, `If-Match`, `If-None-Match: *`) |
| `POST .../kv/{coll}/{key}/incr`, `POST .../kv/{coll}/_batch` | counters, atomic batches |
| `GET /v1/audit`, `GET /v1/audit/verify`, `GET/PUT /v1/settings/audit` | audit log, chain check, retention |
| `GET/POST /v1/principals`, `GET/POST/DELETE /v1/tokens` | services, users, tokens |
| `GET /v1/certs?status=&source=`, `GET/PATCH/DELETE /v1/certs/{cert}` | certificates |
| `POST /v1/certs/issue`, `POST /v1/certs/import`, `PUT /v1/certs/{cert}/import` | issue, import, replace |
| `POST /v1/certs/{cert}/renew`, `POST .../revoke` | renew, revoke |
| `GET .../pem`, `GET .../bundle`, `POST .../download-link` | PEM, zip bundle, one-time link |
| `GET/POST .../bindings`, `PUT/DELETE .../bindings/{id}`, `POST .../apply` | files on this server |
| `GET/POST/DELETE /v1/enroll-tokens`, `POST /v1/enroll`, `POST /v1/pki/renew` | enrollment, CSR renewal |
| `GET /v1/pki`, `POST /v1/pki/rotate-intermediate`, `GET /pki/ca.pem\|chain.pem\|crl.pem` | CA |
| `GET /v1/features`, `PUT /v1/features/{name}` | optional features: what is on; turn one on or off (owner) |
| `GET/PUT /v1/settings/notify`, `POST .../test` | expiry alerts |

**Isolation.** A client of one project cannot see another project. Its routes answer 404 as if the
project did not exist, and lists and dashboard numbers leave it out. A token scoped to
`proj/shop/**` is limited the same way, even if its principal can do more.

**Private keys in a collection.** Send `"access": "private"` when writing a key. From then on only
its owner (whoever created it) and admins of the collection can read, change or delete it. For
everyone else it does not show up.

**Post-quantum.** Everything stored is AES-256-GCM encrypted with 256-bit keys, and collections
cannot be unencrypted unless `kv.allow_unencrypted: true`. HTTPS offers hybrid ML-KEM key exchange
(X25519MLKEM768) first. Set `tls.post_quantum: require` to refuse clients without it. See
DESIGN.md §9.1.

**Who can reach an environment.** Settings → Environments → *Reachable from* limits an
environment's configs and collections to IP ranges, and can require a CECI client certificate:

```bash
curl -X PATCH -H "Authorization: Bearer $CECI_TOKEN" -d '{"reason": "lock prod",
  "network_policy": {"allow_cidrs": ["10.0.1.0/24"], "deny_cidrs": [], "require_mtls": true}}' \
  https://ceci.internal:8443/v1/envs/prod
```

Other callers get 403, audited as `ip_denied`, and lists leave the environment out. The policy itself
stays editable from anywhere, so a mistake cannot lock you out.

**Auto-map by address.** Add `auto_map_cidrs` to an environment's policy, and apps calling from there can
leave the environment out of the path: `GET /v1/config/app.env`, `/v1/kv/{coll}/{key}` (or
`/v1/projects/{p}/config/…`) resolve it from the caller's address, so where an app runs decides
whether it gets prod or staging. The most specific range wins; the answer says which in `X-CECI-Env`;
`GET /v1/env` tells a host which environment it maps to. The allow list and permissions still apply.
`ceci run` without `--env` uses it.

**Four-eyes approval.** Turn on *Four-eyes* for an environment (Settings → Environments; it needs at
least two people who can change its configs). Config changes there (save, restore, delete) then wait
on the **Approvals** page instead of applying: another person, not a service, sees the diff and
approves or rejects it; the author can withdraw it. On approval the change is applied as the author's,
with the approver in the audit log, and only if the config is still at the version it was made on.
Requests expire after 7 days. Key-value data is not held up.

**Two-factor sign-in (TOTP).** Under Settings → Account, users who sign in with a CECI password can add
an authenticator app (QR code) and get 10 one-time recovery codes. `auth.totp: required` makes everyone
set it up right after signing in. An owner can reset it for someone who lost their phone (Settings →
Services & tokens → Reset 2FA), or from the server: `ceci admin reset-totp NAME`. Single sign-on users
use their provider's two-factor sign-in.

**Passkeys.** Under Settings → Account, users who have a CECI password can add up to 20 passkeys and then
sign in with a fingerprint, face or PIN: from a password manager such as Bitwarden, a phone, Windows
Hello or a security key. A passkey counts as both steps, so it asks for no authenticator code; adding one
needs the password, and a code when two-factor sign-in is on. The password keeps working. Browsers allow
passkeys only at a name with a trusted HTTPS certificate, or at `http://localhost`, never at an IP address:
[DEPLOY.md](DEPLOY.md#use-a-name-needed-for-passkeys) shows how to give an on-premises server a name. A
passkey works only at the exact address (name and port) it was added at. `ceci admin reset-passkeys NAME`
removes all of a user's passkeys. With `auth.local_login: false`, only owners can use them.

**Optional features.** In Settings → Features, an owner turns off what this CECI does not need: `passkeys`,
`backup_downloads`, `acme` (ordering public certificates), `code_signing` and `fleet`. All are on at first. Off means
the web app hides it and the API answers 403 to new use. Nothing is deleted, and what exists keeps working: public
certificates and fleet machines still renew and can be revoked. To fix a switch so that the web app cannot change it,
name it in `ceci.yaml` (`features: {backup_downloads: false}`) or set `CECI_FEATURES_BACKUP_DOWNLOADS=false`.

**Single sign-on (OIDC).** Any OpenID Connect provider works (Keycloak, Authentik, Zitadel, Dex,
Google, Entra ID). Register CECI with the redirect URL `<public_url>/v1/auth/oidc/callback`, then set
`auth.oidc` in `ceci.yaml`. The sign-in page gets a *Sign in with …* button. Users are created on
first sign-in and linked to the provider's account ID, never matched by name or e-mail.
`group_bindings` turn provider groups into CECI roles; they are refreshed at every sign-in.
`allowed_domains` and `allowed_groups` limit who may sign in. Once it works, set
`auth.local_login: false`: after that, only owners can still use a password, as a break-glass way in.

**Row-level security.** A collection can have CEL policies, one each for read, create, write and
delete, checked per key on top of roles:

```json
{"rls": {"read":   "row.owner == principal.id || \"ops\" in principal.groups",
         "create": "\"team\" in request.labels",
         "write":  "row.owner == principal.id",
         "delete": "principal.admin"}}
```

Keys a policy refuses are invisible to the caller (404, left out of lists, which still return full
pages), writes get 403, and every refusal is audited with the reason. A policy that fails to evaluate
denies. Collection settings in the web app have an editor and a *Test* panel that tries a draft
policy for any principal and key before you save it (`POST .../collections/{coll}/rls/test`).

Errors are RFC 9457 `application/problem+json`. Every response has an `X-Request-ID`. Send your
own to trace a call across services in the audit log.

## Make a release (plug and play zip)

`cecipack` is a friendly wizard that compiles CECI and packs it with your settings into one file, ready to copy to the
server: `release/CECI.tar.gz` for Linux, `release/CECI.zip` for Windows. It needs Go and Node.js, and it can build for Linux on
a Windows PC. Start it from this folder:

| On | Run |
|---|---|
| Windows | double-click `build.bat` |
| Linux, macOS | `./build.sh` |

**In the browser** (what you get by default): pick where CECI will live, type its address, press *Build it*. Every other
choice has a good answer already and is under *More choices*. The page is served to this computer only and needs the
secret in its address. `build.bat` offers to install Go and Node.js when they are missing.

**In the terminal:** `build.bat cli` or `./build.sh cli` asks the same two questions; *Let me choose everything* asks them all.
On a Linux computer without a desktop, `./build.sh` starts this one.

The web app is built first when it is missing or older than its source.

With *Let me choose everything* it asks more (which computer, how to keep CECI running, the address and ports, HTTPS, which optional
features, set up now or on first start), shows a summary, builds the file and offers to test it. The file contains a
`CECI/` folder with everything needed:

| File | What it is |
|---|---|
| `ceci` / `ceci.exe` | the program |
| `START-HERE.txt` | five simple steps for whoever unpacks it |
| `start.sh` or `start.bat` + `start.ps1` | double-click / run to start |
| `check.bat` or `check.sh` | runs `ceci doctor`: checks everything and says what to fix |
| `ecosystem.config.js` | when pm2 was chosen (`pm2 start ecosystem.config.js`) |
| `ceci.service` + `install-service.sh` | when systemd was chosen (Linux) |
| `install-service.bat` + `remove-service.bat` | when the Windows service was chosen: double-click, click Yes |
| `ceci.yaml`, `.env` | settings (address, ports, HTTPS) |
| `certs/`, `data/` | prefilled mode only: CA, app certificates, database and master key |
| `release.json`, `SHA256SUMS` | what was built, and file checksums |

By default the secrets are created on the first start, and the admin password is shown in the
terminal and saved to `data/initial-admin-password`. In **prefilled** mode (terminal only) the projects, apps,
tokens and certificates are created at build time. Their secrets go to `release/CECI-secrets.txt`,
which is kept outside the file.

Scripted use:

```bash
bin/cecipack build --target windows/amd64 --runner pm2 --host 0.0.0.0 --address 192.168.1.20 --https
CECIPACK_PASSWORD='long-password' bin/cecipack build --target linux/amd64 --runner systemd \
  --also ceci.internal --without fleet,acme --prefilled --project shop --app shop-api:shop:prod --test
bin/cecipack test                    # the newest release: unpack, check, start it, sign in, try a config, a token and mTLS
bin/cecipack doctor                  # can this computer make releases? (Go, Node.js, git, folders)
```

The last answers are saved in `release/cecipack.yaml` and offered on the next run.

### Something wrong? `ceci doctor`

`ceci doctor` (or `check.bat` / `check.sh` in a release) checks the settings, data folder, master
key, database, audit log, sign-in, certificates and ports, and says in plain words what to fix.
It never creates anything, works while CECI is running, and exits with 1 when there is a problem.

```
  ✓ Settings         ceci.yaml
  ✓ Master key       data/master.key
  ✓ Database         data/ceci.db (schema 3, 0.2 MB)
  ! First password   data/initial-admin-password still exists
      → sign in, change the password, then delete this file
  ✗ Web address      port 8080 is used by another program
      → stop that program, or pick another port in ceci.yaml (listen / mtls_listen) or .env (CECI_LISTEN)
```

### Windows service

`ceci service install|start|stop|status|remove` runs CECI as a Windows service that starts with
the computer, restarts after a crash and logs to `ceci.log` next to `ceci.yaml`. It needs an
administrator window; `install-service.bat` asks Windows for that by itself. The service runs as
LocalSystem by default (`--account` picks another account, which then needs write access to the
CECI folder). Running `install` again updates the service.

### CI and published releases

`.github/workflows/ci.yml` runs vet, the Go tests and a live release test on Linux and Windows, and
on Windows also installs, checks and removes the real service. A Linux release made on Windows with `build.bat` is
installed as a real systemd service, signed in to and updated. It also builds the Docker image,
starts it until its health check passes, and checks the GoReleaser configuration.

Pushing a `v*` tag (`git tag v1.2.0 && git push origin v1.2.0`) runs `.github/workflows/release.yml`.
It tests, builds the plug-and-play `CECI-{windows,linux}-{amd64,arm64}.zip` with cecipack, then runs
**GoReleaser** (`.goreleaser.yaml`), which publishes everything on one GitHub release:

- `ceci_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) for Linux, macOS and Windows, amd64 and arm64,
  each with `ceci`, `cecipack`, the README and the deploy files;
- `SHA256SUMS`, for the archives and the zips;
- the image **`ghcr.io/sepiolina/ceci`** for linux/amd64 and linux/arm64, tagged `<version>`,
  `<major>.<minor>` and `latest` (pre-releases like `v1.3.0-rc1` only get their own tag).

The workflow then signs the files and the image. To check that a download was built by this repository's
release workflow and not changed since, use the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify CECI-linux-amd64.zip -R Sepiolina/CECI
gh attestation verify oci://ghcr.io/sepiolina/ceci:1.2.0 -R Sepiolina/CECI
```

Releases up to `v0.1.0-rc1` are not signed. This signature is about where a file was built. It does not stop
Windows from warning about an unknown publisher, which needs a paid code signing certificate.

Try a release locally without publishing: `make snapshot` (needs GoReleaser; skips the image).
The first published image is private on ghcr.io: make it public under the package's settings if you
want to pull it without signing in.

## Backups

CECI backs itself up: by default every night at 03:00 into `<data_dir>/backups`, keeping the newest 14
(`backup.schedule`, `backup.dir`, `backup.keep` in `ceci.yaml`; `schedule: off` turns it off). Each copy
is checked with SQLite's integrity check before it counts. **Settings → Backups** shows the last result
and has *Back up now*; the dashboard and `ceci doctor` warn when the last backup failed or none ran for
longer than the schedule allows. An owner can download a copy there: the file is encrypted with a password
chosen at download ([age](https://age-encryption.org) format, `.db.age`), and `ceci restore` asks for that password.
The copies in the folder can have a password too (**Settings → Backups → Set a password**, optional). CECI makes it,
shows it once for your password manager, and stores only a public key, which can encrypt backups but not open them.
It does not cover `ceci backup --out FILE`.

Restore with CECI stopped: `ceci restore <data_dir>/backups/ceci-….db`. It checks the file and that it
was made with your master key, keeps the current database as `ceci.db.before-restore-…`, then swaps it.
If the master key leaked, change it with CECI stopped: `ceci kek rotate` ([steps](DEPLOY.md#changing-the-master-key)).
A backup from before that needs the old key: `ceci restore --backup-key file:OLDKEY …`.
Backups are encrypted with the master key: **keep a copy of `master.key` somewhere else**, and put
`backup.dir` on another disk or a synced folder to survive a failed disk.

## Metrics

`/metrics` serves Prometheus metrics: requests and latency per route, refusals by reason, keys and
expired keys, seconds until each certificate expires, database size and backup state. It holds counts
and names only, never values or who did what. It answers addresses in `metrics.allow_cidrs` (default:
this machine) and tokens with read on `metrics`, e.g. a service `prometheus` bound `viewer` @ `metrics`:

```yaml
scrape_configs:
  - job_name: ceci
    scheme: https
    authorization: { credentials_file: /etc/prometheus/ceci-token }
    static_configs: [{ targets: ["ceci.internal:8443"] }]
```

Useful alerts: `ceci_cert_expiry_seconds < 7*86400`, `ceci_backup_last_ok == 0`,
`time() - ceci_backup_last_success_timestamp_seconds > 2*86400`, `rate(ceci_denied_total[10m]) > 1`.

## Deploying

First time? [DEPLOY.md](DEPLOY.md) goes through it step by step: building on Windows, installing on a Linux server,
backups, updates and the license.

- **pm2**: `pm2 start deploy/ecosystem.config.js` (single instance, `interpreter: none`).
- **systemd**: `sudo deploy/install.sh systemd` installs the binary, a `ceci` user, `/etc/ceci/ceci.yaml`
  and `/var/lib/ceci`, and enables the hardened unit in `deploy/ceci.service`.
- **Docker**: `docker run -d --name ceci -p 8080:8080 -p 8443:8443 -v ceci-data:/data -e CECI_TLS_INTERNAL=true ghcr.io/sepiolina/ceci`
  (or build it yourself: `docker build -f deploy/Dockerfile -t ceci .`). The first owner's password:
  `docker cp ceci:/data/initial-admin-password . && cat initial-admin-password` (the image has no shell); delete the copy after signing in. Everything lives in the `/data` volume; keep a copy
  of `/data/master.key` elsewhere. It runs as a non-root user on a distroless base, with a health check
  (`ceci health`). Settings come from `CECI_*` variables (`CECI_TLS_INTERNAL`, `CECI_TLS_HOSTS`,
  `CECI_TLS_ACME_ACCOUNT`, `CECI_TLS_ACME_NAMES`, `CECI_ACME_HTTP_LISTEN`,
  `CECI_PUBLIC_URL`, `CECI_BACKUP_DIR`, `CECI_METRICS_ALLOW_CIDRS`, …) or a mounted `ceci.yaml`
  (`--config`). `deploy/docker-compose.yml` is a starting point.
- **Release binaries**: download them from a GitHub release, or `make dist` / `make snapshot` locally.

Plain HTTP is meant for localhost. To expose CECI, set `tls.internal: true` (a certificate from
CECI's own CA; add names in `tls.hosts`), set `tls.acme` (a certificate from Let's Encrypt or another
public CA, see [the ACME guide](docs/guides/acme.md)), set `tls.cert_file`/`tls.key_file`, or put it behind a TLS
reverse proxy and list the proxy in `trusted_proxies`. If the mTLS listener should be reachable from
other hosts, set `mtls_listen: 0.0.0.0:8443`; set it to `off` to disable it.

## CLI

```
ceci init     [--data-dir DIR] [--admin NAME] [--password PW]
ceci serve    [--config FILE] [--env-file FILE]
ceci doctor   [--config FILE] [--env-file FILE]
ceci service  install|start|stop|status|remove      # Windows
ceci admin    reset-password NAME | reset-totp NAME | reset-passkeys NAME
ceci audit    verify | prune
ceci backup   --out FILE
ceci restore  [--yes] BACKUP.db[.age]               # with CECI stopped
ceci ca       show | rotate-intermediate | rotate-codesign
ceci license  show | apply FILE | verify FILE | reset-clock
ceci kek      split | combine | seal | unseal       # master key: backup shares, sealing to this machine
ceci health                                         # exit 0 when CECI is ready

# on a service host
ceci enroll   --server URL --token T --ca-fingerprint FP --out DIR
ceci renew    --server URL --dir DIR [--if-expiring 30d]
ceci run      [--project P] [--env E] [--config NAME]... [--cert NAME] -- CMD ARGS
ceci agent    [--config agent.yaml] [--once] | --example | --systemd
ceci sign-cert     --project P [--ttl 1h] [--out DIR] [--wait]   # code-signing certificate
ceci verify-bundle --digest ALG:HEX --attestation F --release-keys F   # check a signature offline
ceci version
```

## Development

```bash
make run        # terminal 1: API + embedded UI on :8080
```

```bash
make dev        # terminal 2: Vite dev server with hot reload, proxying /v1 to :8080
```

```bash
make test       # go vet, go test, svelte-check
```

Layout: `cmd/ceci` (CLI), `internal/{config,store,crypto,audit,auth,configs,pki,certs,server,webui,app}`,
`web/` (Svelte 5 + Vite app, built into `internal/webui/dist`), `deploy/`.
