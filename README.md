# CECI

**C**ertificate · **E**nvironment · **C**ollections kv **I**nterface — a self-hosted, single-binary
control plane for environment configs, key-value collections and (soon) certificates.

- **One binary, one SQLite file.** The web app is built into the binary. No other services needed.
- **Configs per environment** (`.env`, JSON, YAML, TOML, text), versioned, **compared side by side**
  as a key matrix or a text diff, with secrets masked until revealed.
- **KV collections**: persistent, expiring (TTL) or mixed; REST CRUD with ETags, compare-and-swap,
  atomic batches and counters.
- **Encrypted at rest** (AES-256-GCM, per-record keys wrapped by a master key).
- **Audit log**: append-only and hash-chained; writes, sign-ins, denials and reveals are always kept,
  service reads are sampled; retention is configurable.
- **Services & tokens** with role + scope access (`env/prod/**`), optional per-token scopes.

See [DESIGN.md](DESIGN.md) for the full design and roadmap.

![Compare](docs/screenshots/compare-keys.png)

## Status

| Milestone | State |
|---|---|
| M1 core: configs, compare, KV, encryption, local auth, tokens, audit, web app, pm2/systemd | **done** |
| M2 certificates: internal CA, tracking + expiry alerts, bundle download, mTLS, file injection | next |
| M3 access: IP allow-lists per env, OIDC sign-in, row-level security | planned |
| M4 polish: live updates (SSE), `ceci agent`, metrics, scheduled backups, release builds | planned |

## Quick start

Requirements to build: Go 1.26+, Node 20+.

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

Create a service in **Settings → Services & tokens** (e.g. `billing` with access to `env/prod/**`),
create a token for it, then:

```bash
# config as .env / JSON / YAML / shell exports
curl -H "Authorization: Bearer $CECI_TOKEN" "http://127.0.0.1:8080/v1/envs/prod/configs/api.env?format=dotenv"
```

```bash
# write a key that expires in 30 minutes
curl -X PUT -H "Authorization: Bearer $CECI_TOKEN" -d '{"value": {"user": 42}, "ttl": "30m"}' \
  http://127.0.0.1:8080/v1/envs/prod/kv/sessions/user:42
```

```bash
# create only if absent (a simple lock); 412 if it exists
curl -X PUT -H "Authorization: Bearer $CECI_TOKEN" -H 'If-None-Match: *' -d '{"value": "worker-1", "ttl": 60}' \
  http://127.0.0.1:8080/v1/envs/prod/kv/locks/nightly-job
```

### API overview (v1)

| | |
|---|---|
| `GET/POST /v1/envs`, `PATCH/DELETE /v1/envs/{env}` | environments |
| `GET/PUT/DELETE /v1/envs/{env}/configs/{name}` | config content (`?format=raw\|json\|yaml\|dotenv\|export`, `?version=N`) |
| `GET .../configs/{name}/versions`, `POST .../rollback` | history |
| `GET /v1/compare?name=api.env&envs=dev,prod` | key matrix (secrets masked, hashes shown) |
| `GET .../configs/{name}/reveal?key=K` | one secret value (audited) |
| `GET/POST /v1/envs/{env}/collections`, `PATCH/DELETE .../{coll}` | collections |
| `GET /v1/envs/{env}/kv/{coll}?prefix=&label=k=v&cursor=` | list keys |
| `GET/PUT/PATCH/DELETE /v1/envs/{env}/kv/{coll}/{key}` | key CRUD (`ETag`, `If-Match`, `If-None-Match: *`) |
| `POST .../kv/{coll}/{key}/incr`, `POST .../kv/{coll}/_batch` | counters, atomic batches |
| `GET /v1/audit`, `GET /v1/audit/verify`, `GET/PUT /v1/settings/audit` | audit log, chain check, retention |
| `GET/POST /v1/principals`, `GET/POST/DELETE /v1/tokens` | services, users, tokens |

Errors are RFC 9457 `application/problem+json`. Every response has an `X-Request-ID`. Send your
own to trace a call across services in the audit log.

## Deploying

- **pm2**: `pm2 start deploy/ecosystem.config.js` (single instance, `interpreter: none`).
- **systemd**: `sudo deploy/install.sh systemd` installs the binary, a `ceci` user, `/etc/ceci/ceci.yaml`
  and `/var/lib/ceci`, and enables the hardened unit in `deploy/ceci.service`.
- **Docker**: `docker build -f deploy/Dockerfile -t ceci .`, then
  `docker run -p 8080:8080 -v ceci-data:/data -e CECI_LISTEN=0.0.0.0:8080 ceci`.
- **Release binaries**: `make dist` cross-compiles for Linux/macOS/Windows into `dist/` with checksums.

Plain HTTP is meant for localhost. To expose CECI, set `tls.cert_file`/`tls.key_file` in `ceci.yaml`
or put it behind a TLS reverse proxy and list the proxy in `trusted_proxies`.

## CLI

```
ceci init     [--data-dir DIR] [--admin NAME] [--password PW]
ceci serve    [--config FILE]
ceci admin    reset-password NAME
ceci audit    verify | prune
ceci backup   --out FILE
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

Layout: `cmd/ceci` (CLI), `internal/{config,store,crypto,audit,auth,configs,server,webui,app}`,
`web/` (Svelte 5 + Vite app, built into `internal/webui/dist`), `deploy/`.
