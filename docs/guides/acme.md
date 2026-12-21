# Public certificates with ACME

CECI can order certificates that browsers trust, for example from Let's Encrypt, renew them on its own and deliver
them like its internal ones. The design is in [RFC-007](../rfc/RFC-007-ACME-CLIENT.md).

Use the internal CA for service-to-service mTLS. Public CAs no longer issue client certificates.

**Every name in a public certificate becomes public.** CAs publish what they issue in Certificate Transparency logs.
For internal hosts, order a wildcard such as `*.corp.example.com`, so only the wildcard is listed.

## 1. Choose how to prove control

| The name | Use |
|---|---|
| reachable from the internet on port 80 | HTTP (`http-01`), no solver needed |
| internal, or a wildcard, and you run the DNS server (BIND, Knot, PowerDNS, …) | a DNS update solver (`dns-01-rfc2136`) |
| internal, or a wildcard, at a DNS provider with an API | a command solver (`dns-01-hook`) |

### HTTP

The CA connects to port 80 of the name. Give CECI that port:

```yaml
acme:
  http_listen: ":80"
```

This listener only answers ACME challenges and redirects everything else to `public_url`. If another web server owns
port 80, forward `/.well-known/acme-challenge/` from it to CECI. With nginx, and CECI's `http_listen` on `127.0.0.1:8081`:

```nginx
location /.well-known/acme-challenge/ { proxy_pass http://127.0.0.1:8081; }
```

Ports below 1024 need a little more:

- **systemd**: the unit from `deploy/` runs without privileges. Allow only this one with `sudo systemctl edit ceci`,
  then restart CECI:

  ```ini
  [Service]
  AmbientCapabilities=CAP_NET_BIND_SERVICE
  CapabilityBoundingSet=CAP_NET_BIND_SERVICE
  ```

- **Docker**: keep a high port in the container and map it: `-p 80:8081 -e CECI_ACME_HTTP_LISTEN=:8081`, and
  `-p 443:8080` for the web app.

### DNS update (RFC 2136), with BIND

Make a key that may only write the challenge records:

```bash
tsig-keygen -a hmac-sha256 ceci-key
```

Put its output in `named.conf`, and allow the key in the zone. One `grant` line per name; a wildcard
`*.corp.example.com` uses the record of `corp.example.com`:

```
zone "example.com" {
  type primary;
  file "/var/lib/bind/example.com.zone";
  update-policy {
    grant ceci-key name _acme-challenge.example.com. TXT;
    grant ceci-key name _acme-challenge.corp.example.com. TXT;
  };
};
```

In **Settings → ACME → Add solver** choose *DNS update*, and enter the primary server, the zone, the key name and its
secret. CECI talks to the server over TCP port 53. Fill in the domains the solver may answer for, so nobody can order
other names through it.

### A command, for a DNS provider's API

CECI runs a command of yours, twice per name:

| Variable | Value |
|---|---|
| `CECI_ACME_ACTION` | `present` or `cleanup` |
| `CECI_ACME_DOMAIN` | the name being proved |
| `CECI_ACME_FQDN` | the record, for example `_acme-challenge.example.com.` |
| `CECI_ACME_VALUE` | the TXT value |

```sh
#!/bin/sh
# /etc/ceci/hooks/dns-api.sh. DNS_API_TOKEN comes from the solver's secret environment.
# Replace the URL and the body with your provider's.
set -eu
case "$CECI_ACME_ACTION" in
  present) method=POST ;;
  cleanup) method=DELETE ;;
esac
curl -fsS -X "$method" https://dns.example.net/api/records \
  -H "Authorization: Bearer $DNS_API_TOKEN" -H "Content-Type: application/json" \
  -d "{\"name\":\"$CECI_ACME_FQDN\",\"type\":\"TXT\",\"value\":\"$CECI_ACME_VALUE\",\"ttl\":60}"
```

The path must be absolute, and on Linux the file must be executable and not writable by group or others. The command
runs as CECI's user, for at most 2 minutes, and only while `inject.allow_hooks` is on. With a wildcard and its base
name in one order there are two values for the same record: add and remove by value, and do not replace the record.

After either kind of DNS change CECI waits until every nameserver of the zone shows the value (3 minutes by default).
If the public nameservers cannot be reached from CECI, name the servers to check in the solver.

## 2. Try it on staging

Let's Encrypt's staging CA works like the real one but has much higher limits. Browsers do not trust its certificates.

1. **Settings → ACME → Add account**, choose *Let's Encrypt staging*, read and accept the terms.
2. If you made a solver, press **Dry run** next to it and give a name it should answer for. Nothing is issued.
3. When that works, add an account for *Let's Encrypt*.

## 3. Order

**Certificates → Order public**, or with the API:

```bash
curl -H "Authorization: Bearer $CECI_TOKEN" -H "Content-Type: application/json" \
  "https://ceci.example.com/v1/certs/acme?wait=30s" \
  -d '{"name":"shop","account":"letsencrypt","names":["shop.example.com"],"auto_renew":true}'
```

Then deliver it as any certificate: *Files on this server* on its page, `ceci run --cert shop`, or `ceci agent`.

- **Renewal** follows the window the CA suggests, or 2/3 of the lifetime. The certificate's page shows the next date
  and why an order failed. Failed renewals are retried after 15 minutes, 1 hour, 4 hours and then every 12 hours, and
  each one goes to your notification webhooks.
- **An imported certificate** can be switched over with *Convert to ACME* on its page. It keeps its file locations.
- **Revoking or deleting** also revokes at the CA. If the CA cannot be reached, CECI asks before going on without it.

### Keep the key on the service's host

Choose *Keep the private key on the service's host* and the service. Then, on the enrolled host, in `agent.yaml`:

```yaml
certs:
  - name: shop
    dir: /etc/nginx/tls/shop
    acme: true
    reload: systemctl reload nginx
```

`ceci agent` makes the key, asks CECI for the certificate within 7 days, and renews it. Give each host its own
certificate: one that is not due can be replaced only once in 24 hours.

## 4. HTTPS for CECI itself

```yaml
listen: 0.0.0.0:443
public_url: https://ceci.example.com
tls:
  acme:
    account: letsencrypt        # the account made in Settings → ACME
    names: [ceci.example.com]
    solver: ""                  # or the name of a DNS solver
acme:
  http_listen: ":80"            # only for HTTP proof
```

For ports 443 and 80 under systemd or Docker see [HTTP](#http). Restart CECI. It orders the certificate a few seconds later and uses it at once, without another restart. The same
settings as variables: `CECI_TLS_ACME_ACCOUNT`, `CECI_TLS_ACME_NAMES` (comma separated), `CECI_TLS_ACME_SOLVER`,
`CECI_TLS_ACME_PROFILE`, `CECI_ACME_HTTP_LISTEN`.

- Until the first certificate is there, and for every other name or an IP address, `listen` shows the internal
  certificate. On a new server you can therefore start with `tls.acme` set, sign in past the browser's warning, and
  add the account. CECI looks again every 5 minutes.
- `mtls_listen` always keeps the internal certificate. Programs that reach `listen` by the public name must trust public
  CAs, not only CECI's `ca.pem`. Point services at `mtls_listen`.
- The certificate is listed as `ceci-acme`. It cannot be deleted while `tls.acme` is set. If you revoke it, CECI
  orders a new one.
- After removing `tls.acme`, delete `ceci-acme`, or it goes on renewing.

## When something fails

`ceci doctor` checks the accounts, the solvers, overdue renewals and CECI's own certificate.

| Message | Meaning |
|---|---|
| `unauthorized` or `connection` | The CA did not get the answer. HTTP: is port 80 of the name CECI's, from the internet? DNS: does the name's zone have the solver's nameserver? |
| `dns` | The CA cannot resolve the name, or a CAA lookup failed. |
| `caa` | A CAA record of the domain forbids this CA. |
| `rejectedIdentifier` | The CA does not issue for this name, for example `.local` or `.internal`. |
| `rateLimited` | Too many orders. Let's Encrypt allows 5 certificates per exact set of names in 7 days, 50 per registered domain in 7 days, and 5 failed proofs per name an hour. Use staging while you try things. |
| the TXT record did not appear | The DNS change worked but not every nameserver shows it yet. Raise *Wait for DNS up to* in the solver. |
| `accountDoesNotExist` | The account is gone at the CA. Add a new one. |
