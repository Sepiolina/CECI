# M5 progress (RFC-005 §13)

Each PR is planned and reviewed on its own before work starts on the next one. Update this file in every PR
with what landed and what later PRs need to know.

**Working loop for every PR**

1. **Plan:** list the files, migrations, the security invariants it touches, and the tests, including the
   failure cases.
2. **Invariants:**
   - pure Go, `CGO_ENABLED=0`
   - Linux and Windows safe (`filepath`, no POSIX-only test assumptions)
   - follows the locked RFC-005 §12 decisions (C3, C5, C7, C9, C10, C13)
   - M1–M4 stay backward compatible
   - never bypasses audit logging or the RBAC/scope/network middleware
3. **Verify:** `CGO_ENABLED=0 go build ./...`, `go vet ./...` and `go test -race ./...`, plus `npm run check` and
   `npm run build` in `web/` when UI files change. Then check `git diff --stat` and that `go.mod` has no unintended
   changes.
4. **Record and pause:** update this file, summarize the PR, and wait for review before starting the next PR.

| PR | Item | Status | Branch / PR | Key files | Carry-over notes |
|---|---|---|---|---|---|
| — | RFC-005 + OID registry | merged | `claude/project-thread-iz4u8d` / #6 | `docs/rfc/RFC-005-ZERO-TRUST-CONTROL-PLANE.md`, `docs/rfc/OID-REGISTRY.md` | Locked decisions: C3, C5, C7, C9, C10, C13 |
| 1 | M5A-0 docs, OIDs, CI | merged | `feat/m5-pr1-oids-ci` / #7 | `internal/pki/oids.go`, `oids_release.go`, `oids_test.go`, `.github/workflows/ci.yml` (cross job), `release.yml`, `.goreleaser.yaml`, `DESIGN.md` | **Placeholder PEN 32473 is still set.** Since PR 5, only *final* `v*` tags (no `-`) fail at the "Release guard (OID PEN)" step and in GoReleaser (built with `-tags release`); pre-release tags like `v1.2.0-rc1` build with `-tags prerelease` and may carry the placeholder (Mai, 2026-12-12). Certificates issued with the placeholder must be reissued once the IANA number is set. OIDs are defined only in `oids.go`; do not spell them anywhere else. CI runs `go test ./...` without `-race` on both runners, so `-race` is a local check for now. Adding it to the Linux job would be a small separate change |
| 2 | M5A-1 signed envelope | merged | `feat/m5-pr2-sigenv` / #9 | `internal/sigenv/{sigenv,strict,ed25519,trust}.go`, `internal/sigenv/testdata/license-v1.cecilic`, `cmd/ceci-license/` | For PR 3: verify licenses only with `sigenv.Open(env, sigenv.ContextLicense, sigenv.TypeLicense, trust)`; `ParseUnverified` is for display only and must never feed decisions. Trust files use format `ceci-trust/v1` (`ceci-license keygen` writes one); compile the official one in as `internal/license/vendor_keys.json`. The golden envelope pins the PAE and JSON layout: regenerating it (`go test ./internal/sigenv -update`) is a format change. Adding ML-DSA-65 later = one new `Verifier` plus a `case` in `ParseTrustSet` |
| 3 | M5A-2 license controller | merged | `feat/m5-pr3-license` / #10 | `internal/license/{payload,eval,trust,controller,require}.go`, `vendor_keys.json` (`[]`), migration `0008_license.sql`, `internal/store/store.go` (newer-schema refusal), `internal/server/h_license.go`, `cmd/ceci/cli_license.go`, `web/src/routes/SettingsLicense.svelte`, banner in `App.svelte` | For PR 7 and PR 10: gate a route with `if !s.requireLicense(w, r, "feature:…") { return }` (402 + `license.deny` audit + `ceci_denied_total{reason="license"}`); call it only where a *new* use starts, never on renewals, reads or existing subjects (C3). Seat cap: `Status().MaxAgents` (0 = unlimited); fill `Status.SeatsUsed` once `hosts` exists (it is `null` until then). For PR 4: publish `license.state` to the trust stream from `Controller.transition` (today the UI polls). The official vendor keys go into `internal/license/vendor_keys.json` (update `TestLoadTrust`). `sigenv.OpenVerified` returns the verifying key ids; `sigenv.DecodeStrict` is the strict decoder for signed payloads. A database or backup with a newer `user_version` is refused (`store.NewerSchemaError`) |
| 4 | M5B-1 trust stream + per-issuer CRLs | merged | `feat/m5-pr4-trust-crl` / #11 | migration `0009_trust.sql`, `internal/trust` (Sink, Record, TableSink), `internal/server/trust.go` (stream, `/pki/crl/{kid}.pem`), `internal/certs/certs.go` (issuer_fp, backfill, per-issuer CRLs, CDP), `internal/pki` (`IssuerKID`, CDP in `Request`) | Fixes C10. For later PRs: emit with `trust.Emit(ctx, sink, tx, type, data)` **inside** the transaction that makes the change (the server publishes after commit); never put secrets in `data`. Types still to emit: `jwks.rotated` (PR 5), `artifact.revoked` and codesign `cert.revoked` (PR 7/8, `purpose: codesign`, which also needs its own `/pki/codesign-crl.pem`: today every CRL query filters `purpose = 'mtls'`), `host.revoked` (PR 10). Code-signing serials must be inserted with `purpose = 'codesign'` and their CA's `issuer_fp`. Long-lived agents (PR 6) should follow `/v1/trust/events` with `Last-Event-ID` and treat `reload` as "refetch CRLs/JWKS/license". The UI follows the stream only for admins (needs read on `trust`) |
| 5 | M5B-2 JWT + JWKS | in review | `feat/m5-pr5-jwt-jwks` / #12 | migration `0010_tokens.sql` (`signing_keys`, `token_audiences`), `internal/tokens` (keys, rotation, `Decide`, `Mint`, audiences), `internal/auth/contains.go` (`Contains`, `Narrow`, `GrantScopes`), perms `use`/`sign`, `internal/server/h_token.go`, `pkg/verify`, release guard (`release.yml`, `.goreleaser.yaml`), `ceci doctor` | Emit nothing about tokens themselves: JWTs are stateless. `jwks.rotated {kids, active, retired, reason}` is emitted on every change of the published set. Keys: `Keys.Signer` for the active Ed25519 key; a second algorithm (ML-DSA-65, C7) = rows with the same `set_id` and a second signature path. Scope narrowing for any later "derive a token from a caller" feature: build limit sets and call `auth.Narrow` (never widen); `auth.Contains` is sound and conservative. Entitlements read `license.Status().Features` (frozen at expiry). For PR 6: capability content uses the same `Decide` inputs; migration numbers move up by one (`cert_profiles` → `0011`) |
| 6 | M5B-3 capability certs + short-lived profiles | todo (unblocked: builds on placeholder PEN 32473) | — | migration `0011` (`cert_profiles`), ASN.1 extension, agent jitter | First PR that puts the OIDs in real certificates. Until the IANA number is set, they carry the placeholder, and certificates must be reissued after the swap |
| 7 | M5C-1 code-signing CA + path A | todo | — | migration `0012` | |
| 8 | M5C-2 four-eyes + path B + verify-bundle | todo | — | `signing_requests`, release attestations | |
| 9 | M5D-1 inventory + heartbeat | todo | — | migration `0013` (hosts) | |
| 10 | M5D-2 fleet tokens + bulk revoke + UI | todo | — | migration `0013` (tokens), Fleet page | |
| 11 | M5E-1 custom roles | todo | — | migration `0014` | |
| 12 | M5E-2 KV interpolation | todo | — | migration `0015` | |
| 13 | M5E-3 offline Shamir backup utility | todo | — | `internal/shamir`, `ceci kek split/combine` | Offline only, never in the boot path (C13) |

Migration numbers follow merge order; if PRs land in a different order, renumber and note it here. PR 5 took
`0010` for its half of RFC §3.3 only, so every later migration is one higher than RFC §3 says.
