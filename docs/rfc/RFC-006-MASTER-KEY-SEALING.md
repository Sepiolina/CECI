# RFC-006: Sealing the master key to the machine

| | |
|---|---|
| Status | **Built** (PR #24). Section 8 decided as recommended; see section 9 for what was built and where it differs. |
| Follows | RFC-005 section 10.3 and locked decision C13 ("TPM 2.0 / Windows DPAPI / `systemd-creds` sealing is a future option, still unattended") |
| Scope | How `ceci serve` (and the offline `ceci kek …` commands) load the 256-bit master key (KEK). The envelope format, the database and every API stay unchanged. |

## 1. Problem

Today `master_key` is `file:/path` (base64 or hex, mode 0400) or `env:VAR`. Anyone who copies the key file, or the
disk or VM image it sits on, can decrypt every secret in `ceci.db` and in every backup. Backups are already
separate from the key, but a stolen disk or VM snapshot contains both.

Sealing makes the key file useless off the machine it was sealed on. CECI still starts **without a person**:
C13 rules out any passphrase or K-of-N unseal at start.

## 2. Goals and non-goals

Goals:

- A sealed key that only this machine can open: TPM 2.0 on Linux through `systemd-creds`, DPAPI on Windows.
- Unattended start, exactly as today: no prompt, no network.
- Pure Go and `CGO_ENABLED=0`, Linux and Windows, no new module dependency.
- Existing `file:` and `env:` installs keep working unchanged. Sealing is opt-in.
- An easy, checked way to move an install to a sealed key, and an offline recovery path (the Shamir shares from
  RFC-005 10.3) for when the machine dies.

Non-goals:

- Protection from root or an administrator on the running machine. They can always read the key from CECI's
  memory or ask the TPM or DPAPI to unseal it.
- Remote KMS (AWS KMS, Vault Transit, Azure Key Vault). That would be a separate RFC, because start-up would then
  depend on the network.
- Docker and other containers. They have no reliable TPM or DPAPI, so they keep `env:` and `file:` (with Docker or
  Kubernetes secrets).
- macOS (not a server target).

## 3. Design

### 3.1 New `master_key` forms

| Spec | Platform | What CECI does at start |
|---|---|---|
| `file:PATH`, `env:VAR` | all | unchanged |
| `cred:NAME` | Linux with systemd ≥ 250 | reads `$CREDENTIALS_DIRECTORY/NAME`. systemd has already decrypted it with the TPM (and/or the host key) when it started the service. CECI does no crypto and needs no TPM code. |
| `dpapi:PATH` | Windows | reads PATH (a DPAPI blob) and calls `CryptUnprotectData` from `golang.org/x/sys/windows`, which is already a dependency. The blob is bound to the machine (and optionally to the service account, section 8 Q2). |

`crypto.LoadKEKBytes` (added in PR 13) gains the two cases, so `ceci serve`, `ceci doctor`, `ceci backup`,
`ceci restore` and `ceci kek split` all accept them with no other change. The key id (`Keyring.ID`) and
`master_key_check` are unchanged, so a sealed key is the same key. Only how it is stored changes.

### 3.2 `systemd-creds` on Linux

Sealing is one command, run by the operator or by `ceci kek seal` (3.3):

```
systemd-creds encrypt --name=master.key --with-key=tpm2 /etc/ceci/master.key /etc/ceci/master.cred
```

The unit file gains:

```
[Service]
LoadCredentialEncrypted=master.key:/etc/ceci/master.cred
```

and `ceci.yaml` uses `master_key: cred:master.key`. systemd decrypts it into a private, non-swappable tmpfs that
only the service can read, for the service's lifetime only. Choosing `--with-key=tpm2` (TPM only) or
`host+tpm2` (TPM and `/var/lib/systemd/credential.secret`) is the operator's choice. The RFC recommends
`host+tpm2` where both exist (section 8 Q1). Binding to PCRs (secure boot state) is left out by default, because
a firmware or kernel update would then lock the key until someone re-seals it, and C13 forbids anything that
needs a person at start.

Why not talk to the TPM directly (`github.com/google/go-tpm`)? It would add a dependency and CECI would own TPM
session, policy and resource-manager handling. Debian 12+, Ubuntu 24.04+ and RHEL 9+ all ship `systemd-creds`. A
direct TPM path can come later if a non-systemd Linux target appears.

### 3.3 New offline commands

- `ceci kek seal --to systemd-creds|dpapi [--key SPEC] [--out PATH] [--scope machine|service]`
  - Reads the current key (default: `master_key` from the config) and writes the sealed copy.
    `systemd-creds` is run as a subprocess (no shell). DPAPI calls `CryptProtectData`.
  - **Proves the round trip** before saying anything: unseal the new file, compare the key id, and check
    `master_key_check` in the database (`backup.CheckKey`, as `kek combine --check` does).
  - Prints the exact config line (and, on Linux, the unit override) to switch to. It never edits the config or
    deletes the plain key file. The operator removes that after `ceci doctor` passes, and after keeping an
    offline copy (Shamir shares or a safe).
- `ceci kek unseal --out FILE` writes a plain copy (mode 0400, never overwriting) for migrating to new hardware.
  Like `kek split`, it only works on the machine that can unseal.

### 3.4 `ceci doctor` and `/v1/info`

- Doctor reports the key source (`file`, `env`, `cred`, `dpapi`) and warns when a plain `file:` key sits
  next to `ceci.db` on a host where sealing is available (systemd ≥ 250 with a TPM, or Windows), with the
  one-line fix. It warns when `cred:` is set but `$CREDENTIALS_DIRECTORY` is missing (CECI is not running
  under the unit).
- `/v1/info` (owners) adds `master_key_source`, without any path.
- The Windows service installer (`ceci service install`) keeps its account choice. With `dpapi:` and
  `--scope service`, doctor checks that the blob opens under the configured service account.

### 3.5 Failure behaviour

If unsealing fails (moved disk, new motherboard, TPM cleared, different service account), CECI refuses to start
and names the key source, the error and the recovery steps: restore the key from the offline copy (`ceci kek
combine --out master.key`), then seal it again. It never falls back to another source by itself.

## 4. Security

| Threat | `file:` today | `cred:` / `dpapi:` |
|---|---|---|
| Stolen disk, VM image or snapshot | all secrets readable | key unreadable off the machine (TPM / machine DPAPI key) |
| Stolen backup file alone | safe (key not inside) | safe |
| Backup **and** key file copied | readable | sealed file is useless elsewhere |
| Root/admin on the live host | readable | readable (out of scope, section 2) |
| Hardware dies | restore from the file | restore from the offline copy, then seal again |

The last row is the real cost of sealing. `ceci kek seal` therefore prints a warning, and the RFC recommends
running `ceci kek split` first.

## 5. Compatibility

- No migration and no schema change. Old binaries cannot read `cred:` or `dpapi:` specs and fail at config
  validation with a clear message, which is the same refusal as any unknown spec today.
- Backups are unchanged and remain portable: they never contain the key.
- `ceci restore` and `ceci kek` accept the new specs through `LoadKEKBytes`.

## 6. Plan (one PR each, same working loop as M5)

1. `cred:` and `dpapi:` in `LoadKEKBytes`, config validation, doctor source and warnings, `/v1/info`
   (unit tests with a fake `$CREDENTIALS_DIRECTORY`; DPAPI round trip in the Windows CI job).
2. `ceci kek seal` / `ceci kek unseal` with the round-trip proof, and the unit-file snippet in the Linux
   packaging docs and the Windows installer notes.
3. Docs: DESIGN.md key section, an operations guide "sealing and recovering the master key", RFC as built.

## 7. Testing

- Linux: `cred:` reads `$CREDENTIALS_DIRECTORY/NAME` (temp dir in tests). A missing variable or file gives a
  clear error. The `systemd-creds` subprocess is behind an interface with a fake in unit tests, and a manual
  check on a TPM VM is recorded in the PR.
- Windows CI: `CryptProtectData` then `CryptUnprotectData` round trip, for both machine and user scope.
  A blob from another scope, or a tampered blob, is refused.
- Both: `kek seal` refuses when the round trip or `master_key_check` fails, and never overwrites.

## 8. Open questions for Mai

1. **Linux binding:** recommend `host+tpm2` (needs both the TPM and the host secret), with `tpm2` alone as an
   option. Bind to PCRs by default? Recommend **no**, so updates never lock CECI out.
2. **Windows scope:** machine-wide DPAPI (any process on the machine as an admin can unseal) or the service
   account's DPAPI (only CECI's account, but the blob breaks if the account changes)? Recommend **machine**
   for LocalSystem installs and **service** when `--account` names a dedicated account.
3. **Defaults:** should `ceci init` seal automatically when it detects support? Recommend **no** for now:
   opt-in through `ceci kek seal`, with a doctor warning to nudge.
4. **Direct TPM** (`go-tpm`) for non-systemd Linux: recommend **not now**.

## 9. As built

Mai chose the recommended answer to every question in section 8:

| Question | Decision |
|---|---|
| Q1 Linux binding | `--with-key=host+tpm2` by default (`tpm2` and `host` allowed), **no PCR binding** |
| Q2 Windows scope | `--scope machine` by default, `--scope service` for a dedicated service account |
| Q3 Defaults | opt-in through `ceci kek seal`; `ceci doctor` warns on a plain `file:` key where sealing is available |
| Q4 Direct TPM | not built |

What landed (one PR instead of three, since the pieces are small and share their tests):

- `crypto.LoadKEKBytes` reads `cred:NAME` (`$CREDENTIALS_DIRECTORY/NAME`; the name must be a plain file name)
  and `dpapi:PATH`. The DPAPI file is text, `ceci-dpapi-v1:<scope>:<base64 blob>`, so the scope is readable
  without unsealing. The blob uses `CRYPTPROTECT_UI_FORBIDDEN` (plus `LOCAL_MACHINE` for machine scope) and the
  fixed entropy `ceci master key v1`; plaintext buffers are cleared and `LocalFree`d.
- Config validation accepts only `file:`, `env:`, `cred:` and `dpapi:` with a value. Off Windows, `dpapi:`
  fails at load with a message pointing to `cred:`.
- `ceci kek seal --to systemd-creds|dpapi --out FILE [--key SPEC] [--config] [--check DB] [--with-key]
  [--name] [--scope]`. The key goes to `systemd-creds encrypt` on stdin (no plain temp file); the sealed copy
  is decrypted again, its key id compared and `backup.CheckKey` run against the database (default: the
  config's, when present) before the file is written (0400, never overwriting). It prints the unit override
  and config line and never edits either.
- `ceci kek unseal --out FILE [--key SPEC]` writes a plain 0400 copy.
- `ceci doctor` names the source. Differences from 3.4:
  - Run from a shell, `cred:` cannot open (systemd gives the credential to the unit only), so doctor
    **warns** and skips the database check, with a `systemd-run -p LoadCredentialEncrypted=… ceci doctor`
    command that runs the check inside a transient unit.
  - A `dpapi:` blob in service scope that does not open for the current user is a **warning** (run doctor
    as the service account), not a failure; machine scope failing is a failure.
  - The "sealing available" nudge needs Windows, or Linux with `/dev/tpmrm0` and `systemd-creds` on `PATH`,
    and only fires once a database exists.
- `/v1/info` (instance admins) has `master_key_source`: `file`, `env`, `cred`, `dpapi` or `unknown`.
- Tests: `cred:` loading and name checks, the DPAPI file format, `kek seal`/`unseal` with a fake
  `systemd-creds` (argument check, round trip, refusal on a wrong key or another installation's database, no
  output on refusal), doctor inside and outside the unit, config validation, and on the Windows CI job a real
  DPAPI round trip in both scopes plus tamper refusal and an end-to-end `kek seal --to dpapi`.
- Not yet: a manual check on a TPM VM, and an operations guide page beyond DESIGN.md.

## 10. Changing a sealed key

`ceci kek rotate` (DESIGN.md section 9) gives the database a new master key. It cannot write a sealed key back, so
with `cred:` and `dpapi:` it needs `--out FILE`, and the new key is sealed afterwards:

1. Stop CECI, then change the key. On Linux only the unit can open the credential, so run it in a transient one:
   `sudo systemd-run -P --wait -p LoadCredentialEncrypted=master.key:/etc/ceci/master.cred -p User=ceci
   ceci kek rotate --yes --config /etc/ceci/ceci.yaml --out /var/lib/ceci/master-new.key`.
   On Windows, run `ceci kek rotate --out FILE` (with a service-scope blob, as the service account).
2. Seal the new file under a new name with `ceci kek seal --key file:FILE …`, and switch the unit or `ceci.yaml` to it.
3. Keep an offline copy (`ceci kek split --key file:FILE`), start CECI, run `ceci doctor`, delete the plain file.

## Sources

- systemd-creds(1): <https://man7.org/linux/man-pages/man1/systemd-creds.1.html>
- systemd credentials: <https://sources.debian.org/src/systemd/259-1/docs/CREDENTIALS.md>
- CryptProtectData: <https://learn.microsoft.com/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata>
- `golang.org/x/sys/windows` already exposes `CryptProtectData`/`CryptUnprotectData` (v0.51.0 in `go.mod`).
- go-tpm (not used): <https://pkg.go.dev/github.com/google/go-tpm>
