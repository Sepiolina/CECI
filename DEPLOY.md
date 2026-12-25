# Deploying CECI

How to put CECI on a Linux server for the first time, working from a Windows 11 PC. You can read it now and follow it
later: nothing here has to be done before you deploy.

**The idea:** you build one program file on your PC, copy it to the server, and an install script turns it into a
service. The server doesn't need Go, Node.js or Docker.

**There are two ways.** The [quick way](#the-quick-way) uses a helper that asks for your address, port and features and
makes one file with everything filled in. [Steps 1 to 4](#1-build-ceci-on-your-pc) do the same by hand. Pick one and stay
with it, because they keep CECI in different places.

**Contents:** [Before you start](#before-you-start) · [The quick way](#the-quick-way) · [1. Build](#1-build-ceci-on-your-pc) ·
[2. Copy](#2-copy-it-to-the-server) · [3. Install](#3-install-it) · [4. Open it to your network](#4-open-it-to-your-network) ·
[5. Sign in](#5-sign-in) · [6. Backups](#6-set-up-backups) · [7. License](#7-add-a-license-optional) ·
[Update](#updating-ceci-later) · [Restore](#restoring-a-backup) · [Problems](#when-something-goes-wrong)

## Before you start

You need:

- **On the server:** a Linux that uses systemd (Ubuntu, Debian, Fedora and most others do), and a user that can log in
  with SSH and use `sudo`.
- **On your PC:** this repository, Go and Node.js. `go version` should show at least the version in `go.mod`.
- **An address for the server that doesn't change**, for example `192.168.1.20`. You can usually reserve one in your
  router's settings.

**Update first.** If months have passed since the last change to CECI, update Go and the project's other dependencies
before you build, so you start with the latest security fixes.

In the commands below, replace these with your own:

| Placeholder | Meaning |
|---|---|
| `YOU` | your user name on the server |
| `192.168.1.20` | the server's address |

Each block says where to run it: **PC** means PowerShell in the CECI folder, **server** means a terminal on the server
(`ssh YOU@192.168.1.20`).

## The quick way

1. **PC:** double-click `build.bat` in the CECI folder and answer the questions. For a normal server:

   | Question | Answer |
   |---|---|
   | Where will CECI run? | *Linux · Intel/AMD 64-bit*, or *ARM* if `uname -m` on the server says `aarch64` |
   | How should CECI keep running? | *systemd service* |
   | Who will open CECI? | *Other computers too* |
   | Address of the CECI computer | the name or address you will type in the browser. Passkeys need a name: [how to give it one](#use-a-name-needed-for-passkeys) |
   | Other names or addresses | the server's IP address, if you typed a name above |
   | Port, HTTPS, mTLS | 8080, yes, yes |
   | Optional features | keep what you need ([what they are](#choose-your-features)) |
   | Keys and passwords | *Create them on the first start* |

   You get `release\CECI.tar.gz`. There are no secrets in it.

2. **PC:** copy it to the server.

   ```powershell
   scp release/CECI.tar.gz YOU@192.168.1.20:
   ```

3. **Server:** unpack and install it. The last command shows the first password.

   ```bash
   sudo tar -xzf CECI.tar.gz -C /opt
   sudo /opt/CECI/install-service.sh
   ```

4. **Save the master key** in your password manager. Without it, your data and all backups are unreadable:

   ```bash
   sudo cat /opt/CECI/data/master.key
   ```

5. Allow the port in the firewall and make your PC trust the certificate, as in [step 4](#4-open-it-to-your-network). Then
   go on with [step 5](#5-sign-in).

**The rest of this guide** uses the places of steps 1 to 4. With the quick way, use these instead:

| In this guide | With the quick way |
|---|---|
| `/etc/ceci/ceci.yaml` | `/opt/CECI/ceci.yaml` |
| `/var/lib/ceci` | `/opt/CECI/data` |
| `sudo -u ceci ceci doctor` | `sudo /opt/CECI/check.sh` |
| `sudo -u ceci ceci …` (other commands) | `cd /opt/CECI`, then `sudo -u ceci ./ceci …` |

**To update later:** run `build.bat` again, choose *Yes, same again*, and copy the new file to the server. Then make a
backup, keep the old program, and unpack over the old one. **Server:**

```bash
cd /opt/CECI
sudo -u ceci ./ceci backup --out data/before-update-$(date +%F).db
sudo cp ceci ceci.old
sudo tar -xzf ~/CECI.tar.gz -C /opt
sudo ./install-service.sh
```

Your data stays. `ceci.yaml` and `.env` are replaced by the answers you gave the helper, so if you changed them on the
server, copy them first and put them back. Never do this with a release whose keys were *created now*: it would replace
your data.

## 1. Build CECI on your PC

Ask the server which kind of processor it has. **Server:**

```bash
uname -m
```

`x86_64` means `amd64`. `aarch64` means `arm64`: use that in the second line of the Go commands below.

Build the web pages, then the program that contains them. **PC:**

```powershell
git switch main
git pull
cd web
npm.cmd ci
npm.cmd run build
cd ..
```

```powershell
$env:GOOS = "linux"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-s -w -X main.version=$(git describe --tags --always)" -o bin/ceci ./cmd/ceci
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
```

You now have `bin/ceci`. It is a Linux program, so it won't run on Windows. The last line matters: without it, later
`go run` commands in the same window would also build for Linux.

## 2. Copy it to the server

**PC:**

```powershell
ssh YOU@192.168.1.20 "mkdir -p ceci-install"
scp -r bin/ceci deploy YOU@192.168.1.20:ceci-install/
```

## 3. Install it

**Server:**

```bash
cd ~/ceci-install
chmod +x ceci
sudo BIN=./ceci bash deploy/install.sh
```

This prints the **admin password once**. Save it now. If you miss it, see [Problems](#when-something-goes-wrong).

CECI is now running and starts by itself when the server restarts. This is where things are:

| What | Where |
|---|---|
| The program | `/usr/local/bin/ceci` |
| The settings | `/etc/ceci/ceci.yaml` |
| Your data | `/var/lib/ceci` |
| The master key | `/var/lib/ceci/master.key` |

### Save the master key now

The master key unlocks everything CECI stores. **If you lose it, your data and all backups are unreadable, and nobody
can recover them.** Show it, and save the line in your password manager. **Server:**

```bash
sudo cat /var/lib/ceci/master.key
```

Keep it away from the backups: someone who has both can read everything.

## 4. Open it to your network

So far only the server itself can reach CECI. Open the settings. **Server:**

```bash
sudo nano /etc/ceci/ceci.yaml
```

Change these four lines, and keep the spaces at the start of a line as they are. `public_url` also loses its `#`:

```yaml
listen: 0.0.0.0:8080
public_url: https://192.168.1.20:8080

tls:
  internal: true
  hosts: [192.168.1.20]
```

- `listen` lets other computers connect.
- `public_url` is the address you type in the browser.
- `internal: true` turns on HTTPS, so passwords are encrypted on the way.
- `hosts` lists every name or address people use for the server, separated by commas.

Save with Ctrl+O and Enter, and leave with Ctrl+X. Then restart CECI and check it:

```bash
sudo systemctl restart ceci
sudo -u ceci ceci doctor
```

`doctor` checks everything and says how to fix what's wrong. You want no lines with `✗`.

If the server has a firewall, allow only your own network. With `ufw`, for a network where addresses start with
`192.168.1.`:

```bash
sudo ufw allow from 192.168.1.0/24 to any port 8080 proto tcp
```

> **Don't open CECI to the whole internet.** It holds your secrets. If the server is a rented one, reach it through a
> VPN, or allow only your own address in the firewall.

If apps on *other* computers will connect with certificates instead of tokens, also set `mtls_listen: 0.0.0.0:8443` and
allow port 8443 the same way. You can do this later.

### Make your PC trust the certificate

CECI makes its own HTTPS certificate, so the browser shows a warning until you tell Windows to trust it.

**Server:** save the certificate.

```bash
curl -sk https://127.0.0.1:8080/pki/ca.pem -o ~/ceci-ca.pem
```

**PC**, in PowerShell opened with *Run as administrator*:

```powershell
cd $HOME
scp YOU@192.168.1.20:ceci-ca.pem .
certutil -addstore -f Root ceci-ca.pem
```

Then restart the browser.

If your server has a public domain name, CECI can get a certificate that every browser already trusts:
see [the ACME guide](docs/guides/acme.md).

### Use a name (needed for passkeys)

CECI works fine at an IP address, but browsers allow passkeys (sign-in with a fingerprint, face or PIN) only at a name.
A private name is enough: no public domain and no internet needed. This guide uses `ceci.internal`.

1. Point the name at the server. The best place is your router or your network's DNS server, because then every device
   finds it. To try it on one PC only, add this line to its hosts file (`C:\Windows\System32\drivers\etc\hosts`, opened
   with an editor that runs as administrator):

   ```
   192.168.1.20 ceci.internal
   ```

2. Change two settings in `/etc/ceci/ceci.yaml`, then restart CECI with `sudo systemctl restart ceci`:

   ```yaml
   public_url: https://ceci.internal:8080

   tls:
     internal: true
     hosts: [ceci.internal, 192.168.1.20]
   ```

3. Open `https://ceci.internal:8080`. Every device that uses a passkey must trust the certificate, as above: browsers
   refuse passkeys on a page with a certificate warning. A PC that already trusts it needs nothing new.

A passkey belongs to the address it was added at. If you change the name or port later, sign in with your password and
add it again.

## 5. Sign in

1. Open `https://192.168.1.20:8080` (or your name for it) and sign in as `admin` with the password from step 3.
2. In **Settings → Account**, change the password and turn on two-factor sign-in. Save the recovery codes.
   If you use a name, you can add passkeys there too.
3. In **Settings → Features**, turn off what you don't need (see below).
4. Click **New project**, then **Connect an app**. CECI shows what to copy into your app.

### Choose your features

Everything is on at first. Turning something off hides it and makes the server refuse it. Nothing is deleted, and you
can turn it on again at any time.

| Feature | Turn it off if |
|---|---|
| Passkey sign-in | people open CECI at an IP address, where browsers don't allow passkeys |
| Backup downloads | the data must not leave the server |
| Public certificates (ACME) | the server has no internet access or no public domain name |
| Code signing | you don't sign software with CECI |
| Fleet | you add your servers one at a time |

To stop the web app from changing a switch, set it in `/etc/ceci/ceci.yaml` and restart CECI:

```yaml
features:
  backup_downloads: false
```

## 6. Set up backups

CECI backs itself up every night at 03:00 (server time) and keeps the newest 14 copies in `/var/lib/ceci/backups`.
**Settings → Backups** shows the last one and has a *Back up now* button. An owner can also
press *Download* beside a backup to save it to their own computer. You choose a password for the file at that moment;
CECI does not keep it, so store it somewhere safe.

The copies on the server can have a password as well. It is optional: press *Set a password* on that page, and save the
password CECI shows in your password manager. New backups, the nightly ones too, then open only with it. **If you lose
it, those backups cannot be opened.** It helps when someone gets hold of the backup files, even together with the master
key. It does not help against someone who controls the running server, because they can read the live database. Restoring
an older backup also brings back the password setting of that time, so check this page afterwards.

Those copies are on the same disk as CECI, so a broken disk loses both. Send them to another disk if you have one. This
example uses one mounted at `/mnt/backup`. **Server:**

```bash
sudo mkdir -p /mnt/backup/ceci
sudo chown ceci:ceci /mnt/backup/ceci
sudo chmod 700 /mnt/backup/ceci
sudo systemctl edit ceci
```

The last command opens an editor. Add these lines where it says you can, because the service may otherwise write only to
its own folder:

```ini
[Service]
ReadWritePaths=/mnt/backup/ceci
```

In `/etc/ceci/ceci.yaml`, under `backup:`, set `dir: /mnt/backup/ceci`. Then run `sudo systemctl restart ceci`, press
*Back up now* and check that a file appears there.

## 7. Add a license (optional)

A license is a small signed file that turns on two features: **code signing** and **adding machines to the fleet**.
Everything else works without one, so skip this until you want either of them. Make it at that point and not earlier,
because its dates start counting.

You sign it with your two private keys, `vendor-ed25519.key` and `vendor-mldsa65.key`. **Never copy these to the server
or into this repository.**

1. **On the computer with the keys**, create `license.json` in the CECI folder:

   ```json
   {
     "v": 1,
     "license_id": "LIC-2027-0001",
     "customer": { "name": "Your company" },
     "issued_at": "2027-01-15T00:00:00Z",
     "not_before": "2027-01-15T00:00:00Z",
     "not_after": "2028-01-15T00:00:00Z",
     "grace_period_days": 21,
     "limits": { "max_agents": 100 },
     "features": ["feature:codesign", "feature:fleet"]
   }
   ```

   Change the name and the dates: `issued_at` and `not_before` are the day you make it, `not_after` is when it ends.
   `max_agents` is how many machines it covers. Give each license its own `license_id`.

2. Sign it, then check it. Change the key paths if your keys are somewhere else, such as a USB stick:

   ```powershell
   go run ./cmd/ceci-license sign --key vendor-keys/vendor-ed25519.key --key vendor-keys/vendor-mldsa65.key --out first.cecilic license.json
   go run ./cmd/ceci license verify first.cecilic
   ```

   The second command should say `VALID`.

3. In CECI, open **Settings → License** and upload `first.cecilic`.

To renew, make a new file with later dates and upload it the same way.

### Before you sign your first release

Skip this unless you use code signing **and** another program will check the release signatures that CECI makes.

CECI signs releases with two keys, Ed25519 and ML-DSA-65, and a checker must accept both. If your checker doesn't know
ML-DSA-65 yet, tell CECI to use Ed25519 only, **before the first release is signed**. In `/etc/ceci/ceci.yaml`, under
`pki:`, change `release_keys` from `hybrid` to `ed25519`:

```yaml
pki:
  release_keys: ed25519
```

Then run `sudo systemctl restart ceci`. The signatures are then no longer safe against a future quantum computer, so
keep the default (`hybrid`) if your checker can handle it.

**Already signed something?** The setting only applies to new keys. After the restart, an owner also has to rotate the
release keys (`POST /v1/pki/release-keys/rotate` with a `reason`), and your checker needs the new
`/pki/release-keys.json`. Releases signed before that keep their two signatures.

`ceci verify-bundle` checks both kinds. GIGI UI (Gembarq) doesn't check CECI's release signatures today, so it doesn't
need this setting. Its own packages are signed separately, with Ed25519.

## Updating CECI later

1. Build and copy the new version: repeat steps 1 and 2.
2. Make a backup, keep the old program, and switch. **Server:**

   ```bash
   sudo -u ceci ceci backup --out /var/lib/ceci/before-update-$(date +%F).db
   sudo cp /usr/local/bin/ceci /usr/local/bin/ceci.old
   sudo install -m 0755 ~/ceci-install/ceci /usr/local/bin/ceci
   sudo systemctl restart ceci
   sudo -u ceci ceci doctor
   ```

Your settings and data stay as they are.

**To go back** to the old version, put the old program back and restore the backup you just made. You need both, because
a new version may change the database in a way the old one can't read. Anything saved since the update is lost. Use the
date in your backup's name:

```bash
sudo systemctl stop ceci
sudo install -m 0755 /usr/local/bin/ceci.old /usr/local/bin/ceci
sudo -u ceci ceci restore /var/lib/ceci/before-update-2027-01-15.db
sudo systemctl start ceci
```

## Restoring a backup

**On the same server:** find the backup, stop CECI, restore, start. CECI keeps the current database as a copy first.

```bash
sudo ls /var/lib/ceci/backups
sudo systemctl stop ceci
sudo -u ceci ceci restore /var/lib/ceci/backups/NAME.db
sudo systemctl start ceci
```

**On a new server:** you need a backup file and the master key you saved.

1. Do steps 1 to 3 on the new server, and copy the backup file into your home folder there.
2. Put your saved master key in place of the new one, then restore:

   ```bash
   sudo systemctl stop ceci
   nano ~/master.key          # paste the saved line, save, exit
   sudo install -m 0400 -o ceci -g ceci ~/master.key /var/lib/ceci/master.key
   sudo install -m 0600 -o ceci -g ceci ~/NAME.db /var/lib/ceci/restore-me.db
   sudo -u ceci ceci restore /var/lib/ceci/restore-me.db
   sudo systemctl start ceci
   rm ~/master.key
   ```

3. Do step 4 again, because the settings file is not part of the backup. Your old passwords work again.

**A file with a password** (`NAME.db.age`): restore it the same way, with `NAME.db.age` in place of `NAME.db`. Copy it to
the server first if you downloaded it. The command asks for the password. You still need the master key the backup was made with.

## Changing the master key

Do this if someone else may have seen the master key. **Server:**

1. Stop CECI, change the key, start CECI:

   ```bash
   sudo systemctl stop ceci
   sudo -u ceci ceci kek rotate
   sudo systemctl start ceci
   sudo -u ceci ceci doctor
   ```

   If this is interrupted, for example by a power cut, run `sudo -u ceci ceci kek rotate` again. It finishes the change.

2. Save the new key in your password manager, next to the old one:

   ```bash
   sudo cat /var/lib/ceci/master.key
   ```

3. Make a new backup: open **Settings → Backups** in CECI and press **Back up now**.

The old key is still on the server, as `/var/lib/ceci/master.key.old-` and a short code, because the backups you made
before still need it. When you don't need those backups any more, delete them and the old key. The command lists the
ones it found.

**A new key doesn't undo a leak.** Someone who has the old key **and** an old backup or a copy of the database can still
read everything in it. In that case, also change the passwords, tokens and certificates you keep in CECI.

**To restore a backup from before the change,** add the old key. The restored data then uses the new key:

```bash
sudo systemctl stop ceci
sudo -u ceci ceci restore --backup-key file:/var/lib/ceci/master.key.old-CODE /var/lib/ceci/backups/NAME.db
sudo systemctl start ceci
```

If your master key isn't a plain file (`master_key` in the settings doesn't start with `file:`), add `--out` and a name
for the new key file. The command then tells you how to switch to it.

## When something goes wrong

Start with these two. **Server:**

```bash
sudo -u ceci ceci doctor
sudo journalctl -u ceci -n 50
```

| Problem | What to do |
|---|---|
| Lost the admin password | `sudo -u ceci ceci admin reset-password admin` |
| Lost the phone with the two-factor codes | `sudo -u ceci ceci admin reset-totp admin` |
| Lost a device with a passkey | Sign in with the password and remove it in **Settings → Account**, or remove all of them: `sudo -u ceci ceci admin reset-passkeys admin` |
| No *Sign in with a passkey* button | It shows once someone has added a passkey, and only at a name over HTTPS (step 4), not at an IP address. Passkeys may also be off in **Settings → Features**. |
| Something "is turned off on this CECI" | An owner turned it off in **Settings → Features**, or it is set under `features` in `ceci.yaml`. |
| CECI doesn't start after a settings change | `doctor` names the mistake. It is often a missing space in `ceci.yaml`. |
| The browser can't connect at all | Check `listen` in step 4, then the firewall. |
| The browser warns about the certificate | Check that the address you typed is in `hosts`, then trust the certificate (step 4). |
| "port 8080 is already used" | Change the port in `listen` and `public_url`, and in the firewall rule. |

## More

- [README](README.md): everything CECI can do, and other ways to run it (Docker, pm2, a Windows service).
- [ACME guide](docs/guides/acme.md): certificates from Let's Encrypt.
