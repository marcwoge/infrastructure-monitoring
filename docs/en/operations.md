# Operations

[Documentation index](README.md) · [Deutsch](../de/operations.md)

All commands are run in the `deploy/` directory of your Ironwatch checkout.

## Updating

What changed and what to do: [CHANGELOG](../../CHANGELOG.md) (also shown on the GitHub release page). Read
the **Upgrade notes** of every version up to the one you install – also of the versions you skip.

1. Enter a [maintenance window](using.md#maintenance-windows) for *everything* – otherwise the restart can
   trigger platform alerts and the external watchdog. Take a [backup](#backup).
2. Get the compose file of the new release and start it. **Deploy bundle:** unpack the new bundle over the
   installation (your `.env` is not part of it and is kept):

   ```bash
   cd ..                     # the folder that contains ironwatch/
   curl -fsSL https://github.com/marcwoge/infrastructure-monitoring/releases/latest/download/ironwatch-deploy.tar.gz | tar xz
   cd ironwatch
   docker compose pull
   docker compose up -d
   ```

   A specific version instead of the latest: `.../releases/download/vX.Y.Z/ironwatch-deploy.tar.gz`.
   **Git checkout:** `git fetch --tags && git checkout vX.Y.Z`, then `docker compose pull` and
   `docker compose up -d`.

Database migrations run automatically when the core starts. Agents keep running during the update and
pick up changed configuration within a minute; they do not need to be reinstalled. The installed version is
shown at the bottom of every page (hover over it for commit and build date) and at `/api/v1/version`.

Going back to an older version is not supported, because migrations only go forward: restore the backup taken
before the update instead.

Pinning images in `.env` (`IRONWATCH_VERSION=X.Y.Z`) is possible but not recommended: the compose file of a
release is made for the images of that release.

### Building from source

For development or own changes, build the images from the source tree instead of pulling them (in `deploy/`
of a git checkout):

```bash
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

Local images are tagged `ironwatch/core:local` and `ironwatch/gateway:local` and report the version `dev`.

### Verifying images

From 0.1.21 on, the release workflow signs the published images (`ironwatch-core`, `ironwatch-gateway`)
keylessly with [cosign](https://docs.sigstore.dev/) – the signature is bound to the GitHub Actions identity of
`release.yml` in this repository, not to a key – and adds a build provenance attestation (SLSA). Both cover the
multi-arch image by digest, so every tag of a release (`X.Y.Z`, `X.Y`, `latest`) verifies. Check an image before
you update, e.g. with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.x or newer:

```bash
cosign verify ghcr.io/marcwoge/ironwatch-core:X.Y.Z \
  --certificate-identity-regexp '^https://github\.com/marcwoge/infrastructure-monitoring/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The command prints the verified signature (including the commit in `githubWorkflowSha`) and fails if the image
was not signed by the release workflow of a version tag. The provenance (which workflow built the image from
which commit) is checked with the [GitHub CLI](https://cli.github.com/) (`gh auth login` first):

```bash
gh attestation verify oci://ghcr.io/marcwoge/ironwatch-core:X.Y.Z \
  --repo marcwoge/infrastructure-monitoring \
  --signer-workflow marcwoge/infrastructure-monitoring/.github/workflows/release.yml
```

Repeat both for `ironwatch-gateway`. If you pull from a mirror (`IRONWATCH_REGISTRY`), verify the image there –
signatures and attestations are stored next to the image and are copied by tools such as
`cosign copy` or `crane copy`. Provenance attestations are only published while the repository is public.

## Backup

Everything lives in Docker volumes of the Compose project `ironwatch`:

| Volume | Contents | Required for restore |
|---|---|---|
| `ironwatch_secrets` | generated passwords, certificates and the **key that encrypts channel and device credentials and 2FA keys** | **yes** – without it stored credentials cannot be decrypted |
| `ironwatch_pg-data` | users, tenants, tokens, profiles, devices, checks, alerts, settings, audit log | **yes** |
| `ironwatch_vm-data` | metrics history | if history matters |
| `ironwatch_vl-data` | logs | if history matters |
| `ironwatch_ntfy-*` | push server users and message cache | optional |
| `ironwatch_wazuh*`, `ironwatch_filebeat*` | Wazuh (security module) | if used |

Also keep a copy of `deploy/.env`.

**Full backup** (short downtime, consistent):

```bash
mkdir -p backup
docker compose stop
for v in $(docker volume ls -q --filter label=com.docker.compose.project=ironwatch); do
  docker run --rm -v "$v:/data:ro" -v "$PWD/backup:/backup" alpine tar czf "/backup/$v.tgz" -C /data .
done
docker compose start
```

**Configuration only, without downtime** (database dump; together with a copy of the secrets volume):

```bash
docker compose exec -T postgres pg_dump -U ironwatch -Fc ironwatch > backup/ironwatch.dump
docker run --rm -v ironwatch_secrets:/data:ro -v "$PWD/backup:/backup" alpine tar czf /backup/ironwatch_secrets.tgz -C /data .
```

Store backups outside the server – they contain secrets.

## Restore

On the new (or reset) host, check out the **same Ironwatch version** and copy `deploy/.env`, then:

```bash
docker compose up --no-start            # creates empty volumes
for f in backup/*.tgz; do
  v=$(basename "$f" .tgz)
  docker run --rm -v "$v:/data" -v "$PWD/backup:/backup" alpine sh -c "cd /data && tar xzf /backup/$v.tgz"
done
docker compose up -d
```

If the host name or address changed, update the **Web UI address** (*Settings → Notifications*) and point
the agents to the new address (reinstall them with the new install command).

## Rotating the settings key

The **settings key** in the `ironwatch_secrets` volume encrypts all credentials stored in the database: channel
passwords, tokens and webhook URLs, device and profile credentials, extension secrets, LDAP and OIDC secrets and
2FA keys. Each value is bound to its record (table and row), so it cannot be copied into another one. Rotate the
key when it may have been exposed (e.g. a copy of the secrets volume or a backup got lost), or regularly:

```bash
cd deploy
docker compose stop core
docker compose run --rm --no-deps --user 0:0 --cap-add CHOWN --cap-add DAC_OVERRIDE \
  -v ironwatch_secrets:/rw core rotate-settings-key /rw
docker compose start core
```

The command creates a new key, re-encrypts every stored value with it in **one database transaction** and then
replaces the key files (`core/settings_key` and `_init/settings_key`). Values of versions up to 0.1.20 (not yet
bound to their record) are converted on the way.

- The core must be stopped: values it saves during the rotation would still use the old key.
- If a value cannot be decrypted (wrong key, damaged data), nothing is changed and the old key stays valid; the
  error names the record.
- If the command is interrupted after the database was re-encrypted, the core cannot read the credentials until
  you **run the command again** – it finds the new key in `core/settings_key.new` and finishes. Do not delete
  that file.
- Backups taken before the rotation only work with the secrets volume from the same time (old key). Take a new
  backup of both afterwards.

## Watchdog

Ironwatch cannot report its own total failure. The **watchdog** closes this gap: a small program on a
**second host** (a VPS, a NAS, any Linux machine at another site) that checks Ironwatch at a fixed interval and
sends the alert itself – through the notification channels you choose, without Ironwatch.

![Watchdog settings](../images/en/watchdog.png)

What it checks every interval:

- Ironwatch answers at all (gateway and core reachable),
- the database answers,
- the alert engine still evaluates (last cycle less than 5 minutes ago).

After the configured number of failed checks in a row it sends *“Ironwatch unreachable”* or
*“Ironwatch degraded”* with the cause, optionally a reminder, and *“Ironwatch recovered”* with the duration of
the outage. In turn, Ironwatch raises the alert *Platform component Watchdog degraded* when the watchdog stops
checking in for three intervals – so a dead watchdog does not go unnoticed.

**Set up** (*Settings → Watchdog*):

1. Choose the channels. They must not depend on the Ironwatch host: external e-mail (SMTP server elsewhere),
   Telegram, webhooks or an external ntfy server. The bundled push server cannot be chosen – it fails together
   with Ironwatch.
2. Set the interval (default 60 s), the number of failed checks before alerting (default 3) and the reminder
   interval; save with **Watchdog enabled**.
3. **Create token** and run the shown command on the second host:

   ```bash
   curl -fsSL https://monitoring.example.com/install/watchdog.sh | sudo IRONWATCH_WATCHDOG_TOKEN=iww_... bash
   ```

   It installs the watchdog as Docker container (`ironwatch-watchdog`) or, without Docker, as systemd service,
   and sends a start message through the chosen channels. The token is shown only once; a new token
   invalidates the old one. The script carries the SHA-256 of the watchdog Ironwatch serves and aborts if the
   downloaded file does not match. Run Ironwatch behind HTTPS for this: the watchdog fetches the channel
   credentials from Ironwatch (see [HTTPS](installation.md#https)).

The watchdog fetches its settings and the channel credentials from Ironwatch and caches them locally
(`/var/lib/ironwatch-watchdog`), so it can still notify when Ironwatch is down – also after a restart of the
watchdog host. Changes in the web UI reach it within ten minutes. It only opens outbound connections to the
Ironwatch address. Do not install it on the Ironwatch host itself: it would fail together with it.

## VictoriaMetrics and VictoriaLogs

Both accept requests only with basic auth: user `ironwatch`, passwords generated by `init` in the secrets volume.
For the debugging UIs on `http://127.0.0.1:8428/vmui` and `http://127.0.0.1:9428/select/vmui`, read them with

```bash
docker compose exec victoriametrics cat /run/ironwatch/victoriametrics/password; echo
docker compose exec victoriametrics cat /run/ironwatch/victorialogs/password; echo
```

Deleting series (`/api/v1/admin/tsdb/delete_series`) additionally needs `authKey=` with the content of
`/run/ironwatch/victoriametrics/delete_key`; Ironwatch itself never deletes series.

## Data retention

| Data | Default | Setting in `.env` |
|---|---|---|
| Metrics | 90 days | `VM_RETENTION=90d` |
| Logs | 30 days | `VL_RETENTION=30d` |

Values like `14d`, `12w` or `1y` are allowed; apply with `docker compose up -d`. Disk usage per
system depends mostly on log volume – watch the volumes for the first weeks (`docker system df -v`).

## Troubleshooting

### A server does not appear

1. *Settings → Agents*: is the agent listed? Status **Error** shows the reason (e.g. a profile with an
   invalid path or connection string).
2. On the server, check the agent:
   - Linux: `systemctl status alloy`, `journalctl -u alloy -n 100`
   - Windows: `Get-Service Alloy`, event log *Application*
3. From the server, `curl -I https://monitoring.example.com/healthz` must answer `200`. Firewalls and
   proxies must allow outgoing HTTPS to Ironwatch.
4. Token revoked or tenant deleted? Create a new token and reinstall (running the installer again is safe).
5. The configuration fetch is refused with **HTTP 403** (Linux: `journalctl -u ironwatch-module`, Windows: task
   *Ironwatch agent configuration*, site collector: `docker logs ironwatch-collector-config`). The message names the
   reason:
   - *belongs to another installation*: the system was reinstalled and lost its
     [agent key](connecting.md#agent-keys-one-system-per-name), or another system uses the same host name. If it is
     the same system: *Settings → Agents* → **Reset binding**.
   - *server token / site collector token*: the token has the wrong type – servers and site collectors need
     separate tokens.
   - *registered as server/collector*: the name is already used by a system of the other type; reset its binding
     or choose another name.
   - *no agent key*: installed before Ironwatch 0.1.17 while *Require agent keys* is on – run the installer again.

The agent's own status page is available locally on the server at `http://127.0.0.1:12345`.

### No data for a database / log files

The agent can only read what its service account may read: Linux agents run as user `alloy` (member of
`adm` and `systemd-journal`). Grant read access to custom log directories, and give the database
monitoring user the rights the exporter needs (e.g. `pg_monitor` on PostgreSQL, `VIEW SERVER STATE` on
SQL Server).

### A network device shows "Failed"

Check from the collector host that the device answers SNMP with the configured version and credentials,
e.g. `snmpwalk -v2c -c <community> <address> sysName`, and that the correct collector polls it.

### Notifications do not arrive

*Settings → Notifications*: **Send test** shows the error message of the channel (e.g. SMTP authentication).
The channel list also shows the last successful delivery and the last error.

### Single sign-on fails

The sign-in page shows the reason. Details are in the audit log (`auth.oidc_failed`) and in
`docker compose logs core` ("single sign-on failed"). Common causes: redirect URI not registered exactly as shown
in the settings, wrong client secret, the core container cannot reach the issuer URL (DNS, proxy, firewall), or
the groups claim is missing in the token (see [Administration](administration.md#single-sign-on-openid-connect)).
If the identity provider is down, sign in locally.

### LDAP sign-in fails

Use **Test connection** under *Settings → LDAP / Active Directory* with the user name (and password): it shows
whether the connection, the service account, the user search and the group mapping work. Directory errors are in
the audit log (`auth.ldap_failed`) and in `docker compose logs core` ("ldap sign-in failed"). A wrong password is
reported to the user only as "wrong user name or password". If the directory is down, sign in locally.

### Lost admin password

If another administrator exists, they can reset it under *Settings → Users*. Otherwise create a temporary
administrator directly in the database and use it to reset the password:

```bash
HASH=$(docker compose exec -T gateway caddy hash-password --plaintext 'temporary-long-password')
docker compose exec -T postgres psql -U ironwatch -d ironwatch -c \
  "INSERT INTO users (username, display_name, password_hash, role, must_change_password) VALUES ('rescue', 'Rescue', '$HASH', 'admin', true)"
```

Sign in as `rescue`, reset the `admin` password, then delete `rescue`. (The value in `.env` is only used
when the database contains no users at all.)

If the password is known but the phone with the authenticator app and the recovery codes are lost, remove the
two-factor authentication of that account directly:

```bash
docker compose exec -T postgres psql -U ironwatch -d ironwatch -c \
  "UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_enabled_at = NULL, totp_last_step = NULL WHERE username = 'admin';
   DELETE FROM user_recovery_codes WHERE user_id = (SELECT id FROM users WHERE username = 'admin')"
```

### Logs of the stack

```bash
docker compose ps
docker compose logs -f core gateway
```

Ironwatch also monitors itself: problems of its components appear as alerts of tenant `platform`, and the
container logs are searchable in the log explorer (source `container`).
