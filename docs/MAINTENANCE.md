# Installation maintenance and recovery

Run commands inside your AdGuard LXC, with console access and a private backup.
The dashboard is not the gateway and does not own your DHCP migration.

## Files and ownership

| Location | Purpose |
|---|---|
| `/opt/adguard-profile-switcher/` | Root-owned code/assets, service reads only |
| `/etc/adguard-profile-switcher/config.json` | AdGuard API credential and listener settings; root:service group, 0640 |
| `/var/lib/adguard-profile-switcher/` | Service-owned private state directory, 0700 |
| `state.sqlite` | Master verifier, setup-code digest, sessions, admin grants, timers, activity and appearance; 0600 |
| `changes.jsonl` | Private fsynced before/after journal; not erased by Clear activity |
| `/etc/systemd/system/adguard-profile-switcher.service` | Actual installed service definition |

The master password itself is not stored. Its scrypt verifier is in SQLite; the
AdGuard administrator password must be readable by the service in protected
configuration. Never include either protected file or state in a public issue.

## Read-only checks

```sh
systemctl is-active adguard-profile-switcher AdGuardHome
systemctl status adguard-profile-switcher --no-pager
journalctl -u adguard-profile-switcher -n 50 --no-pager
ss -lntup
runuser -u adguard-profile-switcher -- python3 /opt/adguard-profile-switcher/dashboard.py check
runuser -u adguard-profile-switcher -- python3 /opt/adguard-profile-switcher/dashboard.py check-identity
```

Inspect logs locally; redact IP/MAC/device names before sharing. Do not use `-k`
to describe a TLS check as successful. A request from the container's excluded
server IP may return 403: test device APIs from an eligible LAN client instead.

## Consistent private backup

Back up the application, protected configuration, actual unit and a SQLite backup
snapshot before an update. A plain file copy of an actively written SQLite file
is not the consistent backup procedure. Example, as root:

```sh
python3 - <<'PY'
from pathlib import Path
from datetime import datetime, timezone
import os, shutil, sqlite3
os.umask(0o077)
b=Path('/root/profile-switcher-backup-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
b.mkdir(mode=0o700)
shutil.copytree('/opt/adguard-profile-switcher',b/'app')
shutil.copytree('/etc/adguard-profile-switcher',b/'config')
shutil.copy2('/etc/systemd/system/adguard-profile-switcher.service',b/'service.unit')
with sqlite3.connect('/var/lib/adguard-profile-switcher/state.sqlite') as src:
    with sqlite3.connect(b/'state.sqlite') as dst: src.backup(dst)
for p in Path('/var/lib/adguard-profile-switcher').glob('*.jsonl'):
    shutil.copy2(p,b/p.name)
print(b)
PY
```

This captures a consistent SQLite snapshot, not an atomic whole-network snapshot
with AdGuard/router state. For a larger migration, arrange a quiet maintenance
window and take a compatible backup of AdGuard binary/YAML/data and the LXC.
A backup only inside the LXC does not survive loss of that disk. Copy it only to
an owner-authorized private backup location; it contains secrets and browsing/
network metadata. No backup scheduling is automatically installed.

## Update the dashboard

For the reviewed **0.1.0 → 0.1.1** transition, prefer the [experimental console update/rollback guide](UPDATING.md). It does not auto-install from the web. Other versions/custom layouts still require the manual process below.

1. Read the new release notes and compatibility/known-issue list. No auto-updater
   runs code from release metadata.
2. Review your current temporary profiles and make the backup above.
3. Fetch and review a tagged source checkout separately; run the test suite there.
4. Stop **only** `adguard-profile-switcher`. This briefly pauses its timer worker,
   but does not stop AdGuard DNS/DHCP or erase the already-applied policies.
5. Copy reviewed application/static files to `/opt/adguard-profile-switcher` with
   root ownership and ordinary read permissions. Preserve the existing config,
   database, private journals and certificates. Use the same file list as the
   installer, adding any files explicitly required by the new release.
6. Update the service unit only if required; run `systemctl daemon-reload` after
   an actual unit edit. Restart the dashboard.
7. Verify status, current-device proof/profile, names, `/admin`, timers, transport,
   version and unknown-route rejection. Do not toggle household settings just
   to test an appearance-only change.

Do not rerun `install.sh` as an updater; it deliberately refuses existing installs.
Do not change AdGuard credentials or global DNS/DHCP as part of a UI update.
Debian/AdGuard upgrades need their own backed-up maintenance and migration plan.

## Roll back

Restore the relevant application/static files and, if changed, the previous unit,
then restart only the dashboard. Preserve newer configuration and SQLite state
unless a version-specific migration requires a separately reviewed procedure.
Never restore an old whole database just to fix an interface bug; doing so can
undo newer device settings, remembered grants, admin logouts and timer records.

Before downgrading to a build without temporary-profile workers, resolve all
active timers using the current build. Leaving temporary Off applied while
removing its restoration worker is unsafe. A root recovery reset also pauses
restores until the mandatory setup password is changed again.

## Recover the master password or setup code

The web admin page changes the **switcher's** master password; it does not change
AdGuard's own account password. For a forgotten switcher password/code:

1. Obtain authorized root console/SSH access to the container.
2. Back up app/config/state privately. Identify any active temporary profiles.
3. Stop the dashboard and reset only access state:

```sh
systemctl stop adguard-profile-switcher
python3 /opt/adguard-profile-switcher/manage.py reset-setup
systemctl start adguard-profile-switcher
```

4. Keep the newly printed one-time code private. Open `/setup` from an eligible
   LAN device and choose a new master password. All prior browser/admin/
   remembered grants are invalidated. AdGuard client policies, device names and
   timer rows are not deleted; restoration pauses until setup is completed.

Never delete SQLite, bypass identity verification, or expose the code as a URL
query/issue attachment. If setup was interrupted before configuration was
finished, inspect the local private files before retrying. The helpers refuse to
overwrite established configuration/state rather than guessing what is safe.

## Optional HTTPS

HTTP is supported on a trusted private LAN and does not require a certificate.
For encrypted password/session traffic, use native HTTPS; a reverse proxy is not
supported because it would replace the actual TCP peer used for device identity.

1. Obtain a valid certificate/full chain and matching private key for the exact
   browser hostname or IP. A public DNS-01 certificate can work without exposing
   an inbound HTTP listener; a private CA can work if clients trust it.
2. Keep copies in `/etc/adguard-profile-switcher/server.crt` and `server.key`,
   root-owned and group-readable only by `adguard-profile-switcher` (0640).
   The service must be able to traverse the parent directories. Do not make all
   of `/etc/letsencrypt` readable by the service.
3. During initial configuration choose HTTPS, certificate paths and an origin
   such as `https://dns.example.net:8443`. For an existing install, back up and
   edit only `allow_http` to false, origin, port and TLS paths consistently.
4. Restart the dashboard and verify a real trusted connection and matching
   hostname from a client. Existing HTTP browser cookies are intentionally not
   reused by HTTPS; browsers enroll again after verified identity.
5. Arrange renewal through your certificate provider's supported method. A
   privileged deploy hook can validate and copy the renewed full chain/key into
   these paths, preserve owner/mode and restart **only** this service. Test and
   monitor expiry; no provider-specific auto-renewal hook is silently installed.

Do not accept a hostname/certificate mismatch as a finished installation. A
certificate for your dashboard does not authenticate an unrelated blocked site.
If using a hostname, ensure it still resolves in Off: some AdGuard versions bypass
local rewrites in Off, so a rewrite alone is insufficient. Use an independent
appropriate DNS record or a stable IP URL with an IP SAN certificate trusted by
clients. DNS rebinding protection may reject public names returning private IPs;
review exact DNS behavior rather than globally disabling safeguards.

## Uninstall

Resolve active timers first, then stop/disable the dashboard service. Explicit
per-device AdGuard profiles remain in AdGuard; removing the web app does not
reset them or restore global inheritance. Review those clients intentionally in
AdGuard before removing the interface. Keep a private backup. Remove application
and unit files only after review; delete state/config/user only if you explicitly
want to discard credentials, history and sessions. Do not stop AdGuard or change
DHCP simply to uninstall the dashboard.
