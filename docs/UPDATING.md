# Experimental console updates and rollback

This tool is deliberately limited to **0.1.0 → 0.1.1**, and code rollback from
0.1.1 to the saved 0.1.0. Future versions need their own reviewed migration.
There is no web install button, scheduled updater, download-and-execute command,
package-manager hook or new privileged service. The ordinary dashboard cannot
invoke this tool. Run it only from an authorized root console inside the container.

## Before starting

1. Take an independent Proxmox/LXC backup and keep root console access.
2. Read the release notes and review the tagged source. A checksum alone is not
   proof that code is trustworthy. GitHub availability is not a security audit.
3. Check active temporary profiles. Updates briefly pause the dashboard/timer
   worker; AdGuard keeps its already-applied policies and DNS/DHCP service running.
   Expired timers resume after a successful start, or after the old worker recovers.
4. Confirm the installed dashboard works. Customized paths, service overrides,
   writable application code, symlinks, unexpected versions and changed service
   units require manual maintenance instead of bypassing checks.
5. Do not update Debian, AdGuard, DHCP, certificates or router settings in the same
   operation. This updater does not modify them.

## Update from 0.1.0

Use a **separate root-owned checkout under `/root`**. The tool refuses source under
writable locations such as `/tmp`, symlinks, group/world-writable source and files
owned by an unprivileged user. Do not run Git with `sudo` in somebody else's
writable checkout. Start a fresh root-owned checkout instead.

```sh
cd /root
git clone https://github.com/Asensado/AdGuard-Home-Profile-Switcher.git profile-switcher-0.1.1
cd profile-switcher-0.1.1
git checkout v0.1.1
```

Review the release and source, particularly `update.py`. If a checkout directory
already exists, inspect it; do not delete/overwrite it blindly. Run tests from the
checkout first if Python and test prerequisites are available:

```sh
python3 -m unittest discover -s tests
python3 tools/check_repository.py
```

**Dry run:**

```sh
python3 /root/profile-switcher-0.1.1/update.py --source /root/profile-switcher-0.1.1
```

This validates the source/version and service layout and prints the plan. It does
not stop the service, install files or make a backup. Space, backup, AdGuard/TLS
preflight and restart health checks run during apply. No changes start without
both `--apply` and an exact version confirmation:

```sh
python3 /root/profile-switcher-0.1.1/update.py \
  --source /root/profile-switcher-0.1.1 --apply --confirm-version 0.1.1
```

The tool:

- Holds a root-console update lock to reject concurrent updater operations.
- Copies an explicit runtime allowlist into a staging directory beside the app;
  compiles Python syntax without executing candidate code as root.
- Requires the existing unmodified systemd unit and a currently running dashboard.
- Checks disk space, stops **only the dashboard**, then saves private application,
  config, state and unit backups under `/var/backups/adguard-profile-switcher/ID`.
- Flushes backup/staged files to disk, checks SQLite integrity, and revokes browser,
  remembered and admin permissions. This revocation stays in effect on failure.
- Runs the candidate's read-only AdGuard checks **as the service user**, on a
  disposable copy of SQLite, before replacing application code. TLS configurations
  must pass the existing certificate/key checks too. No DNS/DHCP writes occur.
- Verifies staged hashes and renames code directories on the same filesystem.
- Starts the existing unprivileged service and checks its local version response.
  HTTPS checks use the configured certificate as trust and verify its hostname;
  certificate validation is not disabled.
- On a detected failure, attempts to restore old **code** and verify its listener.
  If that recovery fails too, prints an urgent message with the private transaction
  location. It never claims success merely because a start command returned.

The old 0.1.0 has no dedicated health route, so rollback uses the verified existing
unit, active status and a bounded HTTP/TLS response; a legitimate 403 for the
server's excluded IP is accepted. Neither check proves every UI or DNS feature
works. **Verify device-only switching, `/admin`, history and timers yourself after
updating.** All browser/admin permissions were revoked, so fresh enrollment/sign-in
is expected. Family enables SafeSearch the next time that profile is selected.

## Explicit code rollback

The updater prints the backup ID. Use that actual ID, not the placeholder below:

```sh
python3 /opt/adguard-profile-switcher/update.py --rollback BACKUP_ID
```

Review the dry-run plan, then:

```sh
python3 /opt/adguard-profile-switcher/update.py \
  --rollback BACKUP_ID --apply --confirm-version 0.1.0
```

The tool verifies the root-owned backup's code checksums and unchanged service
unit, makes another private backup, checks the candidate, and restores the saved
0.1.0 code. **It preserves the current database/configuration**, including device
profiles, names, timers, passwords and history. Browser/admin permissions are
revoked again. This release's extra appearance table is additive; 0.1.0 ignores
it. Rolling back code does not disable SafeSearch already applied in AdGuard.

Do not restore an old database to fix an interface bug. That can undo current
password changes, revocations, timers and device preferences. State restoration
requires a separate reviewed recovery plan.

## Failure or interrupted operation

No updater guarantees recovery from power loss, SIGKILL, disk/controller failure,
filesystem corruption or all application defects. Normal exceptions, Ctrl+C and
SIGTERM attempt recovery; abrupt termination can leave a transaction unfinished.
Backups and old/failed code are kept; no automatic deletion is performed.

1. Keep the console open. Do not rerun an apply operation until you inspect state.
2. Check `systemctl status adguard-profile-switcher --no-pager` and local service
   logs. Keep logs/backups private; they may contain network metadata.
3. Inspect the most recent private backup's `transaction.json`, `manifest.json`
   and optional `complete.json`. They identify old and staged code paths.
4. If an interruption occurred between the two directory renames and `/opt/adguard-profile-switcher`
   is absent, stop only the dashboard and have an administrator restore the exact
   root-owned previous code directory recorded in the transaction. Do not invent
   a path or execute text from an untrusted report. Preserve current `/etc` and
   `/var/lib` contents. Do not restart AdGuard to repair this dashboard.
5. If old code is unavailable or health remains bad, use the private code backup
   and [manual maintenance/rollback procedure](MAINTENANCE.md#roll-back). An
   independent LXC backup is the last recovery option and can roll back other data.

The automatic rollback is a **code rollback**, not a network snapshot. The tool
never restores router settings, global AdGuard policy or old device state.

## Limits and backup retention

Only standard installed paths, one service, native HTTP/TLS, and this known additive
schema transition are supported. Root source/backup ownership is required but
cannot defend against a compromised root account. Release tags are not signed by
this tool. Failed-disk resilience requires off-container backups. Root must monitor
free space and deliberately remove old private backups/previous/failed directories
after verifying a good independent backup; the service cannot read those backups.
