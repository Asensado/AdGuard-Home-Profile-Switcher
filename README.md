# AdGuard Home Profile Switcher

**Version 0.1.0 · Beta / initial public release · Self-hosted · AI-assisted**

A small, responsive, self-service dashboard for **Family**, **Standard** and **Off**
DNS protection on the device that opens it. Built for an existing AdGuard Home
installation in a Debian Proxmox LXC. No Docker, cloud account, application
framework, database server or runtime Python dependencies required.

**Made with ❤️ by Asensado using ChatGPT.** This is an independent community
project, not an official AdGuard product. AI assistance and passing tests are
not a substitute for reviewing code, keeping backups and testing your network.

> **Read before installing:** this version requires **AdGuard Home to be your
> DHCP server**, a single private IPv4 LAN, direct device DNS and a matching
> Linux neighbor/ARP identity. It deliberately fails closed if a router, NAT,
> VPN, proxy or repeater hides who a device is. The installer does **not** migrate
> DHCP, change your router, edit global AdGuard settings or install blocklists.

![Desktop dashboard with synthetic demo data](docs/screenshots/desktop.jpg)

## What it does

| Profile | Configured blocklists / ads | Malware and phishing | Adult content | SafeSearch |
|---|---|---|---|---|
| **Family** | On | On | On | Off |
| **Standard** | On | On | Off | Off |
| **Off** | Off | Off | Off | Off |

- Device-only profile changes, bound to a verified DHCP **MAC address**, not a
  fixed IP. Normal IP renewal keeps the preference; a new device receiving an
  old address does not inherit it.
- Master password for Standard/Off, with optional permission remembered for
  **this browser on this device** for 30 days. The browser never stores the password.
- A mandatory first-run password change: the initial password is `password`,
  but settings stay locked until you replace it with a 12–256-character password
  using the private one-time code from the installation console.
- Permanent profiles or temporary profiles for 15 minutes, 1 hour or 24 hours,
  with persisted restoration after a service restart.
- An AdGuard client display name, your own history/clear-history confirmation,
  dark/light mode and a domain-block explanation page.
- `/admin`: master-authenticated device/profile overview, password change,
  admin sign-out and an option to hide the project footer/author-message links.
- `/setup`: guided first-run setup explaining profiles, timers, device identity,
  naming, history and DNS requirements.
- Release/channel labels and GitHub update notices, with no automatic code execution.
- HTTP for a trusted LAN, or optional native HTTPS with your own certificate.

The project contains **no household-specific router integration, garage controls,
personal configuration, private domain, credentials, device inventory or home
recovery records**. Example IPs and synthetic test/demo devices are placeholders.

## Is my setup supported?

| Setup | Support in 0.1.0 |
|---|---|
| Debian 12/13 LXC, same container as native AdGuard, Python 3.11+ | Intended deployment; no dependency on a particular Proxmox node/CT ID |
| Different private IP/subnet/interface/available port | Configurable; RFC1918 IPv4 LANs supported |
| HTTP on a trusted private LAN | Supported; passwords/sessions are **not encrypted** in transit |
| HTTPS, matching trusted certificate | Supported without a reverse proxy |
| AdGuard supplies DHCP and clients query it directly | Required |
| DHCP static reservations already in AdGuard | Recognized; not created or required by the switcher |
| Router supplies DHCP; router forwards all DNS under its own IP | Not supported for safe automatic MAC targeting |
| Multiple routed VLANs, Docker/NAT, a separate dashboard host, reverse proxy | Not supported; do not disable identity guards to force it |
| IPv6-only / general dual-stack device identity | Not supported by this IPv4 identity implementation |
| Repeater replaces device MACs | Rejected rather than auto-trusted |
| Arbitrary browser/ad/HTTPS block-page interception | Not implemented; see [limitations](#limitations) |

The code is architecture-independent Python. A working native AdGuard binary and
ordinary `iproute2`/OpenSSL are required on the target architecture. Physical
Proxmox hardware, every Linux release and every AdGuard version have not been
individually tested. See [testing and compatibility](docs/TESTING.md) for the
actual checks and current gaps. This is a beta, not a universal compatibility claim.

## Before you start

1. Back up your AdGuard configuration/data and the LXC. Keep console access.
2. Confirm the container has a **static LAN IP** and your gateway is unchanged.
3. AdGuard must already be configured and running, with an enabled, populated
   blocklist and global protection enabled.
4. AdGuard DHCP must already be enabled on the intended interface. If moving
   from router DHCP, plan occupied-address exclusions and existing leases, turn
   off the old DHCP responder, then enable the new one. **Never run two competing
   DHCP servers.** This repository does not automate that network migration.
5. Client DNS must point directly to AdGuard. On a client, `nslookup example.com`
   should show your AdGuard address, and the AdGuard query log should show the
   individual client's IP, not only the router's IP.
6. Enable non-anonymized AdGuard query logs. Recent exact-client queries are
   needed for the DNS proof. Six-hour retention is a reasonable starting example,
   not automatically configured here. Do not disable logging for the test client.
7. Ensure the chosen dashboard port is free, and review your LXC/router firewall.
   Do not add a public port forward or expose this application to the Internet.

Changing global adult protection is **not** automatic. Devices with no explicit
client retain your existing AdGuard defaults until they select a profile. If you
want Family network-wide by default, deliberately enable the appropriate global
filtering/Safe Browsing/parental settings in AdGuard yourself. The switcher shows
inherited defaults instead of pretending they are Family. SafeSearch remains
separate and is OFF in all explicit switcher profiles.

## Install in the existing AdGuard container

Use the Proxmox console or your existing SSH connection **inside the AdGuard LXC**.
The container ID is yours; no example ID needs to match this project.

```sh
apt update
apt install --no-install-recommends python3 openssl iproute2 git ca-certificates

git clone https://github.com/Asensado/AdGuard-Home-Profile-Switcher.git
cd AdGuard-Home-Profile-Switcher
git checkout v0.1.0

# Review these files and the license before running anything as root.
less install.sh
sh install.sh
python3 /opt/adguard-profile-switcher/configure.py
```

The installer refuses to overwrite an existing installation. It creates a
non-login service account, installs source/static assets and a hardened systemd
unit, and **does not start the service**. The configuration helper asks privately
for your existing AdGuard admin password. Do not paste it into GitHub, issue
reports or a shell command.

It asks for your static IP, LAN CIDR, DHCP interface, free dashboard port,
transport, exact origin, loopback AdGuard API URL and infrastructure IPs to
exclude. These example values are deliberately generic:

```text
Container IP:       192.168.50.10
LAN:                192.168.50.0/24
Gateway:            192.168.50.1
DHCP interface:     eth0
Dashboard port:     8080
Browser origin:     http://192.168.50.10:8080
AdGuard API:        http://127.0.0.1:80
```

Replace them with **your** network. AdGuard's admin interface might use a different
port. If AdGuard already occupies 8080, choose another free unprivileged port,
such as 8081. No port below 1024 is required. The origin includes its port and has
no trailing slash. Exclude infrastructure addresses so servers/router cannot
accidentally use device self-service controls.

The helper performs **read-only** AdGuard/DHCP/logging/filter preflight checks,
checks whether the dashboard can bind, writes protected configuration and
prints a high-entropy **one-time setup code**. Keep that code private.

```sh
systemctl enable --now adguard-profile-switcher
systemctl status adguard-profile-switcher --no-pager
```

### First browser visit

On an eligible device on the same LAN, open the URL printed by setup. Example:

**`http://192.168.50.10:8080/setup`**

1. Enter the one-time console code and choose/repeat your new master password.
   The factory `password` cannot unlock normal settings. Without the private
   console code, another LAN visitor cannot claim first setup just by knowing it.
2. Read the three-profile and temporary-duration explanation.
3. Review device naming, history, clear-history and direct DNS requirements.
4. Open device controls and choose a profile. Use `/admin` to manage the
   installation's password/appearance and review other devices' selected profiles.

![Guided setup with synthetic demo data](docs/screenshots/setup.jpg)

Lost the setup code? Use the **local root recovery procedure** in
[maintenance](docs/MAINTENANCE.md#recover-the-master-password-or-setup-code).
Do not delete the state database or bypass the password/identity checks.

## Daily use

- **Profiles:** open the dashboard from the device you want to change. Select
  duration first, then Family/Standard/Off. Standard and Off ask for the master
  password unless this browser has an unexpired remembered grant.
- **Remember permission:** opt in at a successful password-protected change.
  The header's “Require password again” revokes that browser's remembered access.
  It does not turn authentication off installation-wide.
- **Device name:** expand “Device name and recent changes.” This changes the
  persistent AdGuard client display name, not DHCP reservations or the OS hostname.
- **Temporary profiles:** the server restores the original protection even with
  the browser closed/device offline. A later temporary choice keeps the original
  baseline; a permanent choice cancels the timer. External administrator protection
  changes are preserved rather than blindly overwritten at expiry.
- **History:** `/history` shows your device's recent dashboard changes. Clear
  requires a confirmation and affects only this device's activity. It does not
  clear AdGuard DNS logs or private before/after journals.
- **Admin:** open `/admin`, authenticate with the current master, and review
  persistent clients/current DHCP devices and profiles. Admin is a separate
  15-minute browser-and-device-bound grant; remembered profile access is not
  admin access. This version's overview is read-only; no arbitrary-device editing.
- **Password change:** in `/admin`, supply the current password and a new matching
  pair. Other browser sessions and all admin/remembered grants are revoked.
  AdGuard's own administrator password is not changed.
- **Footer:** `/admin` → Appearance can hide the footer/author-message links on
  all devices. Copyright/license notices still remain in the distributed source.
- **Why blocked:** `/blocked` checks a domain's current-device A/AAAA filtering
  reasons and list names. It does not visit the site, add exceptions or invent
  an ad/malware category when a mixed blocklist supplies only a list match.

<p align="center"><img src="docs/screenshots/mobile.jpg" width="280" alt="Phone-sized dashboard with synthetic data"></p>

![Admin page with synthetic devices](docs/screenshots/admin.jpg)

## HTTP, HTTPS and security

**HTTP is supported for convenience, but LAN does not mean encrypted or hostile-
client-proof.** A network observer can read HTTP passwords and session cookies;
a network attacker may interfere with traffic. Use HTTPS for a shared/untrusted
LAN or sensitive deployment. Never publish this dashboard using a port forward,
DMZ, public reverse proxy or tunnel. HTTP and HTTPS use distinct cookie names;
HTTPS cookies have Secure and the `__Host-` prefix.

For optional HTTPS, provide a certificate/full chain and key matching your chosen
hostname/IP and trusted by your clients; choose `https` during configuration.
See [HTTPS setup and renewal](docs/MAINTENANCE.md#optional-https). There is no
Cloudflare dependency, private domain assumption or bundled CA/private key.
Native TLS retains the real peer address. Reverse proxies are deliberately
unsupported, and forwarded identity headers are rejected rather than trusted.

Implemented safeguards include:

- Authoritative DHCP lease + interface-scoped neighbor MAC + fresh DNS-query
  attribution + MAC-bound browser session for device actions.
- No submitted target MAC/IP; overlapping/shared identifiers fail closed.
- Exact Host/Origin validation, SameSite/HttpOnly cookies, duplicate header/JSON
  rejection, bounded bodies/responses/timeouts and CSP/frame restrictions.
- Salted scrypt verifiers, persisted password attempt limits, separate admin
  grants, one-time initial setup code and forced default-password replacement.
- Readback and target-specific compensation on failed API updates; durable
  temporary-profile restoration; no automatic replay of writes after a timeout.
- Dedicated unprivileged systemd user, no Linux capabilities, private state,
  read-only application files and bounded threads/memory/file descriptors.
- Fixed GitHub release metadata endpoint with caching, bounded response size,
  no credentials and no automatic download/install/execution of updates.

**These safeguards do not make MAC addresses cryptographic identity, stop all
malware, enforce DNS use against determined bypasses, or eliminate every LAN
attack.** See [SECURITY.md](SECURITY.md), the [review](docs/SECURITY-REVIEW.md) and
[known limitations](docs/LIMITATIONS.md). Report a security problem privately
using GitHub's security advisory mechanism when available; do not post secrets.

## Privacy and update notices

The application stores hashed browser tokens, MAC-bound session metadata,
settings timers, its master verifier and device-scoped dashboard activity locally.
The AdGuard admin credential remains in a protected local file because the
backend must authenticate to AdGuard. Raw before/after journals and backups
have separate retention from the UI history. There are no analytics services.

When a page asks for version status, the server fetches this repository's public
GitHub release metadata, at most once an hour after success (five minutes after
failure). GitHub sees the server's public IP and standard request metadata;
**no device names, MACs, passwords or DNS history are included**. Browser requests
stay same-origin. An offline/rate-limited update check does not disable filtering.
Version/channel labels distinguish stable, beta, alpha and release candidates;
notices may include prereleases, and never install anything automatically.

## Limitations

- AdGuard DHCP/direct per-device DNS and one same-L2 IPv4 LAN are requirements,
  not optional convenience settings. Private/random MAC changes are new identities.
- Browser Secure DNS, VPNs, alternate IPv6 DNS or Private Relay can bypass the
  intended DNS path or prevent proof. The app cannot enforce gateway/firewall policy.
- DNS filtering cannot remove every pop-up, same-domain ad, tracker or YouTube/
  Prime/Twitch video ad. Existing DNS caches and connections delay changes.
- A local certificate cannot authenticate an unrelated blocked HTTPS website.
  Automatic warning-free blocked-site redirects are not implemented; use `/blocked`.
- Off disables optional per-client filtering; it cannot override upstream/network
  policy. Some AdGuard versions bypass DNS rewrites in Off. A hostname must remain
  resolvable in every profile; use a stable IP URL or independent DNS record.
- No automatic DHCP migration, blocklist changes, global policy changes, backups,
  TLS certificate issuance/renewal or auto-updates. Those are deliberate operator tasks.
- The backend needs an AdGuard administrator credential; AdGuard's API does not
  give this application a purpose-specific limited role. Protect the service/state.

Further details and follow-up items are tracked in
[GitHub Issues](https://github.com/Asensado/AdGuard-Home-Profile-Switcher/issues).

## Troubleshooting, backup and maintenance

Start with [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md), which maps setup,
identity, DNS proof, password, admin, timers, HTTP/TLS and dependency errors to
safe diagnostics. [docs/MAINTENANCE.md](docs/MAINTENANCE.md) covers consistent
SQLite backups, updates, rollback, credential recovery and optional HTTPS.

Do not rerun the installer over an existing installation. Do not stop AdGuard
for a dashboard UI change. Do not delete state or restore an old database over
newer device preferences as a quick fix.

## Development and testing

```sh
python3 -m unittest discover -s tests
node --test tests/test_frontend.cjs
```

The tests use synthetic clients/fake APIs and local HTTP/TLS listeners, not your
production server. Node is test tooling only. For the optional guarded real
AdGuard network-namespace test, read [docs/TESTING.md](docs/TESTING.md) first.
Never run a test DHCP responder on your household network.

To preview the actual UI with synthetic data only, from a checkout:

```sh
python3 tools/demo.py
# Open http://127.0.0.1:8099/
# For first-run layout: python3 tools/demo.py --port 8100 --initial
```

The demo deliberately substitutes fake identity/DNS/admin behavior and binds
loopback only; it is not a production configuration. Screenshots above use this
explicitly labeled demo, never a real household's devices. AdGuard remains a
separate service under its own license.

## License and author message

Licensed under **GNU GPL version 3 only (GPL-3.0-only)**. See [LICENSE](LICENSE).
You may use, modify and redistribute the software, including commercially, under
GPLv3's conditions. When distributing covered modified software, preserve the
license/notices and provide the corresponding source as the license requires.
There is no warranty; read the license for the complete terms.

Third-party font files retain their own SIL Open Font License; see
[THIRD_PARTY.md](THIRD_PARTY.md). AdGuard Home is a separate dependency under
its own license, not bundled here.

### A message for you

Hi there! At the time of writing, I'm still a first-year university student taking
Computing Science. This was just a curiosity project and I'm surprised this
worked great on a trial of ChatGPT Plus Work. I know vibe-coded stuff is ew, and
I do plan on actually not relying on AI to code my ideas. This was just a QoL to
a project I use daily, and I hope it's useful to you too. Thanks for taking the
time to read this. God bless!
