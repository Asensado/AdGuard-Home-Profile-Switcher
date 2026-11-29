# v0.1.0 implementation security review

Date: 29 November 2026. This review and implementation were AI-assisted by
ChatGPT; this is **not an independent third-party penetration test or audit**.

## Changes made for portable release

- Removed household router adapters, bridge authorizations, deployment credentials,
  private domain/config/state/history and source notes. No migration/repair bypass
  for an observed relay MAC is shipped.
- Preserved authoritative lease + neighbor MAC + exact-source DNS proof +
  MAC-bound browser cookie. Unknown/overlapping/shared clients fail closed.
- Factory `password` cannot change profiles, names, activity or timers. Initial
  password change also needs a high-entropy console-only code; only its digest
  persists. New passwords use 12–256 characters and salted scrypt.
- Added separate 15-minute admin privilege bound to the existing verified
  browser/device and master-verifier fingerprint. Remembered profile permission
  does not grant admin; password change revokes other sessions and all grants.
- Added typed admin-only footer preferences and read-only cross-device inventory.
  Inventory is absent from public device routes and cleared when admin backgrounds.
- HTTP support uses its own HttpOnly/SameSite cookie; native HTTPS uses a Secure
  `__Host-` cookie. The HTTP credential-interception limitation is explicitly
  disclosed rather than described as solved.
- Tightened configuration validation: private IPv4 binding, exact scheme/port/
  origin, valid interface, infrastructure exclusions and loopback-only AdGuard
  credentials. HTTP/wildcard/public/reverse-proxy ambiguity is not auto-trusted.
- Reject duplicate security headers and JSON keys, transfer encoding, arbitrary
  target fields, long paths and out-of-range/incomplete bodies. Enforce exact
  Host/Origin, cross-site API restrictions and no forwarded identity headers.
- Added CSP, frame denial, no-referrer, permissions policy, no-store API responses;
  self-hosted fonts; HTTPS HSTS without claiming encryption on HTTP.
- Bounded thread slots/socket/request/API timeouts and response sizes. TLS handshake
  moved into a bounded worker so a slow handshake does not block the accept loop.
- Kept API no-redirect/no-environment-proxy credential transport, target-specific
  readback/compensation and durable timer restoration. No automatic write retries.
- Added an exclusive process lock per state directory; unprivileged systemd unit
  with no Linux capabilities and private, non-public state/configuration paths.
- Release checking uses one fixed GitHub endpoint, bounded/cached metadata and
  validated tags/links, no auth token or device data, and never runs downloaded code.
- Installer is explicit, reviewed-source-based and refuses overwrite. It does not
  alter DNS/DHCP/router/global policy or initiate a silent service/upgrade rollout.

## Residual risks / not solved by the application

1. **Hostile LAN / HTTP:** plaintext credentials/sessions remain observable on
   HTTP. HTTPS and network isolation are operator responsibilities; a determined
   Layer-2 attacker can attack ARP/DHCP/MAC trust even with these consistency checks.
2. **AdGuard privilege:** API has no purpose-specific restricted role for this
   app; backend/config compromise may compromise broader AdGuard administration.
3. **Alternate DNS / IPv6 / VPNs:** not a gateway enforcement system. Per-device
   proof tests one current DNS path, not every app forever.
4. **External administrator races:** readback, locks and scoped compensation
   reduce conflicts, but AdGuard exposes no multi-resource transactional CAS API.
   A concurrent admin edit requires care; do not promise serializability across
   multiple independent admin tools.
5. **Availability:** no second DNS/DHCP server, public-facing DoS defense, guaranteed
   certificate renewal, automated backup or monitoring service. Dependency failures
   can delay restoration; logs surface retry/review requirements.
6. **Version/topology coverage:** real v1.0.0 and synthetic contracts are tested;
   all AdGuard releases/routed/proxy/ClientID combinations are not certified.
7. **Data retention:** UI history limits do not erase AdGuard query logs, private
   journals, old backup snapshots or filesystem remnants.

See the issue tracker and LIMITATIONS.md. Unsolvable protocol/topology boundaries
are documented, not bypassed. Do not publish a “100% secure” or “all Proxmox
setups supported” claim. The release gate requires tests and a privacy scan,
not a claim that no future vulnerability can exist.

## 0.1.1 additions

Bible verses are local text and independent admin-only typed appearance settings. Release/What’s New notices use text nodes and bounded GitHub metadata; metadata cannot run an installer. The console updater is root-only, refuses untrusted source paths, allows only a reviewed version pair and explicit runtime files, backs up privately while stopped, runs candidate preflight as the service user against disposable state, and attempts code rollback on failed checks. Authentication permissions are revoked; current policy/password/timer state is never replaced with an older snapshot. No additional web update route or privileged daemon was introduced. The local health endpoint reveals only version/status and is restricted to the configured server source IP. See [update limits](UPDATING.md).
