# Troubleshooting and error handling

Start with read-only checks in MAINTENANCE.md. Do not paste configuration,
passwords, setup codes, cookies, private keys, query logs or a full device
inventory into an issue. Give the version, sanitized error/code, timing, OS,
AdGuard version, direct-vs-forwarded DNS topology and what changed.

| Error/symptom | Likely cause | Safe next step |
|---|---|---|
| Installer says already installed | Existing app directory | Use the backed-up update procedure; do not delete state to rerun setup. |
| Missing Python/ip/OpenSSL | Dependencies missing in container | Install documented Debian packages inside the LXC, not the Proxmox host. |
| Invalid configuration / missing fields | Schema, wrong types, path/scheme/origin/port mismatch | Review protected config locally against configure.py/security.py. Do not paste credential values. |
| Listen IP must be host in LAN | Wildcard/nonlocal/wrong subnet or network/broadcast address | Use the actual static container IPv4 and matching RFC1918 CIDR. |
| Address already in use / binding failure | Port already used or IP absent | Inspect `ss -lntup`, `ip -br addr`; choose a free port and matching origin. Do not take over AdGuard's listener. |
| Permission denied loading config/key/state | Wrong owner/group/mode or inaccessible parent | Compare documented ownership; preserve private permissions, do not chmod everything 777. |
| AdGuard must be running / service unavailable | API port, service, auth, timeout or dependency failure | Confirm the actual loopback admin URL and service. A dashboard error need not mean DNS stopped. |
| Setup preflight says DHCP disabled/wrong interface | Router DHCP still used or wrong interface configured | Plan a proper single-server handover; the helper does not mutate DHCP. Never enable two responders. |
| Setup preflight says logs required | Query logging off, anonymized or ignored per client | Deliberately enable recent exact-client logs if acceptable; proof requires them. |
| Enable a working blocklist/protection first | Global filtering paused/disabled or no populated list | Inspect native AdGuard settings and subscriptions. Avoid adding a large unreviewed filter stack. |
| `identity_pending` | Neighbor entry not established yet | Reconnect Wi-Fi, retry after ordinary neighbor discovery; no setting was changed. |
| `network_identity_mismatch` | Neighbor MAC disagrees with authoritative DHCP MAC, bridge/NAT/proxy path | Confirm the real device and topology. This portable build does not trust relay MACs. Do not disable the check. |
| Needs current AdGuard DHCP lease | Expired/missing/conflicting lease or static IP outside AdGuard DHCP | Renew the device lease; inspect duplicates and whether the device uses this DHCP server. |
| Not eligible for device controls | Outside configured LAN, excluded infrastructure, IPv6-only, network/broadcast address | Use an eligible IPv4 client; server/gateway addresses are intentionally excluded. |
| `browser_expired` | Token missing/expired, private MAC changed, another device got old IP, master rotated | Automatic enrollment retries only after verifying the current identity; refresh/reconnect. It does not transfer old grants. |
| Too many browsers | 32 sessions already recorded for the MAC | Administrator can revoke that device's sessions via CLI after verifying identity; do not edit arbitrary rows. |
| `proof_pending` | Fresh random DNS question not yet visible in AdGuard query log | Wait for bounded proof polling, retry. Check direct DNS, query logging and cache/alternate resolver behavior. |
| DNS does not identify this device directly | Router DNS forwarding, alternate resolver, encrypted ClientID or another source | Use direct device DNS to AdGuard; review VPN/Secure DNS/Private Relay/IPv6 DNS and topology. |
| DNS check expired | Challenge older than 120 seconds or another action refreshed it | Start a fresh action; never replay an old captured request. |
| Duplicate/shared/overlapping client identifiers | Existing AdGuard clients could ambiguously match the device | Review native client identifiers. Do not merge unrelated MACs or auto-delete manual entries. |
| Encrypted-DNS identifier review | Mixed ClientID clients unsupported by conservative overlap guard | See limitations issue; do not relax proof or publish ClientIDs. |
| `master_required` | Wrong current/master password or remembered grant no longer valid | Use the installation master, not the AdGuard account password. Retry within rate limits. |
| Too many attempts | Persistent per-device/global rate limit reached | Wait for its window (password limits: 15 minutes). New IP/cookie should not bypass a MAC limit. Investigate repeated failures. |
| Default password change required | Installation still in initial state | Open `/setup`; use the console code and choose a new 12+ character password. |
| Setup code rejected | Wrong/lost/previous code or root recovery ran again | Check the private local console. Use local recovery if lost; no API exposes the code. |
| Passwords do not match / new password invalid | Mismatched pair, too short/long/default/reused | Choose a different 12–256-character passphrase. No password changed on validation failure. |
| `admin_required` | No separate admin grant, expired 15-minute session, rotation/logout | Authenticate in `/admin`. Remembered profile permission is not admin privilege. |
| Admin view disappears when changing tab | Privacy clear on backgrounding | Sign in/refresh admin again; protected DOM inventory is intentionally cleared. |
| Read-only mode | Operator disabled writes or initial password remains | Review deliberate write mode. Timer restoration also pauses while writes are disabled. |
| Invalid host/origin / forwarded headers | Wrong URL/bookmark/origin config, proxy, DNS rebinding or cross-site attempt | Use exact configured URL/port. Direct access is required; do not accept forwarded headers as identity. |
| Duplicate headers/JSON/invalid size/transfer encoding | Malformed or unsupported request | Normal app requests are bounded JSON. Do not bypass validation; report a reproducible sanitized client bug. |
| 404 for unknown path | Not a supported route/static file | Expected. Secret config/state/source paths are not served. |
| 503 generic request/dependency error | API timeout/schema mismatch/unexpected dependency failure | Inspect local logs and actual API version. The message intentionally avoids credential/response leakage. |
| Green Active but content still loads | Cache, established connection, alternate DNS, missing filter coverage, selected Standard/Off | Check exact domain reason/profile/DNS path. Green is verification, not universal content inspection. |
| Custom/default shown instead of Family | Existing global/client policy differs from defined profiles | Expected honest display. Configure defaults deliberately in native AdGuard if wanted. |
| Rename rejects duplicate/reserved/control characters | Validation protects unique safe display names | Use a unique 1–64-character name; no controls or `dnsdash-` reserved prefix. |
| DHCP hostname unchanged after rename | Display name and DHCP packet hostname are different | Expected: client/query-log display name changes, not the OS or DHCP reservation. |
| Update failed; previous settings restored | API write/readback did not verify, compensation succeeded | Inspect current profile before retrying. A failed HTTP response can follow a committed write. |
| Could not verify or restore / URGENT log | Compensation failed or concurrent manual change | Stop further retries, inspect exact MAC client and private before/after journal locally. Resolve only the intended target. |
| Temporary profile remains after deadline | Service/API unavailable, writes paused, initial recovery state | Restore worker retries every ~5 seconds; inspect private timer and dependencies. Do not drop the row to pretend it was restored. |
| Restore skipped external edits | Administrator changed/deleted client or protection | Intentional conflict protection; inspect current policy. Unrelated names/upstreams are preserved. |
| History appears empty | Different MAC/browser identity, initial history, cleared or retention elapsed | Only newly recorded own-device dashboard events appear, max 30 from 14 days. It is not AdGuard browsing history. |
| Clear does not erase DNS history | Separate data stores | Expected: only own dashboard activity clears. AdGuard logs/private journals remain governed separately. |
| HTTPS certificate warning | Wrong hostname/IP, expired/untrusted chain, clock, stale deployed key/cert | Fix trust/renewal/name correctly; never disable validation to call it secure. |
| HTTP warning banner | Plain LAN HTTP selected | Expected disclosure. Use HTTPS for encrypted credentials on shared/untrusted networks. |
| Hostname breaks after Off | DNS rewrite bypassed or external/rebinding behavior | Use an address independently resolvable in all profiles; a local rewrite alone can be insufficient. |
| GitHub update check unavailable | Offline, timeout, API rate limit, metadata format | Filtering and switching remain independent. Check releases manually; retry is cached five minutes. |
| Beta/RC listed | Repository prerelease flag/tag suffix | Channel label is intentional. No code is installed automatically. |
| Another instance will not start | Exclusive state lock held by existing process | Stop duplicate manual process; run one service per state directory. Do not delete a live lock's state. |
| AdGuard down but old Internet connections still work | Cached DNS/leases/connections | Diagnose service; there is no second resolver configured by this app. Do not blindly add a public DNS bypass. |

## Useful CLI session revocation

After verifying the intended device's MAC locally:

```sh
runuser -u adguard-profile-switcher -- python3 /opt/adguard-profile-switcher/dashboard.py revoke 02:aa:bb:cc:dd:01
```

The MAC above is synthetic: replace it with the verified target. This invalidates
that device's browser/admin/remembered authorizations, not its AdGuard profile.
It does not reset DHCP or another device's settings. Root access recovery is a
separate documented procedure.
