# Known limits and planned follow-up

These are deliberate support boundaries or unresolved upstream/platform work.
They are not hidden switches to disable security checks.

| Area | Current behavior | Follow-up |
|---|---|---|
| Routed VLANs / IPv6 / NAT / proxy | Same-L2 IPv4 direct-peer DHCP identity required | Design an authenticated device enrollment/agent model before broadening scope. |
| Repeater MAC substitution | Rejected | Correct network topology or independently design verified bridge support; no arbitrary MAC trust. |
| Mixed encrypted ClientIDs | Conservative client overlap guard can require admin review | Add real version-specific precedence tests before allowing mixed configurations. |
| Hostile-LAN MAC cloning | Consistency checks are not cryptographic device identity | Stronger authenticated enrollment/managed client or L2 network controls. |
| HTTP confidentiality | Supported but unencrypted | Use optional native HTTPS; an HTTP-only code change cannot create TLS confidentiality. |
| AdGuard admin API privilege | Protected full admin credential needed | Upstream-scoped API role or a reviewed local privileged adapter. |
| Multi-tool concurrent edits | App serializes itself, scoped readback/compensation | AdGuard transactional/CAS support; cannot promise atomicity across external admins. |
| Runtime version coverage | Real v1.0.0, Python test/CI matrix | Disposable real-binary tests across additional AdGuard/Debian/architecture combinations. |
| Arbitrary blocked HTTPS redirect | Not supported; manual reason page | Browser-native DNS error support or a separately approved extension. No CA interception silently installed. |
| Certificate issuance/renewal | Operator-managed | Provider-neutral, separately reviewed lifecycle integration; never ship someone else's key/provider account. |
| DHCP migration | Explicit prerequisite, not automated | A safe operator-reviewed network migration needs current leases/occupied addresses and one responder. |
| Redundancy/backups | No second DNS/DHCP or scheduled backup | Operator-designed recovery; don't add public fallback that silently bypasses filtering. |

Non-sensitive follow-up issues are published in the repository tracker. Security
exploit details and household-specific data belong in a private report, not the
public tracker. None of these limits are grounds to weaken identity checks or
claim universal network-wide enforcement.
