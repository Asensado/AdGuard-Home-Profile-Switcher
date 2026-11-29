# Security policy

## Deployment boundary

This is a small self-hosted LAN tool. Version 0.1.0 is a beta with documented
constraints, not an audited security appliance. Keep AdGuard, Debian, Python and
OpenSSL patched using reviewed, backed-up maintenance. Only the current release
is maintained; no older-release security backport commitment is made.

Use a single same-L2 private IPv4 LAN, AdGuard DHCP, direct per-device DNS and
native direct-peer access. No proxy, arbitrary relay-MAC trust or caller-supplied
target is supported. Do not expose it publicly. HTTP is available by request for
trusted LAN convenience but does **not** encrypt passwords/sessions; use HTTPS
when traffic interception is a concern. No CSP or SameSite option repairs HTTP
confidentiality. MAC evidence is not cryptographic identity against a sufficiently
capable LAN attacker. The backend holds an AdGuard admin API credential and is
therefore security-sensitive even though the web routes expose narrow operations.

## Reporting

Use GitHub **Security → Report a vulnerability** / a private security advisory
if that option is enabled. If it is unavailable, contact the maintainer through
the contact options on their GitHub profile to arrange a private channel. Do not
post a working exploit against a live household, passwords, setup codes, tokens,
configs, state databases, device lists, query logs or keys in a public issue.
Public issues are suitable for sanitized limitations and non-sensitive bugs.
There is no promised response SLA or automatic vulnerability-monitoring service.

Include release/commit, sanitized steps, expected/actual behavior, threat model,
impact and whether a fix is proposed. Test only systems you own or are authorized
to assess. This project never needs your real credentials in a bug report.

Read [the implementation review](docs/SECURITY-REVIEW.md) and
[known limitations](docs/LIMITATIONS.md). Test results are not proof that all
possible holes have been found. New security-relevant changes require regression
coverage and a fresh review.
