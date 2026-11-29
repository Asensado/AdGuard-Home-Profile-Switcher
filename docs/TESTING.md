# Testing and compatibility evidence

## What has actually been tested

At the final local release check, **146 Python tests and 21 frontend tests passed**.
The source/asset/privacy check and installer syntax check passed.

The Python regression suite covers fake AdGuard contracts, real
loopback HTTP/TLS, profile flags, ownership, DHCP renewal/address reuse, overlapping
clients, fresh DNS proof, hostile headers/JSON, default setup lock, admin isolation,
master change/revocation, footer persistence, temporary restoration and names.
The frontend suite exercises the real JavaScript in a synthetic DOM with API
fixtures. This is not a replacement for browser QA.

Real browser QA used the explicitly labeled loopback demo, including:

- desktop and 390×844 / 320×568 layouts, no page-wide horizontal overflow;
- Family and password-authenticated Standard switching, field clearing;
- display-name save and activity readback;
- separate admin, setup, history and author-message screens;
- history clear-confirmation cancellation preserving data;
- local fonts, light/dark and no browser console errors in reviewed screens.

A real **AdGuard Home v1.0.0** binary was tested inside an initially empty Linux
network namespace. A sterile temporary configuration, local DNS stub, new virtual
interfaces and synthetic MACs were used. It performed actual DHCP exchanges,
Standard/Off DNS answers selected by MAC, random challenge query logging, switcher
profile updates, naming, explanation and timer restore after App restart, plus
second-device cookie isolation. The installed production AdGuard config digest
and process ID stayed unchanged. No live interface was moved.

This is **not** a claim that every Proxmox release, CPU, AdGuard version, router,
private-MAC behavior or hostile LAN has been exhaustively tested. The v0.107 API
schema was consulted, but runtime compatibility with older/newer releases needs
additional real-binary matrix tests. The CI matrix runs Python 3.11/3.12/3.13
with no runtime Python packages. Debian 12 and 13 are the intended installation
family; an actual boot/install test on every combination is not claimed.

## Routine checks

From a reviewed source checkout, without production credentials:

```sh
python3 -m unittest discover -s tests
node --test tests/test_frontend.cjs
python3 tools/check_repository.py
sh -n install.sh
```

The tests use temporary files and loopback sockets. `openssl` is required for
TLS tests. Node is development tooling only. Run test tooling on a workstation
rather than adding it to a small production LXC unnecessarily.

## Optional real network-namespace integration

`tests/integration_namespace.py` is never discovered by `unittest`. Read it
first. It needs root, `iproute2`, PyYAML (integration tooling only), an AdGuard
binary and a compatible base configuration. Run only in a **new empty network
namespace**:

```sh
unshare --net python3 tests/integration_namespace.py \
  --binary /path/to/AdGuardHome \
  --base-config /path/to/compatible/AdGuardHome.yaml
```

The script refuses the initial namespace and requires only loopback to be present
before it creates anything. Do not weaken those guards or attach a LAN interface.
The temporary configuration removes users/credentials, existing clients, filter
subscriptions, DNS upstreams, rewrites, TLS keys and log paths, and replaces them
with synthetic test data. It does not publish the original configuration. The
binary is a separate dependency under its own license; it is not bundled.

A filter-add endpoint in v1.0.0 can return a plain-text receipt. The test verifies
filter readback after that receipt rather than replaying the write. Production
switcher endpoints remain strict JSON/known-empty/OK handling.

If your container/host denies network namespaces, do not run the DHCP test on the
real LAN. Use a disposable test VM/container with its virtual NIC disconnected
from the household bridge, or skip the integration test and record the limit.

## Release gate

- Correct version in `version.py`, `RELEASE.json`, README, page labels and notes.
- No failed required tests, no missing assets/links, source/privacy scan passed.
- No production configs/keys/state/logs/backups or personal device fixtures.
- Installer refuses existing installs, no automatic DHCP/global policy mutation.
- Review transport tradeoffs, rollback ownership, async readiness and unknown errors.
- Match `prerelease` flag to the channel; 0.1.x remains **beta**, not a claim
  of independent audit or universal hardware certification.
- Publish checksums/source and document unresolved limitations as issues. Never
  label an untested platform as verified to make the support table look broader.

## 0.1.1 update/rollback evidence

Disposable filesystem tests inject low disk, inactive service, backup failure, preflight failure, rename failure, corrupt SQLite and restart health failure. They verify old code recovery, private backup modes, permission revocation and preservation of current device/configuration state. Explicit code rollback is also tested. Source trust rejects symlinks and writable/non-root paths. These service operations are mocked: the updater has not been applied to a production installation or tested through power loss/SIGKILL. Its version scope is intentionally 0.1.0 ↔ 0.1.1. Frontend tests cover version warnings, unsafe release URLs, What’s New read state and independent verse/footer visibility. Browser QA exercised the actual local synthetic demo and appearance controls.
