# AdGuard Home Profile Switcher

**Version 0.1.1 · Beta · GPLv3**

Let people on your home network choose DNS protection **for their own device** through a simple local web page.

Made with ❤️ by Asensado using ChatGPT. This is an independent community project, not an official AdGuard product.

![Profile dashboard with synthetic demonstration data](docs/screenshots/desktop.jpg)

## What do the three buttons do?

| Profile | Ads and trackers¹ | Malware/phishing | Adult sites | SafeSearch² |
| --- | --- | --- | --- | --- |
| **Family** | Block | Block | Block | On |
| **Standard** | Block | Block | Allow | Off |
| **Off** | Allow | Allow | Allow | Off |

¹ Uses your existing AdGuard blocklists. DNS cannot block every ad, pop-up or streaming/video ad. ² Includes AdGuard's supported search engines and YouTube Restricted Mode. No filter catches everything.

Standard and Off need the master password. You can remember permission for 30 days in that browser. A device's profile follows its verified network identity through ordinary IP changes. Other devices keep their own settings.

You can also choose a temporary profile, name your device, view/clear your dashboard activity, use dark mode, and check why a domain was blocked.

## Will this work with my setup?

This beta supports a specific setup. Before installing, check **all** of these:

- AdGuard Home is already running natively in a **Debian 12 or 13 Proxmox container** with Python 3.11 or newer.
- **AdGuard Home supplies DHCP** (hands out device addresses). Your router's DHCP is off.
- Devices use AdGuard directly for DNS, and AdGuard's query log shows their individual IP addresses.
- The dashboard and devices share one private IPv4 network. The container has a fixed IP address.
- AdGuard protection, a working blocklist and non-anonymized query logging are enabled.

**Stop here if your router still supplies DHCP, or DNS requests all appear as your router.** This installer will not change DHCP, your router, Wi-Fi or global AdGuard settings. Moving DHCP requires a separate plan to avoid address conflicts. Do not turn off identity checks to force an unsupported setup.

Routed VLANs, reverse proxies, general IPv6 device tracking, Docker/NAT and repeaters that hide device identities are not supported yet. Read [compatibility and limitations](docs/LIMITATIONS.md) if unsure. This is a beta, not a guarantee for every Proxmox installation.

## Install

Use the **console inside your AdGuard container**, as root. Keep a backup of the container and AdGuard configuration first. These commands install the dashboard alongside AdGuard; they do not replace it.

### 1. Download and review

```sh
apt update
apt install --no-install-recommends python3 openssl iproute2 git ca-certificates
git clone https://github.com/Asensado/AdGuard-Home-Profile-Switcher.git
cd AdGuard-Home-Profile-Switcher
git checkout v0.1.1
```

Review `install.sh`, the source and [license](LICENSE) before running downloaded code as root.

### 2. Install and configure

```sh
sh install.sh
python3 /opt/adguard-profile-switcher/configure.py
```

The helper asks for:

- Your existing AdGuard administrator username/password. Enter them privately in the console.
- The container's fixed IP, network range, DHCP interface and addresses to exclude from self-service, such as your router and servers.
- A free dashboard port, such as **8080**, and its full web address.
- AdGuard's local API address. For example, `http://127.0.0.1:80`; use your actual admin port.
- HTTP or HTTPS. HTTP needs no certificate, but passwords are **unencrypted** on the network. Use only a trusted LAN. HTTPS setup is [documented separately](docs/MAINTENANCE.md#optional-https).

For example, a container at `192.168.50.10` might use `http://192.168.50.10:8080`. Replace that address with yours. The helper checks AdGuard without changing its settings, then prints a **private one-time setup code** and your dashboard URL.

### 3. Start the dashboard

```sh
systemctl enable --now adguard-profile-switcher
systemctl status adguard-profile-switcher --no-pager
```

### 4. Complete the web guide

Open the printed URL **from a device on your home network**. Enter the private setup code and choose your master password. The initial password is `password`, but all settings stay locked until you replace it with a password of at least 12 characters.

![First-run setup guide using demonstration data](docs/screenshots/setup.jpg)

The guide explains profiles, time limits, device names, history and DNS requirements. If verification fails, use the [troubleshooting guide](docs/TROUBLESHOOTING.md); reconnecting Wi-Fi may refresh an old lease. Do not publish passwords, setup codes, logs or your device inventory in issues.

## Everyday use

Open the dashboard **on the device you want to change**. Choose a time limit, then Family, Standard or Off. A green **Active** indicator means the application verified the configured policy and DNS attribution; orange means it is checking/applying, and red means review is needed. DNS caches and existing connections can delay visible effects.

- **Device name and recent changes:** name this AdGuard client and see recent changes. This does not rename the device's operating system or DHCP hostname.
- **History:** view or clear this device's dashboard activity. This does not erase AdGuard DNS query logs.
- **Admin:** add `/admin` to the dashboard address. Sign in to see device profiles, change the master password, and independently show/hide Bible verses and the project footer. Admin access expires after 15 minutes.
- **What’s New:** add `/whats-new`, or follow the navigation link. Main and admin pages also warn when a newer release is available. Checks can include beta releases, which are labeled.

<p align="center"><img src="docs/screenshots/mobile.jpg" width="280" alt="Mobile dashboard with demonstration data"></p>

![Admin overview using demonstration devices](docs/screenshots/admin.jpg)

Bible verses are bundled KJV text, selected locally each day. No verse or analytics service is contacted. The update check contacts GitHub for public release information; device names, passwords and DNS history are not sent.

**Upgrading from 0.1.0:** existing device policies are preserved. Select Family again to enable its new SafeSearch settings. An older Family policy without SafeSearch is accurately displayed as Custom until changed.

## Updates, backups and rollback

**Nothing updates automatically.** Website update notices cannot install code.

Version 0.1.1 includes an **experimental root-console update tool** for the reviewed **0.1.0 → 0.1.1** migration, plus code rollback to 0.1.0. It uses a separate local checkout, a dry run, private backups, candidate checks, restart checks and automatic code rollback on a detected failure. It never restarts AdGuard or restores an old database over newer device settings.

Follow [the step-by-step update and rollback guide](docs/UPDATING.md). Do not rerun the installer over an existing installation. Keep console access and an independent LXC backup: no updater can guarantee recovery from disk failure, power loss or every application bug.

## Security and help

Keep this dashboard **LAN-only**. Never forward its port or expose it through a public tunnel. HTTP remains unencrypted; optional HTTPS protects passwords in transit. Browser Secure DNS, VPNs and Private Relay may bypass your DNS path or prevent device verification. A changed private Wi-Fi MAC is a new identity.

The service runs without root privileges. It checks DHCP, neighboring-device identity and a fresh device-specific DNS query before sensitive actions. Passwords are hashed; browser/admin permissions are bounded and can be revoked. MAC identity cannot defeat every hostile device on a shared network. Read the [security review](docs/SECURITY-REVIEW.md) and [security policy](SECURITY.md).

- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Updates and rollback](docs/UPDATING.md)
- [Backups, HTTPS and password recovery](docs/MAINTENANCE.md)
- [Detailed reference](docs/REFERENCE.md)
- [Testing and compatibility evidence](docs/TESTING.md)
- [What’s New / changelog](CHANGELOG.md)
- [Known issues and feature requests](https://github.com/Asensado/AdGuard-Home-Profile-Switcher/issues)

For development: `python3 -m unittest discover -s tests` and `node --test tests/test_frontend.cjs`. Runtime uses Python's standard library; Node is only for tests.

## License and a message for you

Licensed under **GNU GPLv3 only**. Personal and commercial use, modification and redistribution are permitted under the [license's conditions](LICENSE). No warranty. Fonts have their own [third-party notices](THIRD_PARTY.md).

Hi there! At the time of writing, I'm still a first-year university student taking Computing Science. This was just a curiosity project and I'm surprised this worked great on a trial of ChatGPT Plus Work. I know vibe-coded stuff is ew, and I do plan on actually not relying on AI to code my ideas. This was just a QoL to a project I use daily, and I hope it's useful to you too. Thanks for taking the time to read this. God bless!
