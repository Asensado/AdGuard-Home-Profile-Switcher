#!/bin/sh
# Run from a reviewed checkout, inside the SAME Debian LXC as AdGuard Home.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run as root inside the AdGuard container.'; exit 1; }
cd "$(dirname "$0")"
python3 -c 'import sys; assert sys.version_info >= (3,11), "Python 3.11+ is required"'
command -v ip >/dev/null
command -v openssl >/dev/null
[ ! -e /opt/adguard-profile-switcher ] || { echo 'Already installed. Follow docs/MAINTENANCE.md; this installer will not overwrite it.'; exit 1; }
getent passwd adguard-profile-switcher >/dev/null || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin adguard-profile-switcher
install -d -o root -g root -m 755 /opt/adguard-profile-switcher /opt/adguard-profile-switcher/static
install -m 644 dashboard.py quality_of_life.py security.py version.py tls_support.py configure.py manage.py update.py RELEASE.json /opt/adguard-profile-switcher/
install -m 644 static/* /opt/adguard-profile-switcher/static/
install -d -o root -g adguard-profile-switcher -m 750 /etc/adguard-profile-switcher
install -d -o adguard-profile-switcher -g adguard-profile-switcher -m 700 /var/lib/adguard-profile-switcher
install -m 644 deploy/adguard-profile-switcher.service /etc/systemd/system/adguard-profile-switcher.service
systemctl daemon-reload
printf '\nInstalled but not started. No AdGuard or router settings changed.\nNext: python3 /opt/adguard-profile-switcher/configure.py\n'
