#!/usr/bin/env python3
"""Root-only first install, read-only AdGuard preflight, no router/DHCP mutation."""
import getpass,grp,hashlib,json,os,secrets,sqlite3,subprocess
from contextlib import contextmanager
from pathlib import Path
from dashboard import API
from security import validate_config,initialize_security
CONFIG=Path('/etc/adguard-profile-switcher/config.json')
STATE=Path('/var/lib/adguard-profile-switcher')

def ask(prompt,default):
    value=input(prompt+' ['+default+']: ').strip()
    return value or default

def preflight(config):
    api=API(config)
    status=api.call('/status');dhcp=api.call('/dhcp/status');query=api.call('/querylog/config');filters=api.call('/filtering/status');dns=api.call('/dns_info')
    if not status.get('running'):raise ValueError('AdGuard must be running.')
    if not dhcp.get('enabled') or dhcp.get('interface_name')!=config['dhcp_interface']:
        raise ValueError('Enable AdGuard DHCP on the intended interface first, using a planned router handover. Nothing was changed.')
    if not query.get('enabled') or query.get('anonymize_client_ip'):
        raise ValueError('AdGuard query logs must be enabled and not IP-anonymized for DNS attribution. Nothing was changed.')
    if not dns.get('protection_enabled') or not filters.get('enabled') or not any(f.get('enabled') and f.get('rules_count',0)>0 for f in filters.get('filters') or []):
        raise ValueError('Enable AdGuard protection and a working blocklist before setup. Nothing was changed.')
    # Only server-returned version text, never credentials or raw API responses.
    return str(status.get('version','unknown'))

def main():
    if os.geteuid()!=0:raise SystemExit('Run inside the AdGuard container as root.')
    os.umask(0o077)
    if CONFIG.exists():raise SystemExit('Configuration already exists. Follow the maintenance guide; credentials were not overwritten.')
    print('AdGuard Home Profile Switcher v0.1.0 — initial local configuration')
    print('Requires AdGuard DHCP, direct device DNS, one IPv4 LAN, and query logging. No automatic DHCP migration.')
    listen=ask('Container static LAN IPv4 address','192.168.50.10')
    lan=ask('LAN CIDR','192.168.50.0/24');interface=ask('AdGuard DHCP interface','eth0')
    port=int(ask('Free dashboard port (1024–65535)','8080'))
    scheme=ask('Transport: http or https','http').lower()
    if scheme not in ('http','https'):raise SystemExit('Choose http or https.')
    if scheme=='http':print('HTTP is unencrypted. Only use a trusted private LAN; use HTTPS for shared/untrusted networks.')
    origin=ask('Exact browser origin (no trailing slash)',scheme+'://'+listen+':'+str(port))
    url=ask('AdGuard loopback admin URL','http://127.0.0.1:80')
    user=ask('AdGuard administrator username','admin');password=getpass.getpass('Existing AdGuard password (hidden): ')
    gateway=ask('Gateway IPv4 to exclude from device controls','192.168.50.1')
    others=input('Other infrastructure IPs to exclude (comma-separated, optional): ').strip()
    excluded=list(dict.fromkeys([listen,gateway]+[p.strip() for p in others.split(',') if p.strip()]))
    cert=key='not-used-in-http-mode'
    if scheme=='https':
        cert=ask('Full-chain certificate path','/etc/adguard-profile-switcher/server.crt')
        key=ask('Private key path','/etc/adguard-profile-switcher/server.key')
        from tls_support import load_context
        load_context(dict(tls_cert=cert,tls_key=key,origin=origin))
        print('Certificate/key loaded. Clients must trust the issuer and the certificate must match the chosen hostname.')
    config=dict(adguard_url=url,adguard_user=user,adguard_password=password,listen_ip=listen,port=port,origin=origin,
                lan_cidr=lan,dhcp_interface=interface,excluded_ips=excluded,writes_enabled=True,tls_cert=cert,tls_key=key,allow_http=scheme=='http')
    validate_config(config);version=preflight(config)
    # Check only that the chosen listener is available, without changing DNS/DHCP.
    import socket
    with socket.socket() as sock:sock.bind((listen,port))
    group=grp.getgrnam('adguard-profile-switcher').gr_gid
    import pwd
    uid=pwd.getpwnam('adguard-profile-switcher').pw_uid
    STATE.mkdir(parents=True,exist_ok=True,mode=0o700)
    @contextmanager
    def db():
        c=sqlite3.connect(STATE/'state.sqlite')
        try:
            with c:yield c
        finally:c.close()
    code=secrets.token_urlsafe(32)
    if not initialize_security(db,code):raise SystemExit('Existing security database requires recovery review; no config replaced.')
    os.chown(STATE/'state.sqlite',uid,group);(STATE/'state.sqlite').chmod(0o600)
    staged=CONFIG.with_name('config.json.new')
    with staged.open('x') as f:json.dump(config,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    os.chown(staged,0,group);staged.chmod(0o640);os.replace(staged,CONFIG)
    print('Read-only AdGuard preflight passed. Detected version:',version)
    print('Default master password: password (profile/name/history writes remain locked).')
    print('One-time setup code — keep private:',code)
    print('Finish guided setup at:',origin+'/setup')
    print('Start now with: systemctl enable --now adguard-profile-switcher')

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError) as e:raise SystemExit('Setup did not complete. Review local connectivity, input and protected files. '+str(e) if isinstance(e,ValueError) else 'Setup did not complete; review input, permissions and connectivity. No credentials printed.')
