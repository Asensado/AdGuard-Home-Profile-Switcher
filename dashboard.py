#!/usr/bin/env python3
"""LAN-only DNS profile dashboard. Python 3.11+, no third-party packages."""
import argparse
import base64
import copy
from datetime import datetime, timezone
import re
from contextlib import contextmanager
import hashlib
import hmac
import http.cookies
import http.server
import ipaddress
import json
import logging
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import threading
import time
import urllib.request
import urllib.parse

PROFILES = {'family': (True, True, True), 'standard': (True, True, False), 'off': (False, False, False)}
ENGINES = ('bing', 'duckduckgo', 'ecosia', 'google', 'pixabay', 'yandex', 'youtube')
COOKIE = '__Host-profile-switcher'
HTTP_COOKIE = 'profile_switcher_dev'
MAC_RE = re.compile(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}')
IDENTITY_VERSION = 'dhcp-mac-v1'

class Denied(Exception):
    code = 'denied'
    retryable = False

class AdminRequired(Denied):
    code = 'admin_required'

class MasterRequired(Denied):
    code = 'master_required'

class IdentityPending(Denied):
    code = 'identity_pending'
    retryable = True

class NetworkMismatch(Denied):
    code = 'network_identity_mismatch'
    retryable = True


class BrowserExpired(Denied):
    code = 'browser_expired'
    retryable = True

class ProofPending(Denied):
    code = 'proof_pending'
    retryable = True


from security import password_hash, verify, validate_new_password, validate_config, initialize_security


def profile_data(client, profile):
    data = copy.deepcopy(client)
    filtering, browsing, family = PROFILES[profile]
    data.update(use_global_settings=False, filtering_enabled=filtering,
                safebrowsing_enabled=browsing, parental_enabled=family,
                safe_search=dict(enabled=family, **{k: family for k in ENGINES}),
                use_global_blocked_services=False, blocked_services=[])
    # Read-only response metadata is not part of the Client update schema.
    for key in ('whois_info', 'disallowed', 'disallowed_rule'):
        data.pop(key, None)
    return data


def current_profile(client):
    if client.get('use_global_settings', True):
        return 'custom'
    for profile in PROFILES:
        expected = profile_data(client, profile)
        keys = ('filtering_enabled', 'safebrowsing_enabled', 'parental_enabled',
                'use_global_blocked_services', 'blocked_services')
        if all(client.get(k) == expected[k] for k in keys):
            safe = client.get('safe_search', {})
            if safe.get('enabled') == expected['safe_search']['enabled'] and (not safe.get('enabled') or all(safe.get(k) is True for k in ENGINES)):
                return profile
    return 'custom'


class API:
    def __init__(self, config):
        url = urllib.parse.urlsplit(config['adguard_url'])
        if url.scheme not in ('http', 'https') or url.hostname not in ('127.0.0.1', 'localhost', '::1'):
            raise ValueError('AdGuard API must be on loopback')
        self.url = config['adguard_url'].rstrip('/') + '/control'
        self.auth = 'Basic ' + base64.b64encode((config['adguard_user'] + ':' + config['adguard_password']).encode()).decode()
        # Never forward Basic credentials on redirects.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def call(self, path, data=None, method=None):
        request = urllib.request.Request(self.url + path, data=None if data is None else json.dumps(data).encode(),
                                         headers={'Authorization': self.auth, 'Content-Type': 'application/json'}, method=method)
        with self.opener.open(request, timeout=8) as response:
            body = response.read(4_000_000)
        return json.loads(body) if body.strip() not in (b'', b'OK') else None

    def clients(self):
        clients = self.call('/clients')['clients']
        # AdGuard serializes an empty persistent-client collection as null.
        if clients is None:
            return []
        if not isinstance(clients, list):
            raise ValueError('Unexpected AdGuard clients response')
        return clients


class App:
    def __init__(self, config, state, api=None):
        self.config = config
        self.state = Path(state)
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.dbpath = self.state / 'state.sqlite'
        self.lock = threading.RLock()
        self.api = api or API(config)
        with self.db() as db:
            db.executescript('''
              CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, mac TEXT NOT NULL, expires REAL NOT NULL);
              CREATE TABLE IF NOT EXISTS remembered_master(token TEXT PRIMARY KEY, expires REAL NOT NULL, version TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS challenges(token TEXT PRIMARY KEY, name TEXT NOT NULL, created REAL NOT NULL);
              CREATE TABLE IF NOT EXISTS preferences(id INTEGER PRIMARY KEY CHECK(id=1), show_footer INTEGER NOT NULL);
              INSERT OR IGNORE INTO preferences VALUES (1,1);
              CREATE TABLE IF NOT EXISTS appearance(key TEXT PRIMARY KEY, value INTEGER NOT NULL);
              INSERT OR IGNORE INTO appearance VALUES ('show_verses',1);
              CREATE TABLE IF NOT EXISTS admin_sessions(token TEXT PRIMARY KEY, expires REAL NOT NULL, version TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS attempts(scope TEXT NOT NULL, ts REAL NOT NULL);
            ''')
        os.chmod(self.dbpath, 0o600)
        initialize_security(self.db, secrets.token_urlsafe(32))
        from quality_of_life import QoL
        self.qol=QoL(self)
        from version import ReleaseCache
        self.releases=ReleaseCache()

    @contextmanager
    def db(self):
        connection = sqlite3.connect(self.dbpath, timeout=10)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def master_hash(self):
        with self.db() as db:
            return db.execute('SELECT verifier FROM security WHERE id=1').fetchone()[0]

    def password_initial(self):
        with self.db() as db:
            return bool(db.execute('SELECT initial FROM security WHERE id=1').fetchone()[0])

    def require_configured(self):
        if self.password_initial():
            raise Denied('Change the default password using the local setup code before changing settings.')

    def change_password(self, ip, token, current_password, new_password, bootstrap_code=''):
        with self.lock:
            digest, mac = self.session_mac(ip, token)
            self.rate('password:global', 30)
            self.rate('password:' + mac, 5)
            self.attribution(ip, digest)
            if not self.config.get('writes_enabled'):
                raise Denied('Read-only mode: password was not changed.')
            with self.db() as db:
                row = db.execute('SELECT verifier,initial,bootstrap_digest FROM security WHERE id=1').fetchone()
                if not row[1]: self.require_admin(ip, token)
                if not verify(current_password, row[0]):
                    raise MasterRequired('Incorrect current password.')
                if row[1] and not hmac.compare_digest(hashlib.sha256(bootstrap_code.encode()).hexdigest(), row[2]):
                    raise Denied('Enter the one-time setup code printed in the server console.')
                try: validate_new_password(new_password)
                except ValueError as error: raise Denied(str(error)) from None
                if verify(new_password, row[0]):
                    raise Denied('Choose a different password.')
                new_hash = password_hash(new_password)
                # One atomic transaction: verifier change and all remembered grants invalidated.
                db.execute('UPDATE security SET verifier=?,initial=0,bootstrap_digest=?,generation=generation+1 WHERE id=1', (new_hash,''))
                db.execute('DELETE FROM remembered_master')
                db.execute('DELETE FROM admin_sessions')
                db.execute('DELETE FROM sessions WHERE token<>?', (digest,))
                db.execute('DELETE FROM challenges')
            self.qol.event(mac,'password_changed','Master password changed; other browser sessions and remembered access revoked.')

    def admin_login(self, ip, token, password):
        with self.lock:
            digest,mac = self.session_mac(ip,token)
            self.require_configured()
            self.rate('password:global',30)
            self.rate('password:'+mac,5)
            self.attribution(ip,digest)
            if not verify(password,self.master_hash()): raise MasterRequired('Incorrect master password.')
            version=hashlib.sha256(self.master_hash().encode()).hexdigest()
            with self.db() as db:
                db.execute('DELETE FROM admin_sessions WHERE expires<?',(time.time(),))
                db.execute('INSERT OR REPLACE INTO admin_sessions VALUES (?,?,?)',(digest,time.time()+900,version))

    def require_admin(self, ip, token):
        digest=self.device(ip,token)
        self.attribution(ip,digest)
        with self.db() as db: row=db.execute('SELECT expires,version FROM admin_sessions WHERE token=?',(digest,)).fetchone()
        version=hashlib.sha256(self.master_hash().encode()).hexdigest()
        if not row or row[0]<=time.time() or not hmac.compare_digest(row[1],version):
            raise AdminRequired('Sign in to admin with the master password. Admin sessions last 15 minutes.')
        return digest

    def admin_clients(self, ip, token):
        with self.lock:
            self.require_admin(ip,token)
            default=self.default_profile();clients=self.api.clients()
            result=[];known=set()
            for client in clients:
                identifiers=client.get('ids',[])
                known.update(str(v).lower() for v in identifiers if MAC_RE.fullmatch(str(v)))
                result.append(dict(name=str(client.get('name','Device'))[:64],identifiers=identifiers,
                    profile=default if client.get('use_global_settings',True) else current_profile(client),
                    inherited=bool(client.get('use_global_settings',True))))
            for lease in self.dhcp_status().get('leases') or []:
                mac=str(lease.get('mac','')).lower()
                try: active=datetime.fromisoformat(lease['expires'].replace('Z','+00:00')).timestamp()>time.time()
                except (ValueError,KeyError,TypeError): active=False
                if active and MAC_RE.fullmatch(mac) and mac not in known:
                    result.append(dict(name=str(lease.get('hostname') or 'Unnamed device')[:64],
                        identifiers=[mac],profile=default,inherited=True));known.add(mac)
            return sorted(result,key=lambda c:c['name'].casefold())

    def preferences(self):
        with self.db() as db:
            return {'show_footer': bool(db.execute('SELECT show_footer FROM preferences WHERE id=1').fetchone()[0]),
                    'show_verses': bool(db.execute("SELECT value FROM appearance WHERE key='show_verses'").fetchone()[0])}

    def set_preferences(self, ip, token, show_footer, show_verses=None):
        if type(show_footer) is not bool or (show_verses is not None and type(show_verses) is not bool): raise Denied('Appearance options must be boolean.')
        with self.lock:
            self.require_admin(ip,token)
            if not self.config.get('writes_enabled'): raise Denied('Read-only mode: preferences were not changed.')
            with self.db() as db:
                db.execute('UPDATE preferences SET show_footer=? WHERE id=1',(int(show_footer),))
                if show_verses is not None: db.execute("UPDATE appearance SET value=? WHERE key='show_verses'",(int(show_verses),))
            return self.preferences()

    def rate(self, scope, maximum=8, window=900):
        now = time.time()
        with self.db() as db:
            db.execute('DELETE FROM attempts WHERE ts < ?', (now - 3600,))
            count = db.execute('SELECT count(*) FROM attempts WHERE scope=? AND ts>?', (scope, now-window)).fetchone()[0]
            if count >= maximum:
                raise Denied('Too many attempts. Try again later.')
            db.execute('INSERT INTO attempts VALUES (?,?)', (scope, now))

    def address(self, ip):
        addr = ipaddress.ip_address(ip)
        net = ipaddress.ip_network(self.config['lan_cidr'])
        if addr.version != 4 or addr not in net or str(addr) in self.config['excluded_ips'] or addr in (net.network_address, net.broadcast_address):
            raise Denied('This address is not eligible for device controls.')
        return str(addr)

    def neighbor(self, ip, mac):
        interface = self.config.get('dhcp_interface', 'eth0')
        def entries():
            return json.loads(subprocess.check_output(
                ['/usr/sbin/ip', '-j', 'neigh', 'show', 'to', ip, 'dev', interface], timeout=3))
        valid = {'REACHABLE', 'STALE', 'DELAY', 'PROBE', 'PERMANENT'}
        for attempt in range(2):
            rows = [r for r in entries() if r.get('dst') == ip]
            if any(r.get('lladdr', '').lower() == mac.lower()
                   and set(r.get('state', [])) & valid for r in rows):
                return
            # A bridge/another host's MAC is not evidence of the lease owner.
            # Never auto-rebind a profile or trust an arbitrary relay to bypass this check.
            if any(r.get('lladdr') and set(r.get('state', [])) & valid for r in rows):
                logging.warning('Network identity mismatch; no profile changed')
                raise NetworkMismatch('Your network is reporting a different device identity. No settings changed. Reconnect Wi-Fi; if this continues, the network path needs administrator review.')
            if attempt == 0:
                # An empty UDP datagram triggers ordinary kernel neighbor discovery.
                # No raw sockets, privilege changes, ARP-table edits or DHCP changes.
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                        probe.sendto(b'', (ip, 9))
                except OSError:
                    pass
                time.sleep(0.2)
        raise IdentityPending('Rechecking this device after a network change…')



    def dhcp_status(self):
        status = self.api.call('/dhcp/status')
        if status.get('enabled') is not True or status.get('interface_name') != self.config.get('dhcp_interface', 'eth0'):
            raise Denied('Automatic device tracking is waiting for AdGuard DHCP. No device settings have changed.')
        return status

    def lease_identity(self, ip):
        """Resolve transport peer through the authoritative, current DHCP lease."""
        ip = self.address(ip)
        status = self.dhcp_status()
        matches = []
        for lease in status.get('leases') or []:
            if lease.get('ip') != ip:
                continue
            try:
                value = lease['expires']
                if not isinstance(value, str):
                    raise ValueError('Invalid lease expiry')
                expires = datetime.fromisoformat(value.replace('Z', '+00:00'))
                if expires.tzinfo is None or expires.timestamp() <= time.time():
                    continue
            except (ValueError, TypeError, KeyError):
                raise Denied('The DHCP lease could not be verified.')
            matches.append(lease)
        # Existing static leases are supported, but never created or required.
        matches += [lease for lease in (status.get('static_leases') or []) if lease.get('ip') == ip]
        macs = {str(lease.get('mac', '')).lower() for lease in matches}
        if len(macs) != 1:
            raise Denied('This device needs a current AdGuard DHCP lease. Reconnect it to AdGuard DHCP.')
        mac = macs.pop()
        if not MAC_RE.fullmatch(mac) or int(mac[:2], 16) & 1 or mac == '00:00:00:00:00:00':
            raise Denied('The DHCP device identity is invalid.')
        return mac

    def identity(self, ip):
        mac = self.lease_identity(ip)
        self.neighbor(ip, mac)
        return mac

    def session(self, ip, existing=''):
        """Automatic browser enrollment, bound to a MAC rather than a leased IP."""
        mac = self.identity(ip)
        if existing:
            try:
                self.device(ip, existing)
                return existing
            except Denied:
                pass
        self.rate('session:global',200)
        self.rate('session:' + mac, 20)
        token = secrets.token_urlsafe(32)
        with self.db() as db:
            db.execute('DELETE FROM sessions WHERE expires < ?', (time.time(),))
            db.execute('DELETE FROM remembered_master WHERE expires < ? OR token NOT IN (SELECT token FROM sessions)',(time.time(),))
            # Bound storage without revoking other active browsers silently.
            if db.execute('SELECT count(*) FROM sessions WHERE mac=?', (mac,)).fetchone()[0] >= 32:
                raise Denied('Too many browsers are registered for this device. Contact the administrator.')
            db.execute('INSERT INTO sessions VALUES (?,?,?)',
                       (hashlib.sha256(token.encode()).hexdigest(), mac, time.time()+86400*90))
        return token

    def device(self, ip, token):
        self.address(ip)
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self.db() as db:
            row = db.execute('SELECT mac,expires FROM sessions WHERE token=?', (digest,)).fetchone()
        if not row or time.time() > row[1]:
            raise BrowserExpired('Refreshing this browser authorization…')
        if not hmac.compare_digest(self.identity(ip), row[0]):
            raise BrowserExpired('This connection belongs to a new device identity. Refreshing its own session…')
        return digest

    def revoke(self, mac):
        if not MAC_RE.fullmatch(mac):
            raise ValueError('Invalid MAC address')
        with self.db() as db:
            db.execute('DELETE FROM remembered_master WHERE token IN (SELECT token FROM sessions WHERE mac=?)',(mac.lower(),))
            db.execute('DELETE FROM admin_sessions WHERE token IN (SELECT token FROM sessions WHERE mac=?)',(mac.lower(),))
            db.execute('DELETE FROM sessions WHERE mac=?', (mac.lower(),))

    def client_for_mac(self, mac, ip=None):
        clients = self.api.clients()
        exact = [c for c in clients if [i.lower() for i in c.get('ids', [])] == [mac]]
        if len(exact) > 1:
            raise Denied('Duplicate device clients require administrator review.')
        selected = exact[0] if exact else None
        for client in clients:
            if client is selected:
                continue
            for identifier in client.get('ids', []):
                if MAC_RE.fullmatch(identifier):
                    if identifier.lower() == mac:
                        raise Denied('A shared client includes this device. Ask the administrator to separate it.')
                    continue
                try:
                    network = ipaddress.ip_network(identifier, strict=False)
                except ValueError:
                    raise Denied('An encrypted-DNS client identifier requires administrator review.')
                if ip and ipaddress.ip_address(ip) in network:
                    raise Denied('An existing IP-based client overlaps this device. Ask the administrator to remove that overlap.')
        if selected and 'safe_search' not in selected:
            raise Denied('This AdGuard version lacks the expected per-client SafeSearch API.')
        return selected

    def client(self, ip):
        return self.client_for_mac(self.identity(ip), ip)


    def session_mac(self,ip,token):
        digest=self.device(ip,token)
        with self.db() as db:mac=db.execute('SELECT mac FROM sessions WHERE token=?',(digest,)).fetchone()[0]
        return digest,mac

    def history(self,ip,token):
        _,mac=self.session_mac(ip,token)
        return self.qol.history(mac)

    def clear_history(self,ip,token):
        with self.lock:
            self.require_configured()
            digest,mac=self.session_mac(ip,token)
            self.rate('clear-history:'+mac,3,60)
            self.attribution(ip,digest)
            if not self.config.get('writes_enabled'):raise Denied('Read-only mode: activity was not cleared.')
            with self.db() as db:db.execute('DELETE FROM activity WHERE mac=?',(mac,))

    def check_site(self,ip,token,value):
        from quality_of_life import domain_name
        try:name=domain_name(value)
        except ValueError as error:raise Denied(str(error)) from None
        with self.lock:
            digest,mac=self.session_mac(ip,token)
            self.rate('site-check:'+mac,10,60)
            self.attribution(ip,digest)
            self.device(ip,token)
            return self.qol.explain(ip,name)

    def restore_profile(self,ip,token):
        with self.lock:
            self.require_configured()
            digest,mac=self.session_mac(ip,token)
            self.rate('restore:'+mac,10,60)
            self.attribution(ip,digest)
            if not self.config.get('writes_enabled'):raise Denied('Read-only mode: profile was not restored.')
            with self.db() as db:db.execute('UPDATE temporary_profiles SET expires=? WHERE mac=?',(time.time(),mac))
            if not self.qol.restore(mac,automatic=False):raise Denied('Profile restoration is waiting for writes to be enabled.')

    def master_remembered(self,digest):
        version=hashlib.sha256(self.master_hash().encode()).hexdigest()
        with self.db() as db:
            row=db.execute('SELECT expires,version FROM remembered_master WHERE token=?',(digest,)).fetchone()
        return bool(row and row[0]>time.time() and hmac.compare_digest(row[1],version))

    def forget_master(self,ip,token):
        with self.lock:
            digest=self.device(ip,token)
            with self.db() as db:db.execute('DELETE FROM remembered_master WHERE token=?',(digest,))

    def dns_status(self,ip,token):
        with self.lock:
            digest,mac=self.session_mac(ip,token)
            self.attribution(ip,digest)
            self.preflight()
            client=self.client_for_mac(mac,ip)
            inherited=client is None or client.get('use_global_settings',True)
            profile=self.default_profile() if inherited else current_profile(client)
            return dict(state='active',profile=profile)




    def display_name(self, mac, client):
        if client and not client['name'].startswith('dnsdash-'):
            return client['name']
        leases=self.dhcp_status()
        for lease in (leases.get('leases') or [])+(leases.get('static_leases') or []):
            if str(lease.get('mac','')).lower()==mac and lease.get('hostname'):
                return lease['hostname']
        return 'This device'

    def rename(self, ip, token, name):
        if not isinstance(name,str):
            raise Denied('Enter a device name.')
        name=name.strip()
        if not 1<=len(name)<=64 or any(ord(c)<32 or ord(c)==127 for c in name) or name.startswith('dnsdash-'):
            raise Denied('Use a name of 1–64 characters without control characters or the reserved dnsdash- prefix.')
        with self.lock:
            self.require_configured()
            digest=self.device(ip,token)
            with self.db() as db:mac=db.execute('SELECT mac FROM sessions WHERE token=?',(digest,)).fetchone()[0]
            self.rate('rename:'+mac,10,60)
            old=self.client_for_mac(mac,ip)
            self.attribution(ip,digest)
            if not self.config.get('writes_enabled',False):
                raise Denied('Read-only mode: this device was not renamed.')
            for other in self.api.clients():
                if other.get('name','').casefold()==name.casefold() and (not old or other['name']!=old['name']):
                    raise Denied('That name is already used by another device. Choose a different name.')
            if old and old['name']==name:return name
            new=copy.deepcopy(old) if old else dict(ids=[mac],use_global_settings=True,safe_search=dict(enabled=False,**{engine:False for engine in ENGINES}))
            new['name']=name
            with open(self.state/'changes.jsonl','a') as journal:
                journal.write(json.dumps(dict(time=time.time(),action='rename',ip=ip,mac=mac,before=old,after=new))+'\n')
                journal.flush();os.fsync(journal.fileno())
            self.device(ip,token)
            try:
                if old:self.api.call('/clients/update',dict(name=old['name'],data=new))
                else:self.api.call('/clients/add',new)
                actual=self.client_for_mac(mac)
                if not actual or actual['name']!=name or actual.get('ids')!=[mac]:raise RuntimeError('Name read-back mismatch')
                if old and any(actual.get(k)!=v for k,v in old.items() if k!='name'):raise RuntimeError('Rename changed other settings')
                if not old and actual.get('use_global_settings') is not True:raise RuntimeError('New name changed inherited protection')
            except Exception:
                try:
                    current=self.client_for_mac(mac)
                    if old:
                        if not current:raise RuntimeError('Cannot locate original MAC for rollback')
                        self.api.call('/clients/update',dict(name=current['name'],data=old))
                        if self.client_for_mac(mac)!=old:raise RuntimeError('Rename rollback read-back mismatch')
                    elif current:
                        if current['name']!=name:raise RuntimeError('Concurrent name edit; review required')
                        self.api.call('/clients/delete',dict(name=name))
                        if self.client_for_mac(mac) is not None:raise RuntimeError('New named client removal failed')
                except Exception:
                    logging.error('URGENT: name rollback needs administrator review for MAC %s',mac)
                    raise Denied('Rename could not be verified or restored. Contact the administrator.')
                raise Denied('Rename failed; the previous device settings were restored.')
            with self.db() as db:db.execute('DELETE FROM challenges WHERE token=?',(digest,))
            self.qol.event(mac,'renamed','Device display name changed.')
            logging.info('Device display name changed')
            return name

    def preflight(self):
        status = self.api.call('/status')
        dns = self.api.call('/dns_info')
        filters = self.api.call('/filtering/status')
        querylog = self.api.call('/querylog/config')
        if not status.get('running') or not dns.get('protection_enabled') or dns.get('protection_disabled_until'):
            raise Denied('AdGuard global protection must be running and unpaused.')
        if not filters.get('enabled') or not any(f.get('enabled') and f.get('rules_count', 0) > 0 for f in filters.get('filters', [])):
            raise Denied('Enable and verify an ad blocklist in AdGuard first.')
        if not querylog.get('enabled') or querylog.get('anonymize_client_ip'):
            raise Denied('Attribution checks require enabled, non-anonymized AdGuard query logs.')
        return status

    def default_profile(self):
        dns = self.api.call('/dns_info')
        if not dns.get('protection_enabled') or dns.get('protection_disabled_until'):
            return 'off'
        filtering = self.api.call('/filtering/status')
        browsing = self.api.call('/safebrowsing/status')
        parental = self.api.call('/parental/status')
        search = self.api.call('/safesearch/status')
        has_list = any(f.get('enabled') and f.get('rules_count', 0) > 0 for f in (filtering.get('filters') or []))
        settings = dict(use_global_settings=False,
                        filtering_enabled=bool(filtering.get('enabled') and has_list),
                        safebrowsing_enabled=bool(browsing.get('enabled')),
                        parental_enabled=bool(parental.get('enabled')), safe_search=search,
                        use_global_blocked_services=False, blocked_services=[])
        return current_profile(settings)

    def challenge(self, digest):
        name = 'dnscheck-' + secrets.token_hex(12) + '.example.com'
        with self.db() as db:
            db.execute('DELETE FROM challenges WHERE created < ?', (time.time()-120,))
            db.execute('INSERT OR REPLACE INTO challenges VALUES (?,?,?)', (digest, name, time.time()))
        return name

    def attribution(self, ip, digest):
        with self.db() as db:
            row = db.execute('SELECT name,created FROM challenges WHERE token=?', (digest,)).fetchone()
        if not row or time.time()-row[1] > 120:
            raise Denied('DNS identity check expired. Reload and try again.')
        log = self.api.call('/querylog?' + urllib.parse.urlencode({'search': row[0], 'limit': 50}))
        found = [r for r in (log.get('data') or []) if r.get('question', {}).get('name', '').rstrip('.') == row[0]]
        if not found:
            raise ProofPending('Waiting for this device’s DNS check…')
        if any(r.get('client') != ip or r.get('client_id') for r in found):
            raise Denied('DNS does not identify this device directly. Disable browser Secure DNS or ask the administrator to check router DNS forwarding.')

    def change(self, ip, token, profile, password, remember=False, duration=0):
        if profile not in PROFILES or type(remember) is not bool or type(duration) is not int or duration not in (0,900,3600,86400):
            raise Denied('Invalid profile request.')
        with self.lock:
            self.qol.expire_due()
            digest = self.device(ip, token)
            with self.db() as db:
                mac = db.execute('SELECT mac FROM sessions WHERE token=?', (digest,)).fetchone()[0]
            self.require_configured()
            self.rate('change:' + mac, 30, 60)
            # Remembered access is scoped to this browser token and verified device.
            if remember or (profile != 'family' and not self.master_remembered(digest)):
                self.rate('password:global', 30)
                self.rate('password:' + mac, 5)
                if not verify(password, self.master_hash()):
                    raise MasterRequired('Incorrect master password. Enter it again to change this profile.')
            self.preflight()
            old = self.client_for_mac(mac, ip)
            self.attribution(ip, digest)
            if not self.config.get('writes_enabled', False):
                raise Denied('Read-only trial: checks passed; production writes are not enabled.')
            base = old or dict(name='dnsdash-' + mac.replace(':', '') + '-' + secrets.token_hex(4),
                               ids=[mac], tags=[], upstreams=[], ignore_querylog=False,
                               ignore_statistics=False, upstreams_cache_enabled=False, upstreams_cache_size=0)
            new = profile_data(base, profile)
            with open(self.state / 'changes.jsonl', 'a') as journal:
                journal.write(json.dumps({'time': time.time(), 'ip': ip, 'mac': mac, 'before': old, 'after': new})+'\n')
                journal.flush()
                os.fsync(journal.fileno())
            # Re-check the lease immediately before mutation. The target remains the
            # original MAC even if this IPv4 address is later assigned to someone else.
            self.device(ip, token)
            previous_timer=self.qol.prepare(mac,old,new,duration)
            try:
                if old is None:
                    self.api.call('/clients/add', new)
                else:
                    self.api.call('/clients/update', {'name': old['name'], 'data': new})
                actual = self.client_for_mac(mac)
                if not actual or actual.get('name') != new['name'] or current_profile(actual) != profile:
                    raise RuntimeError('Read-back mismatch')
            except Exception:
                # A timeout may have committed the write. Restore only the fixed MAC target.
                try:
                    if old is not None:
                        self.api.call('/clients/update', {'name': old['name'], 'data': old})
                        restored = self.client_for_mac(mac)
                        if not restored or any(restored.get(k) != v for k, v in old.items()):
                            raise RuntimeError('Restore mismatch')
                    else:
                        created = next((c for c in self.api.clients() if c.get('name') == new['name']), None)
                        if created:
                            if created.get('ids') != [mac]:
                                raise RuntimeError('Unexpected identifiers during rollback')
                            self.api.call('/clients/delete', {'name': new['name']})
                        if self.client_for_mac(mac) is not None:
                            raise RuntimeError('New client removal could not be verified')
                except Exception:
                    logging.error('URGENT: rollback requires administrator review for MAC %s', mac)
                    raise Denied('Update could not be verified or restored. Contact the administrator immediately.')
                self.qol.undo_prepare(mac,previous_timer)
                raise Denied('Update failed; previous device settings were restored.')
            with self.db() as db:
                db.execute('DELETE FROM challenges WHERE token=?', (digest,))
                if not duration:db.execute('DELETE FROM temporary_profiles WHERE mac=?',(mac,))
                if remember:
                    version=hashlib.sha256(self.master_hash().encode()).hexdigest()
                    db.execute('INSERT OR REPLACE INTO remembered_master VALUES (?,?,?)',(digest,time.time()+86400*30,version))
            duration_text={0:'until changed again',900:'for 15 minutes',3600:'for 1 hour',86400:'for 24 hours'}[duration]
            self.qol.event(mac,'profile_changed','Protection changed to '+profile.title()+' '+duration_text+'.')
            logging.info('Device profile changed: %s', profile)
            return profile


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'DNSDashboard'
    sys_version = ''
    def log_message(self, *args):
        pass  # No request bodies, cookies, query strings, or pairing codes in logs.

    def reply(self, status, body, content='application/json', extra=None):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        if urllib.parse.urlsplit(self.server.app.config.get('origin','')).scheme=='https':
            self.send_header('Strict-Transport-Security','max-age=86400')
        self.close_connection = True
        for k,v in {'Content-Type': content, 'Content-Length': str(len(body)), 'Cache-Control': 'no-store',
                    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
                    'Referrer-Policy': 'no-referrer', 'Connection': 'close', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
                    'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src https://*.example.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'", **(extra or {})}.items():
            self.send_header(k,v)
        self.end_headers()
        self.wfile.write(body)

    def cookie_name(self):
        return HTTP_COOKIE if urllib.parse.urlsplit(self.server.app.config['origin']).scheme == 'http' else COOKIE

    def token(self):
        if len(self.headers.get_all('Cookie', [])) > 1:
            raise Denied('Duplicate cookie headers.')
        cookies = http.cookies.SimpleCookie(self.headers.get('Cookie', ''))
        name = self.cookie_name()
        return cookies[name].value if name in cookies else ''

    def guard(self, post=False):
        if any(len(self.headers.get_all(h, [])) > 1 for h in ('Host', 'Origin', 'Content-Length', 'Content-Type')):
            raise Denied('Duplicate security headers.')
        if len(self.path) > 512:
            raise Denied('Request path is too long.')
        if self.headers.get('Host') != urllib.parse.urlsplit(self.server.app.config['origin']).netloc:
            raise Denied('Invalid host.')
        if any(self.headers.get(h) for h in ('Forwarded', 'X-Forwarded-For', 'X-Real-IP')):
            raise Denied('Proxy access is not supported.')
        navigation = not post and self.command == 'GET' and self.path in ('/', '/blocked', '/admin', '/setup', '/history', '/about', '/whats-new') and self.headers.get('Sec-Fetch-Mode') == 'navigate' and self.headers.get('Sec-Fetch-Dest') == 'document'
        if self.headers.get('Sec-Fetch-Site') not in (None, 'none', 'same-origin') and not navigation:
            raise Denied('Cross-site access is not allowed.')
        self.server.app.address(self.client_address[0])
        if post and (self.headers.get('Origin') != self.server.app.config['origin'] or self.headers.get('Content-Type') != 'application/json'):
            raise Denied('Invalid request origin or content type.')

    def do_GET(self):
        try:
            if self.path == '/api/health' and self.client_address[0] == self.server.app.config.get('listen_ip'):
                if len(self.headers.get_all('Host',[])) != 1 or self.headers.get('Host') != urllib.parse.urlsplit(self.server.app.config['origin']).netloc:
                    raise Denied('Invalid host.')
                from version import VERSION
                self.reply(200,{'version':VERSION,'status':'running'})
                return
            self.guard()
            files = {'/whats-new': ('whats-new.html', 'text/html; charset=utf-8'), '/admin': ('admin.html', 'text/html; charset=utf-8'), '/setup': ('setup.html', 'text/html; charset=utf-8'), '/about': ('about.html', 'text/html; charset=utf-8'), '/history': ('history.html', 'text/html; charset=utf-8'), '/common.js': ('common.js', 'text/javascript'), '/admin.js': ('admin.js', 'text/javascript'), '/setup.js': ('setup.js', 'text/javascript'), '/history.js': ('history.js', 'text/javascript'), '/version.js': ('version.js', 'text/javascript'), '/': ('index.html', 'text/html; charset=utf-8'), '/app.js': ('app.js', 'text/javascript'), '/theme.js':('theme.js','text/javascript'), '/blocked':('blocked.html','text/html; charset=utf-8'), '/blocked.js':('blocked.js','text/javascript'), '/style.css': ('style.css', 'text/css'), '/rubik-regular.woff2': ('rubik-regular.woff2', 'font/woff2'), '/rubik-medium.woff2': ('rubik-medium.woff2', 'font/woff2'), '/rubik-semibold.woff2': ('rubik-semibold.woff2', 'font/woff2'), '/rubik-bold.woff2': ('rubik-bold.woff2', 'font/woff2')}
            if self.path in files:
                name, kind = files[self.path]
                self.reply(200, (Path(__file__).parent/'static'/name).read_bytes(), kind,extra={'Cache-Control':'public, max-age=604800'} if kind=='font/woff2' else None)
            elif self.path == '/api/preferences':
                self.reply(200,self.server.app.preferences())
            elif self.path == '/api/version':
                self.reply(200, self.server.app.releases.status())
            elif self.path == '/api/admin/clients':
                app=self.server.app
                with app.lock:
                    digest=app.require_admin(self.client_address[0], self.token())
                    clients=app.admin_clients(self.client_address[0], self.token())
                    with app.db() as db: expires=db.execute('SELECT expires FROM admin_sessions WHERE token=?',(digest,)).fetchone()[0]
                    self.reply(200, {'clients': clients, 'expires': expires})
            elif self.path == '/api/history':
                self.reply(200,{'events':self.server.app.history(self.client_address[0],self.token())})
            elif self.path == '/api/dns-status':
                self.reply(200,self.server.app.dns_status(self.client_address[0],self.token()))
            elif self.path == '/api/ready':
                with self.server.app.lock:
                    app = self.server.app
                    digest = app.device(self.client_address[0], self.token())
                    app.attribution(self.client_address[0], digest)
                    self.reply(200, {'ready': True})
            elif self.path == '/api/device':
                with self.server.app.lock:
                    app = self.server.app
                    digest = app.device(self.client_address[0], self.token())
                    client = app.client(self.client_address[0])
                    inherited = client is None or client.get('use_global_settings', True)
                    profile = app.default_profile() if inherited else current_profile(client)
                    with app.db() as db:mac=db.execute('SELECT mac FROM sessions WHERE token=?',(digest,)).fetchone()[0]
                    name=app.display_name(mac,client)
                    self.reply(200, {'profile': profile, 'inherited': inherited, 'name': name, 'ip': self.client_address[0],
                                     'temporary':app.qol.status(mac),'master_remembered':app.master_remembered(digest), 'challenge': app.challenge(digest), 'password_change_required':app.password_initial(), 'read_only': not app.config['writes_enabled'] or app.password_initial()})
            else:
                self.reply(404, {'error': 'Not found.'})
        except Denied as e:
            self.reply(403, {'error': str(e), 'code': e.code, 'retryable': e.retryable})
        except Exception:
            logging.warning('Dashboard dependency or request failed')
            self.reply(503, {'error': 'Service unavailable. Ask the administrator to check AdGuard.'})

    def do_POST(self):
        try:
            self.guard(post=True)
            self.connection.settimeout(10)
            if self.headers.get('Transfer-Encoding'):
                raise Denied('Unsupported transfer encoding.')
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 8192:
                raise Denied('Invalid request size.')
            if not re.fullmatch(r'[0-9]{1,4}', self.headers.get('Content-Length', '')):
                raise Denied('Invalid request size.')
            body = self.rfile.read(length)
            if len(body) != length:
                raise Denied('Incomplete request body.')
            def unique(pairs):
                result = {}
                for key,value in pairs:
                    if key in result: raise ValueError('Duplicate JSON key')
                    result[key]=value
                return result
            data = json.loads(body, object_pairs_hook=unique)
            app = self.server.app
            ip = self.client_address[0]
            if self.path == '/api/session':
                if not isinstance(data, dict) or data:
                    raise Denied('Invalid session request.')
                with app.lock:
                    token = app.session(ip, self.token())
                secure = '' if urllib.parse.urlsplit(app.config['origin']).scheme == 'http' else '; Secure'
                self.reply(200, {'ok': True}, extra={'Set-Cookie': f'{self.cookie_name()}={token}{secure}; HttpOnly; SameSite=Strict; Path=/; Max-Age=7776000'})
            elif self.path == '/api/admin/preferences':
                if not isinstance(data,dict) or set(data) not in ({'show_footer'}, {'show_footer','show_verses'}): raise Denied('Invalid preferences request.')
                if 'show_verses' in data and type(data['show_verses']) is not bool: raise Denied('Appearance options must be boolean.')
                self.reply(200,app.set_preferences(ip,self.token(),data['show_footer'],data.get('show_verses')))
            elif self.path == '/api/admin/login':
                if not isinstance(data,dict) or set(data)!={'password'} or not isinstance(data['password'],str) or len(data['password'])>256:
                    raise Denied('Invalid admin login request.')
                app.admin_login(ip,self.token(),data['password'])
                self.reply(200,{'ok':True})
            elif self.path == '/api/admin/logout':
                if not isinstance(data,dict) or data: raise Denied('Invalid logout request.')
                digest=app.device(ip,self.token())
                with app.db() as db: db.execute('DELETE FROM admin_sessions WHERE token=?',(digest,))
                self.reply(200,{'ok':True})
            elif self.path == '/api/name':
                if not isinstance(data,dict) or set(data)!={'name'} or not isinstance(data['name'],str):
                    raise Denied('Invalid device name request.')
                name=app.rename(ip,self.token(),data['name'])
                self.reply(200,{'name':name})
            elif self.path == '/api/history/clear':
                if not isinstance(data,dict) or data:raise Denied('Invalid activity clear request.')
                app.clear_history(ip,self.token())
                self.reply(200,{'ok':True})
            elif self.path == '/api/check-site':
                if not isinstance(data,dict) or set(data)!={'domain'}:raise Denied('Invalid domain check request.')
                self.reply(200,app.check_site(ip,self.token(),data['domain']))
            elif self.path == '/api/profile/restore':
                if not isinstance(data,dict) or data:raise Denied('Invalid profile restoration request.')
                app.restore_profile(ip,self.token())
                self.reply(200,{'ok':True})
            elif self.path == '/api/master/forget':
                if not isinstance(data,dict) or data:raise Denied('Invalid master access request.')
                app.forget_master(ip,self.token())
                self.reply(200,{'ok':True})
            elif self.path == '/api/password':
                if not isinstance(data,dict) or set(data) != {'current_password','new_password','bootstrap_code'} or not all(isinstance(v,str) and len(v)<=256 for v in data.values()):
                    raise Denied('Invalid password change request.')
                app.change_password(ip,self.token(),**data)
                self.reply(200,{'ok':True})
            elif self.path == '/api/profile':
                if not isinstance(data,dict) or not {'profile','password'} <= set(data) <= {'profile','password','remember','duration'} or not isinstance(data.get('profile'),str) or not isinstance(data.get('password'),str) or type(data.get('remember',False)) is not bool or type(data.get('duration',0)) is not int:
                    raise Denied('Invalid profile request.')
                profile = app.change(ip, self.token(), data['profile'], data['password'],data.get('remember',False),data.get('duration',0))
                self.reply(200, {'profile': profile})
            else:
                self.reply(404, {'error': 'Not found.'})
        except (ValueError, TypeError, KeyError):
            self.reply(400, {'error': 'Invalid request.'})
        except Denied as e:
            self.reply(403, {'error': str(e), 'code': e.code, 'retryable': e.retryable})
        except Exception:
            logging.warning('Dashboard update failed')
            self.reply(503, {'error': 'Service unavailable. Ask the administrator to check AdGuard.'})


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(*args, **kwargs)
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(8)
        return sock, addr
    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise
    def process_request_thread(self, request, address):
        try:
            if getattr(self,'tls',None) is not None:
                try: request=self.tls.wrap_socket(request,server_side=True)
                except (ssl.SSLError,OSError):request.close();return
            elif self.app.config.get('allow_http') is not True and self.app.config.get('development_http') is not True:
                request.close();return
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


def main():
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(message)s')
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', default='/etc/adguard-profile-switcher/config.json')
    parser.add_argument('--state', default='/var/lib/adguard-profile-switcher')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('serve')
    sub.add_parser('check')
    sub.add_parser('check-identity')
    revoke = sub.add_parser('revoke'); revoke.add_argument('mac')
    args = parser.parse_args()
    config = validate_config(json.loads(Path(args.config).read_text()))
    app = App(config, args.state)
    if args.command == 'check':
        status = app.preflight()
        print('Read-only API preflight passed. AdGuard:', status.get('version', 'unknown'))
        print('Persistent clients:', len(app.api.clients()))
    elif args.command == 'check-identity':
        status = app.dhcp_status()
        print('AdGuard DHCP is enabled on the expected interface.')
        print('Active DHCP lease records:', len(status.get('leases') or []))
    elif args.command == 'revoke':
        app.revoke(args.mac)
        print('Browser authorizations revoked. DNS profile is unchanged.')
    elif args.command == 'serve':
        import fcntl
        instance = open(Path(args.state)/'service.lock', 'a')
        fcntl.flock(instance.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        insecure = config.get('development_http') is True or config.get('allow_http') is True
        expected_scheme = 'http' if insecure else 'https'
        if urllib.parse.urlsplit(config['origin']).scheme != expected_scheme:
            raise ValueError('Dashboard origin does not match configured transport')
        server = Server((config['listen_ip'], config['port']), Handler)
        server.app = app
        server.tls = None
        if not insecure:
            from tls_support import load_context
            server.tls = load_context(config)
        app.qol.start()  # Resume persistent temporary-profile restores.
        server.serve_forever()

if __name__ == '__main__':
    try: main()
    except (ValueError,OSError):
        logging.error('Startup failed. Review local configuration, TLS files, listen address/port, permissions and single-instance state. No credentials printed.')
        raise SystemExit(1)
