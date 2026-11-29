"""Local credentials and strict configuration; no external dependencies."""
import hashlib
import hmac
import ipaddress
import re
import secrets
import urllib.parse

DEFAULT_PASSWORD = 'password'
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256


def password_hash(password, salt=None):
    if not isinstance(password, str) or not 1 <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError('Invalid password length')
    salt = salt or secrets.token_hex(16)
    return salt + ':' + hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()


def verify(password, encoded):
    try:
        return hmac.compare_digest(password_hash(password, encoded.split(':')[0]), encoded)
    except (ValueError, TypeError, AttributeError):
        return False


def validate_new_password(password):
    if not isinstance(password, str) or not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError('Use a password of 12–256 characters.')
    if len(password.strip()) < MIN_PASSWORD_LENGTH:
        raise ValueError('Use at least 12 characters after trimming edge whitespace.')
    if password.strip().casefold() in {'password', 'password1234', 'password12345', 'changeme12345'}:
        raise ValueError('Choose a non-default password or passphrase.')


def initialize_security(db_context, bootstrap_code):
    """Only local setup calls this, before the service is enabled."""
    with db_context() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS security (
            id INTEGER PRIMARY KEY CHECK(id=1), verifier TEXT NOT NULL,
            initial INTEGER NOT NULL, bootstrap_digest TEXT NOT NULL,
            generation INTEGER NOT NULL DEFAULT 1)''')
        if db.execute('SELECT 1 FROM security WHERE id=1').fetchone():
            return False
        db.execute('INSERT INTO security VALUES (1,?,?,?,1)',
                   (password_hash(DEFAULT_PASSWORD), 1, hashlib.sha256(bootstrap_code.encode()).hexdigest()))
        return True


def validate_config(config):
    required = {'adguard_url', 'adguard_user', 'adguard_password', 'listen_ip', 'port',
                'origin', 'lan_cidr', 'dhcp_interface', 'excluded_ips', 'writes_enabled', 'tls_cert', 'tls_key'}
    if not isinstance(config, dict) or not required <= config.keys():
        raise ValueError('Configuration is missing required fields; run setup locally.')
    if config.keys() - required - {'development_http', 'allow_http'}:
        raise ValueError('Unknown configuration fields; review configuration schema.')
    if not all(isinstance(config[k], str) and config[k] for k in required - {'port', 'excluded_ips', 'writes_enabled'}):
        raise ValueError('Configuration string fields must be nonempty.')
    if type(config['port']) is not int or not 1024 <= config['port'] <= 65535:
        raise ValueError('Use an unprivileged dashboard port from 1024 to 65535.')
    if type(config['writes_enabled']) is not bool:
        raise ValueError('writes_enabled must be boolean.')
    if not re.fullmatch(r'[a-zA-Z0-9_.:-]{1,15}', config['dhcp_interface']):
        raise ValueError('Invalid network interface name.')
    net = ipaddress.ip_network(config['lan_cidr'], strict=True)
    address = ipaddress.ip_address(config['listen_ip'])
    permitted = [ipaddress.ip_network(n) for n in ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']]
    dev = config.get('development_http', False)
    if type(dev) is not bool:
        raise ValueError('development_http must be boolean.')
    if net.version != 4 or not (any(net.subnet_of(n) for n in permitted) or (dev and net.subnet_of(ipaddress.ip_network('127.0.0.0/8')))):
        raise ValueError('Use one private IPv4 LAN; loopback HTTP is development-only.')
    if address not in net or address in (net.network_address, net.broadcast_address):
        raise ValueError('Listen IP must be a host in the LAN.')
    if not isinstance(config['excluded_ips'], list) or not all(isinstance(p, str) for p in config['excluded_ips']):
        raise ValueError('excluded_ips must be an array of IPv4 addresses.')
    for p in config['excluded_ips']:
        if ipaddress.ip_address(p).version != 4:
            raise ValueError('Excluded addresses must be IPv4.')
    origin = urllib.parse.urlsplit(config['origin'])
    allow_http = config.get('allow_http', False)
    if type(allow_http) is not bool: raise ValueError('allow_http must be boolean.')
    expected_scheme = 'http' if (dev or allow_http) else 'https'
    if (origin.scheme != expected_scheme or origin.username or origin.password or
        not origin.hostname or origin.path or origin.query or origin.fragment or
        origin.port != config['port'] or not re.fullmatch(r'[A-Za-z0-9.-]+', origin.hostname)):
        raise ValueError('Origin must be the exact HTTPS URL including its configured port, without a path.')
    if not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label) for label in origin.hostname.split('.')) or len(origin.hostname)>253:
        raise ValueError('Use a valid hostname or IPv4 address for the origin.')
    if dev and (str(address) != '127.0.0.1' or origin.hostname != '127.0.0.1'):
        raise ValueError('Development HTTP is restricted to 127.0.0.1.')
    config['origin'] = origin.scheme+'://'+origin.hostname+':'+str(config['port'])
    api = urllib.parse.urlsplit(config['adguard_url'])
    if api.scheme not in ('http', 'https') or api.hostname not in ('127.0.0.1', '::1', 'localhost') or api.username or api.password or api.path not in ('', '/') or api.query or api.fragment:
        raise ValueError('AdGuard API must be an authenticated loopback origin.')
    return config
