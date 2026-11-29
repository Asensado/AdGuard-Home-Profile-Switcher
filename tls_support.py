"""Validate native TLS configuration without disabling browser trust checks."""
import ipaddress,ssl,stat,subprocess,urllib.parse
from pathlib import Path

def load_context(config):
    key=Path(config['tls_key']);cert=Path(config['tls_cert'])
    mode=stat.S_IMODE(key.stat().st_mode)
    if mode & 0o027:
        raise ValueError('TLS private key must not be group-writable or accessible to other users; use root:service 0640.')
    hostname=urllib.parse.urlsplit(config['origin']).hostname
    try:ipaddress.ip_address(hostname);option='-checkip';kind='IP Address:'
    except ValueError:option='-checkhost';kind='DNS:'
    san=subprocess.check_output(['openssl','x509','-in',str(cert),'-noout','-ext','subjectAltName'],stderr=subprocess.DEVNULL,text=True)
    if kind not in san:raise ValueError('Certificate requires a matching subjectAltName.')
    for arguments in [[option,hostname],['-checkend','86400']]:
        result=subprocess.run(['openssl','x509','-in',str(cert),'-noout',*arguments],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if result.returncode:raise ValueError('Certificate hostname or expiry check failed; provide a matching certificate valid for at least one day.')
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert,key)
    return context
