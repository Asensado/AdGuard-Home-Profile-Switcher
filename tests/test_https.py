"""Actual TLS/HTTP integration tests against a fake AdGuard API; no production DNS mutations."""
import http.client
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from dashboard import App, COOKIE, Handler, Server, password_hash
from test_dashboard import BASE, FakeAPI, MAC

class HTTPS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.cert=Path(cls.temp.name)/'cert.pem'
        cls.key=Path(cls.temp.name)/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes',
                        '-days','1','-keyout',str(cls.key),'-out',str(cls.cert),'-subj','/CN=127.0.0.1',
                        '-addext','subjectAltName=IP:127.0.0.1'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()
    def setUp(self):
        self.state=tempfile.TemporaryDirectory()
        self.api=FakeAPI()
        self.api.leases[0]['ip']='127.0.0.1'
        config=dict(lan_cidr='127.0.0.0/8',excluded_ips=[],writes_enabled=True,
                    master_hash=password_hash('correct master password'))
        self.app=App(config,self.state.name,self.api)
        with self.app.db() as db:db.execute('UPDATE security SET verifier=?,initial=0', (config['master_hash'],))
        self.app.neighbor=lambda *a:None
        self.server=Server(('127.0.0.1',0),Handler)
        self.server.app=self.app
        self.server.tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server.tls.minimum_version=ssl.TLSVersion.TLSv1_2
        self.server.tls.load_cert_chain(self.cert,self.key)
        self.port=self.server.server_address[1]
        self.origin=f'https://127.0.0.1:{self.port}'
        config['origin']=self.origin
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.cookie=None
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(); self.state.cleanup()
    def request(self,path,body=None,headers=None,source='127.0.0.1'):
        connection=http.client.HTTPSConnection('127.0.0.1',self.port,context=ssl.create_default_context(cafile=str(self.cert)),timeout=5,source_address=(source,0))
        head={'Origin':self.origin,'Content-Type':'application/json'}
        if self.cookie: head['Cookie']=self.cookie
        head.update(headers or {})
        connection.request('GET' if body is None else 'POST',path,body=None if body is None else json.dumps(body),headers=head)
        response=connection.getresponse()
        status=response.status; values=dict(response.getheaders()); content=response.read()
        connection.close()
        return status,values,content
    def pair(self):
        status,headers,content=self.request('/api/session',{})
        self.assertEqual(status,200,content)
        self.cookie=headers['Set-Cookie'].split(';')[0]
        return headers
    def test_static_content_and_headers(self):
        status,headers,body=self.request('/')
        self.assertEqual(status,200)
        self.assertIn(b'AdGuard Home Profile Switcher',body)
        self.assertEqual(headers['Cache-Control'],'no-store')
        self.assertIn("frame-ancestors 'none'",headers['Content-Security-Policy'])
        self.assertEqual(self.request('/app.js')[0],200)
        self.assertEqual(self.request('/style.css')[0],200)
    def test_unauthenticated_and_cookie_attributes(self):
        self.assertEqual(self.request('/api/device')[0],403)
        headers=self.pair()
        for flag in ('Secure','HttpOnly','SameSite=Strict','Path=/'):
            self.assertIn(flag,headers['Set-Cookie'])
        self.assertEqual(self.request('/api/device')[0],200)
    def test_spoofed_headers_and_csrf(self):
        self.pair()
        for headers in ({'Host':'attacker.example'},{'X-Forwarded-For':'127.0.0.55'},
                        {'Origin':'https://attacker.example'},{'Content-Type':'text/plain'}):
            self.assertEqual(self.request('/api/profile',{'profile':'family','password':''},headers)[0],403)
        self.assertEqual(self.api.mutations,[])
    def test_live_roundtrip_only_own_device(self):
        self.pair()
        _,_,body=self.request('/api/device')
        challenge=json.loads(body)['challenge']
        self.api.query=[{'question':{'name':challenge},'client':'127.0.0.1','client_id':''}]
        status,_,body=self.request('/api/profile',{'profile':'standard','password':'correct master password'})
        self.assertEqual(status,200,body)
        self.assertEqual(self.api.mutations[0]['data']['ids'],[MAC])
    def test_bad_password_and_missing_dns_proof(self):
        self.pair()
        self.assertEqual(self.request('/api/profile',{'profile':'off','password':'bad'})[0],403)
        self.assertEqual(self.request('/api/profile',{'profile':'family','password':''})[0],403)
        self.assertEqual(self.api.mutations,[])
    def test_unknown_and_secret_paths(self):
        for path in ('/api/clients','/config.json','/../dashboard.py','/state.sqlite'):
            self.assertEqual(self.request(path)[0],404)

    def test_cookie_and_profile_follow_new_source_ip(self):
        self.pair()
        _,_,body=self.request('/api/device')
        self.api.query=[{'question':{'name':json.loads(body)['challenge']},'client':'127.0.0.1'}]
        self.assertEqual(self.request('/api/profile',{'profile':'off','password':'correct master password'})[0],200)
        self.api.leases[0]['ip']='127.0.0.2'
        status,_,body=self.request('/api/device',source='127.0.0.2')
        self.assertEqual(status,200,body)
        self.assertEqual(json.loads(body)['profile'],'off')
        status,headers,_=self.request('/api/session',{},source='127.0.0.2')
        self.assertEqual(status,200)
        self.assertEqual(headers['Set-Cookie'].split(';')[0],self.cookie)
    def test_old_ip_reused_by_another_device(self):
        self.pair()
        oldcookie=self.cookie
        self.api.leases[0]['mac']='02:12:34:56:78:90'
        self.assertEqual(self.request('/api/device')[0],403)
        self.pair()
        self.assertNotEqual(self.cookie,oldcookie)
        status,_,body=self.request('/api/device')
        self.assertEqual(status,200)
        self.assertEqual(json.loads(body)['profile'],'family')
        self.assertTrue(json.loads(body)['inherited'])
    def test_dhcp_off_blocks_automatic_session(self):
        self.api.dhcp_enabled=False
        status,_,body=self.request('/api/session',{})
        self.assertEqual(status,403)
        self.assertIn(b'AdGuard DHCP',body)
        self.assertEqual(self.api.mutations,[])
    def test_old_manual_pairing_route_removed(self):
        self.assertEqual(self.request('/api/pair',{'code':'old'})[0],404)

    def test_unconfigured_device_shows_family_default_without_creating_client(self):
        self.api.client=None
        self.pair()
        status,_,body=self.request('/api/device')
        self.assertEqual(status,200)
        data=json.loads(body)
        self.assertEqual(data['profile'],'family')
        self.assertTrue(data['inherited'])
        self.assertEqual(self.api.mutations,[])

    def test_ready_waits_for_correct_dns_proof_without_writing(self):
        self.pair()
        _,_,body=self.request('/api/device')
        challenge=json.loads(body)['challenge']
        status,_,body=self.request('/api/ready')
        self.assertEqual(status,403)
        self.assertEqual(json.loads(body)['code'],'proof_pending')
        self.assertTrue(json.loads(body)['retryable'])
        self.api.query=[{'question':{'name':challenge},'client':'127.0.0.1','client_id':''}]
        self.assertEqual(self.request('/api/ready')[0],200)
        self.assertEqual(self.api.mutations,[])
        self.api.query[0]['client']='127.0.0.2'
        self.assertEqual(self.request('/api/ready')[0],403)
        self.assertEqual(self.api.mutations,[])

    def test_rename_endpoint_uses_current_device_only(self):
        import copy
        self.pair();before=copy.deepcopy(self.api.client)
        _,_,body=self.request('/api/device')
        self.api.query=[{'question':{'name':json.loads(body)['challenge']},'client':'127.0.0.1'}]
        self.assertEqual(self.request('/api/name',{'name':'Other target','ip':'127.0.0.2'})[0],403)
        status,_,body=self.request('/api/name',{'name':'My laptop'})
        self.assertEqual(status,200,body)
        self.assertEqual(self.api.client,{**before,'name':'My laptop'})
        _,_,body=self.request('/api/device');self.assertEqual(json.loads(body)['name'],'My laptop')

if __name__=='__main__': unittest.main()

