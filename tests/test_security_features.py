"""Security regressions use fake AdGuard; no household/network configuration is read."""
import copy,hashlib,http.client,json,socket,tempfile,threading,time,unittest
from email.message import Message
from unittest.mock import patch
import test_dashboard as fixture
from dashboard import App,Denied,Handler,Server,HTTP_COOKIE
from security import DEFAULT_PASSWORD,password_hash,verify,validate_config
from version import parse_releases,version_key,identity,ReleaseCache
IP,MAC=fixture.IP,fixture.MAC

class Security(unittest.TestCase):
 setUp=fixture.Tests.setUp
 proof=fixture.Tests.proof
 def test_factory_password_locks_all_setting_mutations(self):
  with self.app.db() as db:db.execute('UPDATE security SET verifier=?,initial=1',(password_hash(DEFAULT_PASSWORD),))
  for action in [lambda:self.app.change(IP,self.token,'family',''),lambda:self.app.rename(IP,self.token,'Changed'),lambda:self.app.clear_history(IP,self.token),lambda:self.app.restore_profile(IP,self.token),lambda:self.app.admin_login(IP,self.token,'password')]:
   with self.assertRaises(Denied):action()
  self.assertEqual(self.api.mutations,[])
 def test_initial_password_change_needs_current_password_code_proof_and_strong_new_password(self):
  code='private-test-setup-code'
  with self.app.db() as db:db.execute('UPDATE security SET verifier=?,initial=1,bootstrap_digest=?',(password_hash('password'),hashlib.sha256(code.encode()).hexdigest()))
  for current,new,bootstrap in [('wrong','a long new password',code),('password','a long new password','wrong'),('password','short',code),('password','password1234',code)]:
   with self.assertRaises(Denied):self.app.change_password(IP,self.token,current,new,bootstrap)
  # Reset only the synthetic test's rate-limit rows after intentional failures.
  with self.app.db() as db:db.execute('DELETE FROM attempts')
  self.api.query=[]
  with self.assertRaises(Denied):self.app.change_password(IP,self.token,'password','a long new password',code)
  self.proof();self.app.change_password(IP,self.token,'password','a long new password',code)
  self.assertFalse(self.app.password_initial());self.assertTrue(verify('a long new password',self.app.master_hash()))
  with self.app.db() as db:self.assertEqual(db.execute('SELECT bootstrap_digest FROM security').fetchone()[0],'')
  self.assertEqual(self.api.mutations,[])
 def login(self):
  self.proof();self.app.admin_login(IP,self.token,'correct master password')
 def test_inventory_requires_separate_admin_login_not_remembered_profile_grant(self):
  self.app.change(IP,self.token,'standard','correct master password',True);self.proof()
  with self.assertRaises(Denied):self.app.admin_clients(IP,self.token)
  self.login();clients=self.app.admin_clients(IP,self.token)
  self.assertEqual(clients[0]['name'],'Other');self.assertEqual(len(clients),2)
  self.assertNotIn('password',json.dumps(clients));self.assertNotIn('upstreams',json.dumps(clients))
 def test_admin_session_is_device_browser_bound_and_expires(self):
  self.login();other=self.app.session(IP);digest=self.app.device(IP,other);challenge=self.app.challenge(digest);self.api.query=[dict(question=dict(name=challenge),client=IP)]
  with self.assertRaises(Denied):self.app.admin_clients(IP,other)
  self.proof();self.app.admin_clients(IP,self.token)
  with self.app.db() as db:db.execute('UPDATE admin_sessions SET expires=?',(time.time()-1,))
  with self.assertRaises(Denied):self.app.admin_clients(IP,self.token)
 def test_admin_privilege_cannot_follow_reused_ip_to_new_mac(self):
  self.login();self.api.leases[0]['mac']='02:12:34:56:78:90'
  with self.assertRaises(Denied):self.app.admin_clients(IP,self.token)
 def test_admin_inventory_includes_inherited_dhcp_devices_without_persistent_clients(self):
  self.api.leases.append(dict(ip='192.0.2.130',mac='02:12:34:56:78:90',hostname='New phone',expires=self.api.leases[0]['expires']))
  self.login();clients=self.app.admin_clients(IP,self.token)
  row=next(r for r in clients if r['name']=='New phone');self.assertTrue(row['inherited']);self.assertEqual(row['profile'],'family');self.assertEqual(self.api.mutations,[])
 def test_password_rotation_requires_admin_and_revokes_grants_other_sessions_and_does_not_change_profiles(self):
  self.app.change(IP,self.token,'standard','correct master password',True);self.proof();before=copy.deepcopy(self.api.clients())
  with self.assertRaises(Denied):self.app.change_password(IP,self.token,'correct master password','a different long password')
  self.login();other=self.app.session(IP)
  self.app.change_password(IP,self.token,'correct master password','a different long password')
  self.assertFalse(self.app.master_remembered(self.digest));self.assertTrue(verify('a different long password',self.app.master_hash()))
  with self.assertRaises(Denied):self.app.device(IP,other)
  self.app.device(IP,self.token);self.proof()
  with self.assertRaises(Denied):self.app.admin_clients(IP,self.token)
  self.assertEqual(self.api.clients(),before)
 def test_preferences_are_admin_only_typed_and_persistent(self):
  with self.assertRaises(Denied):self.app.set_preferences(IP,self.token,False)
  self.login()
  for value in [0,1,'false',None]:
   with self.assertRaises(Denied):self.app.set_preferences(IP,self.token,value)
  self.app.set_preferences(IP,self.token,False)
  self.assertFalse(App(self.config,self.temp.name,self.api).preferences()['show_footer'])
  self.config['writes_enabled']=False
  with self.assertRaises(Denied):self.app.set_preferences(IP,self.token,True)
 def test_default_credential_pause_does_not_restore_timers(self):
  self.app.change(IP,self.token,'off','correct master password',duration=900)
  with self.app.db() as db:
   db.execute('UPDATE temporary_profiles SET expires=?',(time.time()-1,));db.execute('UPDATE security SET initial=1')
  mutations=len(self.api.mutations);self.app.qol.expire_due();self.assertEqual(len(self.api.mutations),mutations)
 def test_duplicate_and_oversized_headers_rejected_before_action(self):
  handler=object.__new__(Handler);handler.server=type('S',(),{'app':self.app})();handler.path='/api/profile';handler.client_address=(IP,1);self.config['origin']='http://192.0.2.10:8080'
  for key in ['Host','Origin','Content-Length','Content-Type']:
   handler.headers=Message();handler.headers[key]='one';handler.headers[key]='two'
   with self.assertRaises(Denied):handler.guard(True)
  handler.headers=Message();handler.path='/'+'a'*513
  with self.assertRaises(Denied):handler.guard()

class HTTP(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.api=fixture.FakeAPI();self.api.leases[0]['ip']='127.0.0.1'
  self.config=dict(lan_cidr='127.0.0.0/8',excluded_ips=[],writes_enabled=True,allow_http=True)
  self.app=App(self.config,self.temp.name,self.api);self.app.neighbor=lambda *a:None
  self.server=Server(('127.0.0.1',0),Handler);self.server.app=self.app;self.server.tls=None
  self.port=self.server.server_address[1];self.config['origin']=f'http://127.0.0.1:{self.port}'
  self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start();self.cookie=''
 def tearDown(self):self.server.shutdown();self.server.server_close();self.thread.join();self.temp.cleanup()
 def request(self,path,body=None,headers=None):
  c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=5);h={'Origin':self.config['origin'],'Content-Type':'application/json','Cookie':self.cookie};h.update(headers or {})
  c.request('GET' if body is None else 'POST',path,body=None if body is None else json.dumps(body),headers=h);r=c.getresponse();data=r.status,dict(r.getheaders()),r.read();c.close();return data
 def enroll(self):
  status,headers,_=self.request('/api/session',{});self.assertEqual(status,200);self.cookie=headers['Set-Cookie'].split(';')[0];return headers
 def proof(self):
  data=json.loads(self.request('/api/device')[2]);self.api.query=[dict(question=dict(name=data['challenge']),client='127.0.0.1')]
 def test_http_cookie_and_initial_state_and_default_block(self):
  headers=self.enroll();self.assertTrue(headers['Set-Cookie'].startswith(HTTP_COOKIE+'='));self.assertNotIn('Secure',headers['Set-Cookie']);self.assertIn('HttpOnly',headers['Set-Cookie'])
  device=json.loads(self.request('/api/device')[2]);self.assertTrue(device['password_change_required']);self.assertTrue(device['read_only'])
  self.proof();self.assertEqual(self.request('/api/profile',dict(profile='off',password='password'))[0],403)
  self.assertEqual(self.request('/api/admin/clients')[0],403);self.assertEqual(self.api.mutations,[])
 def test_guided_setup_over_http_then_profile_and_admin_password_rotation(self):
  code='private-test-code'
  with self.app.db() as db:db.execute('UPDATE security SET bootstrap_digest=?',(hashlib.sha256(code.encode()).hexdigest(),))
  self.enroll();self.proof()
  body=dict(current_password='password',new_password='correct master password',bootstrap_code=code)
  self.assertEqual(self.request('/api/password',body)[0],200)
  self.proof();self.assertEqual(self.request('/api/profile',dict(profile='standard',password='correct master password',remember=True))[0],200)
  self.proof();self.assertEqual(self.request('/api/admin/clients')[0],403)
  self.assertEqual(self.request('/api/admin/login',dict(password='correct master password'))[0],200)
  self.assertEqual(self.request('/api/admin/clients')[0],200)
  self.assertEqual(self.request('/api/admin/preferences',dict(show_footer=False))[0],200)
  self.assertFalse(json.loads(self.request('/api/preferences')[2])['show_footer'])
  self.assertEqual(self.request('/api/password',dict(current_password='correct master password',new_password='replacement password here',bootstrap_code=''))[0],200)
  self.proof();self.assertEqual(self.request('/api/admin/clients')[0],403)
 def test_unicode_password_payload_is_accepted_within_bounded_body(self):
  code='private-test-code'
  with self.app.db() as db:db.execute('UPDATE security SET bootstrap_digest=?',(hashlib.sha256(code.encode()).hexdigest(),))
  self.enroll();self.proof();password='🔐'*256
  self.assertEqual(self.request('/api/password',dict(current_password='password',new_password=password,bootstrap_code=code))[0],200)
  self.proof();self.assertEqual(self.request('/api/admin/login',dict(password=password))[0],200)
  status,_,body=self.request('/api/admin/clients');self.assertEqual(status,200);self.assertGreater(json.loads(body)['expires'],time.time())
 def test_cross_site_and_arbitrary_targets_and_duplicate_json_rejected(self):
  self.enroll();self.proof()
  self.assertEqual(self.request('/api/admin/login',dict(password='password'),{'Origin':'https://evil.example'})[0],403)
  self.assertEqual(self.request('/api/password',dict(current_password='password',new_password='new password here',bootstrap_code='',mac='02:11:22:33:44:55'))[0],403)
  c=http.client.HTTPConnection('127.0.0.1',self.port);c.request('POST','/api/session',body=b'{"x":1,"x":2}',headers={'Origin':self.config['origin'],'Content-Type':'application/json','Cookie':self.cookie});r=c.getresponse();self.assertEqual(r.status,400);r.read();c.close()
 def test_health_endpoint_is_version_only_and_restricted_to_server_source(self):
  from version import VERSION
  self.config['listen_ip']='127.0.0.1'
  status,_,body=self.request('/api/health');self.assertEqual(status,200);self.assertEqual(json.loads(body),{'version':VERSION,'status':'running'})
  self.assertEqual(self.request('/api/health',headers={'Host':'evil.example'})[0],403)
  self.config['listen_ip']='192.0.2.10'
  self.assertNotEqual(self.request('/api/health')[0],200)
 def test_all_pages_assets_and_security_headers(self):
  for path in ['/','/admin','/setup','/history','/about','/whats-new','/blocked','/common.js','/admin.js','/setup.js','/history.js','/version.js','/rubik-regular.woff2']:
   status,headers,body=self.request(path);self.assertEqual(status,200,path);self.assertIn("frame-ancestors 'none'",headers['Content-Security-Policy']);self.assertIn("font-src 'self'",headers['Content-Security-Policy'])
  self.assertEqual(self.request('/../security.py')[0],404)
  self.assertEqual(self.request('/api/wifi')[0],404)
 def test_duplicate_host_header_rejected_on_wire(self):
  with socket.create_connection(('127.0.0.1',self.port),timeout=5) as c:
   c.sendall(f'GET / HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nHost: evil.example\r\nConnection: close\r\n\r\n'.encode());self.assertIn(b'403',c.recv(4096))

class Configuration(unittest.TestCase):
 def config(self):return dict(adguard_url='http://127.0.0.1:80',adguard_user='admin',adguard_password='test credential',listen_ip='192.168.50.10',port=8080,origin='http://192.168.50.10:8080',lan_cidr='192.168.50.0/24',dhcp_interface='eth0',excluded_ips=['192.168.50.10'],writes_enabled=True,tls_cert='unused',tls_key='unused',allow_http=True)
 def test_private_subnets_and_interface_names_and_https_are_configurable(self):
  for address,network,interface in [('192.168.50.10','192.168.50.0/24','eth0'),('10.20.0.5','10.20.0.0/24','ens18'),('172.20.10.5','172.20.10.0/24','enp6s0')]:
   c=self.config();c.update(listen_ip=address,lan_cidr=network,dhcp_interface=interface,origin='http://'+address+':8080');validate_config(c)
  c=self.config();c.update(allow_http=False,origin='https://dns.example.net:8080');validate_config(c)
 def test_unsafe_configurations_are_rejected(self):
  for values in [dict(listen_ip='0.0.0.0'),dict(lan_cidr='0.0.0.0/0'),dict(port=80),dict(adguard_url='http://evil.example'),dict(origin='http://u:p@192.168.50.10:8080'),dict(origin='http://192.168.50.10:8080/extra'),dict(dhcp_interface='eth0; reboot'),dict(writes_enabled='true'),dict(unknown=True),dict(allow_http=False),dict(origin='http://192.168.50.10:9999')]:
   c=self.config();c.update(values)
   with self.assertRaises(ValueError,msg=str(values)):validate_config(c)

class Releases(unittest.TestCase):
 def test_numeric_order_stable_beta_rc_and_bad_rows(self):
  data=[dict(tag_name='v0.2.0-beta.2',prerelease=True),dict(tag_name='v0.2.0-beta.10',prerelease=True),dict(tag_name='v0.2.0',prerelease=False),dict(tag_name='v0.3.0',draft=True),dict(tag_name='<script>')]
  releases=parse_releases(data);self.assertEqual([r['version'] for r in releases],['0.2.0','0.2.0-beta.10','0.2.0-beta.2']);self.assertEqual(identity('v0.3.0-rc.1')['channel'],'release candidate')
 def test_github_prerelease_flag_without_suffix_and_cache_and_failure(self):
  cache=ReleaseCache()
  with patch.object(cache,'fetch',return_value=parse_releases([dict(tag_name='v0.2.0',prerelease=True)])) as fetch:
   self.assertEqual(cache.status()['available']['channel'],'beta');cache.status();self.assertEqual(fetch.call_count,1)
  cache.until=0
  with patch.object(cache,'fetch',side_effect=OSError('offline')):
   self.assertFalse(cache.status()['checked'])
