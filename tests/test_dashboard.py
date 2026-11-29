import copy
from datetime import datetime, timezone, timedelta
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dashboard import API, App, Denied, Handler, PROFILES, current_profile, password_hash, profile_data, verify

IP = '192.0.2.128'
MAC = '02:aa:bb:cc:dd:01'
BASE = dict(name='Test device', ids=[MAC], use_global_settings=True, safe_search={'enabled':False},
            upstreams=['https://dns.example/dns-query'], tags=['device_pc'], ignore_querylog=False,
            ignore_statistics=True, upstreams_cache_enabled=True, upstreams_cache_size=1234)

class FakeAPI:
    def __init__(self):
        self.client = copy.deepcopy(BASE)
        self.other = dict(name='Other', ids=['02:11:22:33:44:55'], safe_search={})
        self.extra = []
        self.leases = [dict(ip=IP, mac=MAC, hostname='Example laptop', expires=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat())]
        self.dhcp_enabled = True
        self.interface = 'eth0'
        self.mutations = []
        self.query = None
        self.bad_readback = False
        self.protected = True
        self.filters = True
        self.queries = True
        self.default_parental = True
        self.default_search = True
        self.default_browsing = True
        self.search_engines = True
    def clients(self):
        return [copy.deepcopy(c) for c in (self.client, self.other, *self.extra) if c is not None]
    def call(self, path, data=None):
        if path == '/dhcp/status': return dict(enabled=self.dhcp_enabled, interface_name=self.interface, leases=copy.deepcopy(self.leases), static_leases=None)
        if path == '/parental/status': return {'enabled':self.default_parental}
        if path == '/safebrowsing/status': return {'enabled':self.default_browsing}
        if path == '/safesearch/status': return dict(enabled=self.default_search, **{k:self.search_engines for k in ('bing','duckduckgo','ecosia','google','pixabay','yandex','youtube')})
        if path == '/status': return {'running':True, 'version':'test'}
        if path == '/dns_info': return {'protection_enabled':self.protected}
        if path == '/filtering/status': return {'enabled':self.filters, 'filters':[{'enabled':True,'rules_count':100}]}
        if path == '/querylog/config': return {'enabled':self.queries}
        if path.startswith('/querylog?'): return {'data':self.query or []}
        if path == '/clients/add':
            self.mutations.append(copy.deepcopy(data))
            if self.client is not None:
                self.extra.append(self.client)
            self.client = copy.deepcopy(data)
            if self.bad_readback: self.client['use_global_settings'] = True
            return None
        if path == '/clients/delete':
            self.mutations.append(copy.deepcopy(data))
            if self.client and self.client['name'] == data['name']:
                self.client = None
            self.extra = [c for c in self.extra if c['name'] != data['name']]
            return None
        if path == '/clients/update':
            self.mutations.append(copy.deepcopy(data))
            if self.client and self.client['name'] == data['name']:
                self.client = copy.deepcopy(data['data'])
            else:
                self.extra = [copy.deepcopy(data['data']) if c['name'] == data['name'] else c for c in self.extra]
            if self.bad_readback and len(self.mutations) == 1:
                self.client['use_global_settings'] = True
            return None
        raise AssertionError(path)

class APIResponseTests(unittest.TestCase):
    def test_null_clients_is_empty(self):
        api = object.__new__(API)
        api.call = lambda path: {'clients': None}
        self.assertEqual(api.clients(), [])
    def test_existing_clients_preserved(self):
        api = object.__new__(API)
        api.call = lambda path: {'clients': [BASE]}
        self.assertEqual(api.clients(), [BASE])
    def test_invalid_response_fails_closed(self):
        api = object.__new__(API)
        api.call = lambda path: {'clients': 'invalid'}
        with self.assertRaises(ValueError): api.clients()

class APICommandResponseTests(unittest.TestCase):
    def fake(self, body):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self, limit): return body
        class Opener:
            def open(self, request, timeout):
                self.request = request
                return Response()
        api = object.__new__(API)
        api.url = 'http://127.0.0.1/control'; api.auth = 'Basic test'; api.opener = Opener()
        return api
    def test_plain_text_success_on_safesearch_command(self):
        api = self.fake(b'OK')
        self.assertIsNone(api.call('/safesearch/settings', {'enabled':False}, method='PUT'))
        self.assertEqual(api.opener.request.get_method(),'PUT')
    def test_unexpected_non_json_response_fails_closed(self):
        api = self.fake(b'<html>Unexpected login page</html>')
        with self.assertRaises(json.JSONDecodeError): api.call('/clients')

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.api = FakeAPI()
        self.config = dict(adguard_url='http://127.0.0.1', master_hash=password_hash('correct master password'),
                           lan_cidr='192.0.2.0/24', excluded_ips=['192.0.2.254','192.0.2.110'], writes_enabled=True)
        self.app = App(self.config, self.temp.name, self.api)
        with self.app.db() as db:db.execute('UPDATE security SET verifier=?,initial=0', (self.config['master_hash'],))
        self.app.neighbor = lambda ip, mac: None
        self.token = self.app.session(IP)
        self.digest = self.app.device(IP, self.token)
        self.proof()
    def proof(self, source=IP):
        name = self.app.challenge(self.digest)
        self.api.query = [{'question':{'name':name}, 'client':source, 'client_id':''}]
    def test_profiles_preserve_unrelated_settings(self):
        for profile in PROFILES:
            result = profile_data(BASE, profile)
            self.assertEqual(current_profile(result), profile)
            for key in ('name','ids','tags','upstreams','ignore_statistics','upstreams_cache_size'):
                self.assertEqual(result[key], BASE[key])
        self.assertTrue(BASE['use_global_settings'])
    def test_safesearch_enabled_only_in_family(self):
        for name in PROFILES:
            self.assertEqual(profile_data(BASE, name)['safe_search']['enabled'],name=='family')
            self.assertTrue(all(v==(name=='family') for v in profile_data(BASE,name)['safe_search'].values()))

    def test_password_hash(self):
        self.assertTrue(verify('correct master password', self.config['master_hash']))
        self.assertFalse(verify('wrong', self.config['master_hash']))
    def test_family_requires_no_password_and_only_changes_self(self):
        other = copy.deepcopy(self.api.other)
        self.app.change(IP, self.token, 'family', '')
        self.assertEqual(len(self.api.mutations), 1)
        self.assertEqual(self.api.mutations[0]['data']['ids'], [MAC])
        self.assertEqual(self.api.other, other)
    def test_downgrades_require_master(self):
        for profile in ('standard','off'):
            with self.assertRaisesRegex(Denied, 'Incorrect'):
                self.app.change(IP, self.token, profile, 'wrong')
        self.assertEqual(self.api.mutations, [])
    def test_off_and_standard_verified(self):
        for profile in ('off', 'standard'):
            self.proof()
            self.app.change(IP, self.token, profile, 'correct master password')
            self.assertEqual(current_profile(self.api.client), profile)
    def test_missing_cookie_and_different_ip(self):
        for ip, token in ((IP,''), ('192.0.2.55',self.token), ('192.0.2.254',self.token)):
            with self.assertRaises(Denied): self.app.change(ip, token, 'family','')
        self.assertEqual(self.api.mutations, [])
    def test_session_reuse(self):
        self.assertEqual(self.app.session(IP, self.token), self.token)
    def test_multiple_browsers_on_same_device(self):
        second = self.app.session(IP)
        self.assertNotEqual(second, self.token)
        self.app.device(IP, self.token)
        self.app.device(IP, second)
    def test_revoke_all_browser_sessions(self):
        self.app.revoke(MAC)
        with self.assertRaises(Denied): self.app.device(IP,self.token)
    def test_network_identity_mismatch(self):
        self.app.neighbor = lambda *args: (_ for _ in ()).throw(Denied('Mismatch'))
        with self.assertRaises(Denied): self.app.change(IP,self.token,'family','')
        self.assertEqual(self.api.mutations,[])
    def test_router_dns_and_encrypted_clientid_rejected(self):
        self.proof('192.0.2.254')
        with self.assertRaisesRegex(Denied,'DNS does not identify'): self.app.change(IP,self.token,'family','')
        self.proof()
        self.api.query[0]['client_id'] = 'other-device'
        with self.assertRaises(Denied): self.app.change(IP,self.token,'family','')
        self.assertEqual(self.api.mutations,[])
    def test_no_dns_evidence(self):
        self.api.query = []
        with self.assertRaises(Denied): self.app.change(IP,self.token,'family','')
    def test_global_protection_filters_and_logs_required(self):
        for key in ('protected','filters','queries'):
            setattr(self.api,key,False)
            with self.assertRaises(Denied): self.app.change(IP,self.token,'family','')
            setattr(self.api,key,True)
        self.assertEqual(self.api.mutations,[])
    def test_shared_client_and_overlapping_network_rejected(self):
        self.api.client['ids'].append('192.0.2.129')
        with self.assertRaises(Denied): self.app.client(IP)
        self.api.client['ids'] = [MAC]
        self.api.other['ids'] = ['192.0.2.0/24']
        with self.assertRaises(Denied): self.app.client(IP)
    def test_readonly_never_mutates(self):
        self.config['writes_enabled'] = False
        with self.assertRaisesRegex(Denied,'Read-only'): self.app.change(IP,self.token,'family','')
        self.assertEqual(self.api.mutations,[])
    def test_failed_readback_restores(self):
        self.api.bad_readback = True
        with self.assertRaisesRegex(Denied,'restored'): self.app.change(IP,self.token,'family','')
        self.assertEqual(self.api.client, BASE)
        self.assertEqual(len(self.api.mutations),2)
    def test_no_api_secrets_in_journal(self):
        self.app.change(IP,self.token,'family','')
        text = (Path(self.temp.name)/'changes.jsonl').read_text()
        self.assertNotIn(self.token,text)
        self.assertNotIn(self.config['master_hash'],text)
    def test_rate_limit_persists(self):
        for _ in range(5):
            with self.assertRaises(Denied): self.app.change(IP,self.token,'off','bad')
        with self.assertRaisesRegex(Denied,'Too many'): self.app.change(IP,self.token,'off','correct master password')
    def test_headers_guard(self):
        self.config['origin']='https://192.0.2.110:8080'
        handler = object.__new__(Handler)
        handler.path='/api/profile'
        handler.server = type('S',(),{'app':self.app})()
        handler.client_address=(IP,12345)
        good = {'Host':'192.0.2.110:8080','Origin':self.config['origin'],'Content-Type':'application/json'}
        from email.message import Message
        handler.headers=Message()
        for k,v in good.items(): handler.headers[k]=v
        handler.guard(post=True)
        for bad in ({'Host':'evil.example'}, {'Origin':'https://evil.example'}, {'X-Forwarded-For':'192.0.2.55'}, {'Sec-Fetch-Site':'cross-site'}):
            handler.headers=Message()
            for k,v in (good | bad).items(): handler.headers[k]=v
            with self.assertRaises(Denied): handler.guard(post=True)
    def test_does_not_accept_target_ip(self):
        handler=object.__new__(Handler)
        handler.guard=lambda **kw: None
        handler.connection=type('C',(),{'settimeout':lambda *a: None})()
        body=json.dumps({'profile':'off','password':'correct master password','ip':'192.0.2.55'}).encode()
        handler.headers={'Content-Length':str(len(body))}
        handler.rfile=io.BytesIO(body)
        handler.path='/api/profile'
        handler.client_address=(IP,12345)
        handler.server=type('S',(),{'app':self.app})()
        results=[]
        handler.reply=lambda *args,**kw: results.append(args)
        handler.do_POST()
        self.assertEqual(results[0][0],403)
        self.assertEqual(self.api.mutations,[])

class DHCPIdentityTests(unittest.TestCase):
    setUp = Tests.setUp
    proof = Tests.proof
    def test_profile_and_browser_follow_ip_change(self):
        self.app.change(IP,self.token,'off','correct master password')
        self.api.leases[0]['ip']='192.0.2.129'
        self.app.device('192.0.2.129',self.token)
        self.assertEqual(current_profile(self.app.client('192.0.2.129')),'off')
        self.assertEqual(self.app.session('192.0.2.129',self.token),self.token)
    def test_reused_ip_does_not_inherit_profile_or_cookie(self):
        self.app.change(IP,self.token,'off','correct master password')
        self.api.leases[0]['mac']='02:12:34:56:78:90'
        with self.assertRaises(Denied): self.app.device(IP,self.token)
        newtoken=self.app.session(IP)
        self.app.device(IP,newtoken)
        self.assertIsNone(self.app.client(IP))
        digest=self.app.device(IP,newtoken)
        name=self.app.challenge(digest)
        self.api.query=[{'question':{'name':name},'client':IP}]
        self.app.change(IP,newtoken,'family','')
        old=self.app.client_for_mac(MAC)
        new=self.app.client_for_mac('02:12:34:56:78:90')
        self.assertEqual(current_profile(old),'off')
        self.assertEqual(current_profile(new),'family')
    def test_new_device_created_on_first_apply_only(self):
        self.api.client=None
        self.app.session(IP,self.token)
        self.assertEqual(self.api.mutations,[])
        self.assertIsNone(self.app.client(IP))
        self.app.change(IP,self.token,'family','')
        self.assertEqual(current_profile(self.app.client(IP)),'family')
        self.assertEqual(self.app.client(IP)['ids'],[MAC])
    def test_failed_new_client_readback_removes_it(self):
        self.api.client=None
        self.api.bad_readback=True
        with self.assertRaisesRegex(Denied,'restored'):self.app.change(IP,self.token,'family','')
        self.assertIsNone(self.app.client_for_mac(MAC))
    def test_disabled_dhcp_never_changes_profiles(self):
        self.api.dhcp_enabled=False
        with self.assertRaisesRegex(Denied,'AdGuard DHCP'):self.app.session(IP)
        with self.assertRaises(Denied):self.app.change(IP,self.token,'family','')
        self.assertEqual(self.api.mutations,[])
    def test_wrong_interface_rejected(self):
        self.api.interface='other0'
        with self.assertRaises(Denied):self.app.session(IP)
    def test_expired_lease_rejected(self):
        self.api.leases[0]['expires']='2000-01-01T00:00:00Z'
        with self.assertRaises(Denied):self.app.device(IP,self.token)
    def test_missing_or_invalid_lease_rejected(self):
        for expiry in (None,'not a date','2030-01-01T00:00:00'):
            self.api.leases[0]['expires']=expiry
            with self.assertRaises(Denied):self.app.device(IP,self.token)
    def test_missing_leases_rejected(self):
        self.api.leases=None
        with self.assertRaises(Denied):self.app.session(IP)
    def test_conflicting_live_lease_rejected(self):
        self.api.leases.append(dict(self.api.leases[0],mac='02:12:34:56:78:90'))
        with self.assertRaises(Denied):self.app.session(IP)
    def test_multicast_or_zero_mac_rejected(self):
        for mac in ('01:12:34:56:78:90','00:00:00:00:00:00','invalid'):
            self.api.leases[0]['mac']=mac
            with self.assertRaises(Denied):self.app.session(IP)
    def test_password_attempts_follow_mac_across_ips(self):
        for _ in range(5):
            with self.assertRaises(Denied):self.app.change(IP,self.token,'off','bad')
        self.api.leases[0]['ip']='192.0.2.129'
        with self.assertRaisesRegex(Denied,'Too many'):
            self.app.change('192.0.2.129',self.token,'off','correct master password')
    def test_ip_reassigned_during_write_still_targets_original_mac(self):
        original=self.api.call
        def call(path,data=None):
            if path=='/clients/update':self.api.leases[0]['mac']='02:12:34:56:78:90'
            return original(path,data)
        self.api.call=call
        self.app.change(IP,self.token,'off','correct master password')
        self.assertEqual(self.api.mutations[0]['data']['ids'],[MAC])
        self.assertIsNone(self.app.client(IP))
        self.assertEqual(current_profile(self.app.client_for_mac(MAC)),'off')
    def test_existing_ip_based_override_blocks_changes(self):
        self.api.other['ids']=[IP]
        with self.assertRaisesRegex(Denied,'IP-based client'):self.app.change(IP,self.token,'family','')
        self.assertEqual(self.api.mutations,[])
    def test_expired_browser_cookie_rejected(self):
        with self.app.db() as db:
            db.execute('UPDATE sessions SET expires=0 WHERE token=?',(self.digest,))
        with self.assertRaises(Denied):self.app.device(IP,self.token)
    def test_fresh_session_does_not_reuse_another_devices_cookie(self):
        self.api.leases[0]['mac']='02:12:34:56:78:90'
        newtoken=self.app.session(IP,self.token)
        self.assertNotEqual(newtoken,self.token)
        self.app.device(IP,newtoken)


    def test_actual_neighbor_parser_matches_lease_mac(self):
        with patch('dashboard.subprocess.check_output',return_value=json.dumps([dict(dst=IP,lladdr=MAC,state=['REACHABLE'])]).encode()):
            App.neighbor(self.app,IP,MAC)
        with patch('dashboard.subprocess.check_output',return_value=json.dumps([dict(dst=IP,lladdr='02:12:34:56:78:90',state=['REACHABLE'])]).encode()):
            with self.assertRaises(Denied):App.neighbor(self.app,IP,MAC)
    def test_change_aborts_when_lease_changes_before_api_mutation(self):
        original=self.app.device
        calls=[]
        def device(ip,token):
            calls.append(ip)
            if len(calls)==2:self.api.leases[0]['mac']='02:12:34:56:78:90'
            return original(ip,token)
        self.app.device=device
        with self.assertRaises(Denied):self.app.change(IP,self.token,'off','correct master password')
        self.assertEqual(self.api.mutations,[])

class DefaultProfileTests(unittest.TestCase):
    setUp = Tests.setUp
    proof = Tests.proof
    def test_family_is_inferred_from_actual_global_flags(self):
        self.assertEqual(self.app.default_profile(),'family')
    def test_standard_default(self):
        self.api.default_parental=False;self.api.default_search=False
        self.assertEqual(self.app.default_profile(),'standard')
    def test_protection_disabled_is_off(self):
        self.api.protected=False
        self.assertEqual(self.app.default_profile(),'off')
    def test_safe_search_engines_do_not_enforce_when_disabled(self):
        self.api.search_engines=False
        self.assertEqual(self.app.default_profile(),'custom')
    def test_safe_search_disabled_is_custom(self):
        self.api.default_search=False
        self.assertEqual(self.app.default_profile(),'custom')

if __name__ == '__main__': unittest.main()
