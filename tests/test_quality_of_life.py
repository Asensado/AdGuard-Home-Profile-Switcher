import copy,json,time,unittest,urllib.parse
from unittest.mock import patch
import test_dashboard as fixture
from dashboard import App,Denied,profile_data
from quality_of_life import QoL,domain_name,protection
IP,MAC=fixture.IP,fixture.MAC
class QoLTests(unittest.TestCase):
 setUp=fixture.Tests.setUp
 proof=fixture.Tests.proof
 def temporary(self,profile='off',duration=900):
  self.proof();self.app.change(IP,self.token,profile,'correct master password',duration=duration)
 def expire(self,app=None):
  app=app or self.app
  with app.db() as db:db.execute('UPDATE temporary_profiles SET expires=?',(time.time()-1,))
  app.qol.expire_due()
 def test_duration_validated_and_protected_downgrade_requires_master(self):
  for duration in [True,1,-5,'900',604800]:
   with self.assertRaises(Denied):self.app.change(IP,self.token,'off','correct master password',duration=duration)
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','',duration=900)
  self.assertEqual(self.api.mutations,[]);self.assertIsNone(self.app.qol.row(MAC))
 def test_expiry_restores_previous_settings_only_for_target_and_preserves_name(self):
  other=copy.deepcopy(self.api.other);self.temporary();self.proof();self.app.rename(IP,self.token,'New label')
  self.expire();self.assertEqual(protection(self.api.client),{'use_global_settings':True})
  self.assertEqual(self.api.client['name'],'New label');self.assertEqual(self.api.other,other)
  self.assertIsNone(self.app.qol.status(MAC));self.assertEqual(self.app.qol.history(MAC)[0]['kind'],'profile_restored')
 def test_custom_previous_profile_and_unrelated_settings_are_preserved(self):
  self.api.client=profile_data(fixture.BASE,'standard');self.api.client['blocked_services']=['custom-service']
  previous=protection(self.api.client);self.temporary()
  self.api.client['upstreams']=['https://new.example/dns-query'];self.expire()
  self.assertEqual(protection(self.api.client),previous);self.assertEqual(self.api.client['upstreams'],['https://new.example/dns-query'])
 def test_restart_resumes_expired_timer_without_device_connected(self):
  self.temporary();app=App(self.config,self.temp.name,self.api);self.api.leases=[]
  self.expire(app);self.assertTrue(self.api.client['use_global_settings'])
 def test_second_temporary_choice_keeps_original_baseline(self):
  self.temporary('off');baseline=self.app.qol.row(MAC)[0];self.temporary('standard',3600)
  self.assertEqual(self.app.qol.row(MAC)[0],baseline)
  self.assertAlmostEqual(self.app.qol.status(MAC)['expires']-time.time(),3600,delta=1)
  self.expire();self.assertTrue(self.api.client['use_global_settings'])
 def test_permanent_choice_cancels_timer(self):
  self.temporary();self.proof();self.app.change(IP,self.token,'standard','correct master password')
  self.assertIsNone(self.app.qol.row(MAC));self.expire();self.assertEqual(protection(self.api.client),protection(profile_data(fixture.BASE,'standard')))
 def test_failed_change_restores_prior_timer(self):
  self.temporary();prior=self.app.qol.row(MAC);self.api.mutations=[];self.api.bad_readback=True;self.proof()
  with self.assertRaises(Denied):self.app.change(IP,self.token,'standard','correct master password',duration=3600)
  self.assertEqual(self.app.qol.row(MAC),prior)
 def test_admin_profile_edit_or_client_deletion_is_never_overwritten(self):
  self.temporary();self.api.client=profile_data(self.api.client,'standard');mutations=len(self.api.mutations);self.expire()
  self.assertEqual(len(self.api.mutations),mutations);self.assertEqual(self.app.qol.history(MAC)[0]['kind'],'restore_skipped')
  self.temporary();self.api.client=None;self.expire();self.assertIsNone(self.api.client)
 def test_inherited_default_restore_does_not_require_reservation(self):
  self.api.client=None;self.temporary();self.expire()
  self.assertTrue(self.api.client['use_global_settings']);self.assertEqual(self.api.client['ids'],[MAC])
 def test_lost_restore_response_recovers_idempotently(self):
  self.temporary();original=self.api.call;failed=False
  def call(path,data=None):
   nonlocal failed
   result=original(path,data)
   if path=='/clients/update' and not failed:failed=True;raise OSError('Lost response')
   return result
  with patch.object(self.api,'call',side_effect=call):self.expire()
  self.assertIsNotNone(self.app.qol.row(MAC));self.app.qol.expire_due();self.assertIsNone(self.app.qol.row(MAC))
  self.assertTrue(self.api.client['use_global_settings'])
 def test_manual_restore_requires_device_and_fresh_proof(self):
  self.temporary();self.api.query=[]
  with self.assertRaises(Denied):self.app.restore_profile(IP,self.token)
  self.proof();self.app.restore_profile(IP,self.token);self.assertTrue(self.api.client['use_global_settings'])
 def test_read_only_worker_does_not_restore_until_writes_enabled(self):
  self.temporary();self.app.config['writes_enabled']=False;self.expire();self.assertIsNotNone(self.app.qol.row(MAC))
  self.app.config['writes_enabled']=True;self.app.qol.expire_due();self.assertIsNone(self.app.qol.row(MAC))
 def test_activity_is_device_scoped_bounded_and_not_raw_snapshots(self):
  self.app.qol.event('02:11:22:33:44:55','private','Other device')
  for n in range(110):self.app.qol.event(MAC,'profile_changed','Change '+str(n))
  rows=self.app.history(IP,self.token);self.assertEqual(len(rows),30);self.assertEqual(rows[0]['message'],'Change 109')
  self.assertNotIn('Other device',json.dumps(rows));self.assertNotIn('before',json.dumps(rows))
  with self.app.db() as db:self.assertEqual(db.execute('select count(*) from activity where mac=?',(MAC,)).fetchone()[0],100)
 def test_history_rejects_invalid_session(self):
  with self.assertRaises(Denied):self.app.history(IP,'wrong')
 def test_domain_validation_and_idna(self):
  self.assertEqual(domain_name(' ExAmPlE.com. '),'example.com');self.assertEqual(domain_name('bücher.de'),'xn--bcher-kva.de')
  for value in ['http://example.com/a','example.com/path','localhost','127.0.0.1','bad..com','example.com&client=other','a'*64+'.com',None]:
   with self.assertRaises(ValueError):domain_name(value)
 def test_site_check_is_own_client_ipv4_ipv6_and_read_only(self):
  original=self.api.call;calls=[]
  def call(path,data=None):
   if path.startswith('/filtering/check_host?'):
    args=urllib.parse.parse_qs(urllib.parse.urlsplit(path).query);calls.append(args)
    return {'reason':'FilteredParental','rules':[]}
   return original(path,data)
  with patch.object(self.api,'call',side_effect=call):result=self.app.check_site(IP,self.token,'example.com')
  self.assertEqual([c['qtype'][0] for c in calls],['A','AAAA']);self.assertTrue(all(c['client']==[IP] for c in calls))
  self.assertTrue(all(r['blocked'] for r in result['results']));self.assertEqual(self.api.mutations,[])
  self.assertEqual(self.app.qol.history(MAC),[])
 def test_site_check_rejects_missing_proof_and_unknown_reason_not_safe(self):
  self.api.query=[]
  with self.assertRaises(Denied):self.app.check_site(IP,self.token,'example.com')
  self.proof();original=self.api.call
  def call(path,data=None):return {'reason':'NewUnknownReason'} if path.startswith('/filtering/check_host?') else original(path,data)
  with patch.object(self.api,'call',side_effect=call):result=self.app.check_site(IP,self.token,'example.com')
  self.assertIsNone(result['results'][0]['blocked'])
