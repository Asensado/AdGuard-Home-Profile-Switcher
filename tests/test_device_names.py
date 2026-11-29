import copy,json,unittest
from unittest.mock import patch
import test_dashboard as fixture
BASE,MAC,IP=fixture.BASE,fixture.MAC,fixture.IP
from dashboard import Denied,profile_data
class Names(unittest.TestCase):
 setUp=fixture.Tests.setUp
 proof=fixture.Tests.proof
 def test_rename_only_own_mac_and_preserve_all_protection_settings(self):
  for profile in ['family','standard','off']:
   self.api.client=profile_data(BASE,profile);before=copy.deepcopy(self.api.client);other=copy.deepcopy(self.api.other)
   self.proof();self.app.rename(IP,self.token,'My '+profile+' device')
   self.assertEqual(self.api.client,{**before,'name':'My '+profile+' device'})
   self.assertEqual(self.api.other,other)
 def test_new_name_keeps_inherited_policy_and_dynamic_addressing(self):
  self.api.client=None;before=copy.deepcopy(self.api.leases)
  self.app.rename(IP,self.token,'New phone')
  self.assertEqual(self.api.client['name'],'New phone');self.assertEqual(self.api.client['ids'],[MAC])
  self.assertTrue(self.api.client['use_global_settings']);self.assertEqual(self.api.leases,before)
 def test_duplicate_other_name_rejected(self):
  with self.assertRaisesRegex(Denied,'already used'):self.app.rename(IP,self.token,'other')
  self.assertEqual(self.api.mutations,[])
 def test_invalid_names_rejected(self):
  for name in ['', ' ', 'a'*65, 'bad\nname','bad\0name','dnsdash-reserved']:
   with self.assertRaises(Denied):self.app.rename(IP,self.token,name)
  self.assertEqual(self.api.mutations,[])
 def test_no_dns_or_invalid_session_blocks_rename(self):
  self.api.query=[]
  with self.assertRaises(Denied):self.app.rename(IP,self.token,'No proof')
  with self.assertRaises(Denied):self.app.rename(IP,'bad','No session')
  self.assertEqual(self.api.mutations,[])
 def test_readonly_blocks_rename(self):
  self.app.config['writes_enabled']=False
  with self.assertRaises(Denied):self.app.rename(IP,self.token,'Read only')
  self.assertEqual(self.api.mutations,[])
 def test_api_readback_failure_restores_original_name_and_profile(self):
  self.api.client=profile_data(BASE,'off');before=copy.deepcopy(self.api.client);self.api.bad_readback=True
  with self.assertRaisesRegex(Denied,'restored'):self.app.rename(IP,self.token,'Failed rename')
  self.assertEqual(self.api.client,before)
 def test_lease_change_before_write_rejected(self):
  device=self.app.device;calls=0
  def changed(ip,token):
   nonlocal calls
   calls+=1
   if calls==2:self.api.leases[0]['mac']='02:12:34:56:78:90'
   return device(ip,token)
  with patch.object(self.app,'device',side_effect=changed):
   with self.assertRaises(Denied):self.app.rename(IP,self.token,'Wrong device')
  self.assertEqual(self.api.mutations,[])
 def test_generated_client_name_displays_dhcp_name(self):
  c=copy.deepcopy(BASE);c['name']='dnsdash-internal'
  self.assertEqual(self.app.display_name(MAC,c),'Example laptop')
