import copy,unittest
import test_dashboard as fixture
from dashboard import Denied,profile_data
class DNSStatus(unittest.TestCase):
 setUp=fixture.Tests.setUp
 proof=fixture.Tests.proof
 def test_active_requires_dns_proof_and_running_filtering_and_is_read_only(self):
  self.api.client=profile_data(fixture.BASE,'family');before=copy.deepcopy(self.api.client)
  self.assertEqual(self.app.dns_status(fixture.IP,self.token),dict(state='active',profile='family'))
  self.assertEqual(self.api.client,before);self.assertEqual(self.api.mutations,[])
  self.api.query=[]
  with self.assertRaises(Denied):self.app.dns_status(fixture.IP,self.token)
 def test_global_pause_and_missing_filters_cannot_report_active(self):
  for key in ['protected','filters','queries']:
   setattr(self.api,key,False)
   with self.assertRaises(Denied):self.app.dns_status(fixture.IP,self.token)
   setattr(self.api,key,True)
 def test_off_is_a_valid_applied_profile_not_a_filtering_failure(self):
  self.api.client=profile_data(fixture.BASE,'off')
  self.assertEqual(self.app.dns_status(fixture.IP,self.token)['profile'],'off')
 def test_invalid_browser_cannot_read_status(self):
  with self.assertRaises(Denied):self.app.dns_status(fixture.IP,'wrong token')
