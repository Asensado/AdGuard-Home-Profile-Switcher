import unittest
import test_dashboard as fixture
from dashboard import Denied
class ClearHistory(unittest.TestCase):
 setUp=fixture.Tests.setUp
 proof=fixture.Tests.proof
 def test_clear_only_own_activity_and_keep_profile_timers_and_logs(self):
  self.app.qol.event(fixture.MAC,'profile_changed','Own')
  self.app.qol.event('02:11:22:33:44:55','profile_changed','Other')
  before=self.api.client.copy();query=list(self.api.query)
  self.app.clear_history(fixture.IP,self.token)
  self.assertEqual(self.app.history(fixture.IP,self.token),[])
  self.assertEqual(len(self.app.qol.history('02:11:22:33:44:55')),1)
  self.assertEqual(self.api.client,before);self.assertEqual(self.api.query,query);self.assertEqual(self.api.mutations,[])
 def test_clear_requires_valid_device_and_fresh_proof(self):
  self.app.qol.event(fixture.MAC,'renamed','Own')
  with self.assertRaises(Denied):self.app.clear_history(fixture.IP,'wrong')
  self.api.query=[]
  with self.assertRaises(Denied):self.app.clear_history(fixture.IP,self.token)
  self.assertEqual(len(self.app.qol.history(fixture.MAC)),1)
 def test_read_only_cannot_clear_activity(self):
  self.app.qol.event(fixture.MAC,'renamed','Own');self.app.config['writes_enabled']=False
  with self.assertRaises(Denied):self.app.clear_history(fixture.IP,self.token)
  self.assertEqual(len(self.app.qol.history(fixture.MAC)),1)
