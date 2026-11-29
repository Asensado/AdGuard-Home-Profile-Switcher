import time,unittest
import test_dashboard as fixture
from dashboard import Denied,password_hash
IP,MAC=fixture.IP,fixture.MAC
class RememberMaster(unittest.TestCase):
 setUp=fixture.Tests.setUp
 proof=fixture.Tests.proof
 def grant(self):
  self.app.change(IP,self.token,'standard','correct master password',True)
  self.proof()
 def test_opt_in_requires_correct_password_and_successful_profile_change(self):
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','wrong',True)
  self.assertFalse(self.app.master_remembered(self.digest))
  self.grant();self.assertTrue(self.app.master_remembered(self.digest))
  self.app.change(IP,self.token,'off','')
 def test_remember_does_not_apply_to_other_browser_on_same_device(self):
  self.grant();other=self.app.session(IP);digest=self.app.device(IP,other)
  self.assertFalse(self.app.master_remembered(digest))
  with self.assertRaises(Denied):self.app.change(IP,other,'off','')
 def rotate(self):
  with self.app.db() as db:db.execute('UPDATE security SET verifier=?',(password_hash('changed master'),))
 def test_expiry_password_rotation_and_forget_relock(self):
  self.grant()
  with self.app.db() as db:db.execute('UPDATE remembered_master SET expires=?',(time.time()-1,))
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','')
  self.proof();self.grant();self.rotate()
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','')
 def test_forget_is_browser_only_and_does_not_change_dns_profile(self):
  self.grant();mutations=len(self.api.mutations);self.app.forget_master(IP,self.token)
  self.assertEqual(len(self.api.mutations),mutations)
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','')
 def test_remembered_access_still_requires_current_device_and_fresh_dns_proof(self):
  self.grant();self.api.query=[]
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','')
  self.proof();self.api.leases[0]['mac']='02:12:34:56:78:90'
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','')
 def test_failed_write_cannot_remember_master_access(self):
  self.api.bad_readback=True
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','correct master password',True)
  self.assertFalse(self.app.master_remembered(self.digest))
 def test_admin_revocation_removes_remembered_access(self):
  self.grant();self.app.revoke(MAC)
  self.assertFalse(self.app.master_remembered(self.digest))
 def test_opt_in_is_boolean_and_extending_requires_password(self):
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','correct master password','yes')
  self.grant()
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','',True)
 def test_no_opt_in_means_password_still_required_next_time(self):
  self.app.change(IP,self.token,'standard','correct master password');self.proof()
  self.assertFalse(self.app.master_remembered(self.digest))
  with self.assertRaises(Denied):self.app.change(IP,self.token,'off','')
