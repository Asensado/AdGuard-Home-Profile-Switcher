"""Failure injection uses disposable directories and mocked service controls only."""
import contextlib,copy,json,os,sqlite3,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import update
from dashboard import profile_data,current_profile,App,Denied,ENGINES
import test_dashboard as fixture
class Features(unittest.TestCase):
 setUp=fixture.Tests.setUp
 proof=fixture.Tests.proof
 def test_verse_preferences_are_admin_only_persistent_and_independent(self):
  self.assertTrue(self.app.preferences()['show_verses'])
  with self.assertRaises(Denied):self.app.set_preferences(fixture.IP,self.token,True,False)
  self.app.admin_login(fixture.IP,self.token,'correct master password')
  self.app.set_preferences(fixture.IP,self.token,True,False)
  self.assertEqual(App(self.config,self.temp.name,self.api).preferences(),{'show_footer':True,'show_verses':False})
  self.app.set_preferences(fixture.IP,self.token,False,True)
  self.assertEqual(self.app.preferences(),{'show_footer':False,'show_verses':True})
  for bad in (0,1,'false',[]):
   with self.assertRaises(Denied):self.app.set_preferences(fixture.IP,self.token,True,bad)
 def test_old_family_without_safesearch_is_custom_and_selection_repairs_only_self(self):
  old=profile_data(fixture.BASE,'family');old['safe_search']['enabled']=False;self.api.client=old;other=copy.deepcopy(self.api.other)
  self.assertEqual(current_profile(old),'custom');self.app.change(fixture.IP,self.token,'family','')
  self.assertEqual(current_profile(self.api.client),'family');self.assertEqual(other,self.api.other)
 def test_incomplete_safesearch_is_not_reported_as_family(self):
  for engine in ENGINES:
   client=profile_data(fixture.BASE,'family');client['safe_search'][engine]=False
   self.assertEqual(current_profile(client),'custom')
 def test_migration_preserves_footer(self):
  with self.app.db() as db:db.execute('DROP TABLE appearance');db.execute('UPDATE preferences SET show_footer=0')
  self.assertEqual(App(self.config,self.temp.name,self.api).preferences(),{'show_footer':False,'show_verses':True})
class ConsoleUpdate(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
  self.app=self.root/'app';self.config=self.root/'config';self.state=self.root/'state';self.backups=self.root/'backups'
  for p in (self.app,self.config,self.state,self.backups):p.mkdir(mode=0o700)
  (self.app/'version.py').write_text("VERSION='0.1.0'\n");(self.app/'dashboard.py').write_text('# original\n')
  (self.config/'config.json').write_text('{"secret":"keep-private"}');self.unit=self.root/'unit';self.unit.write_text('unchanged unit')
  with contextlib.closing(sqlite3.connect(self.state/'state.sqlite')) as db, db:
   for table in ('admin_sessions','remembered_master','sessions','challenges'):
    db.execute('CREATE TABLE '+table+' (value TEXT)');db.execute('INSERT INTO '+table+" VALUES ('permission')")
   db.execute('CREATE TABLE profiles (value TEXT)');db.execute("INSERT INTO profiles VALUES ('current profile')")
  self.new=self.root/'new.py';self.new.write_text("VERSION='0.1.1'\n");self.files={'version.py':self.new,'dashboard.py':self.new};self.actions=[]
  patches={'APP':self.app,'CONFIG':self.config,'STATE':self.state,'BACKUPS':self.backups,'trusted':lambda p,**kw:Path(p),'verified_unit':lambda *a:self.unit,'active':lambda:bool(self.actions and self.actions[-1]=='start') if self.actions else True,'control':lambda a:self.actions.append(a),'preflight':lambda *a:None,'wait_healthy':lambda *a:None}
  for key,value in patches.items():
   p=patch.object(update,key,value);p.start();self.addCleanup(p.stop)
 def deploy(self):update.deploy(self.files,{},'0.1.0','0.1.1')
 def preserved(self):
  with contextlib.closing(sqlite3.connect(self.state/'state.sqlite')) as db, db:self.assertEqual(db.execute('SELECT value FROM profiles').fetchone()[0],'current profile')
  self.assertEqual(json.loads((self.config/'config.json').read_text())['secret'],'keep-private')
 def test_success_private_backup_revoke_permissions_preserve_profiles(self):
  self.deploy();self.assertIn('0.1.1',(self.app/'version.py').read_text());self.preserved();backup=next(self.backups.iterdir())
  self.assertEqual(backup.stat().st_mode&0o777,0o700);self.assertTrue((backup/'complete.json').is_file());self.assertIn('0.1.0',(backup/'app/version.py').read_text())
  with contextlib.closing(sqlite3.connect(self.state/'state.sqlite')) as db, db:self.assertEqual(db.execute('SELECT count(*) FROM sessions').fetchone()[0],0)
 def test_explicit_code_rollback_preserves_newer_device_and_security_state(self):
  (self.app/'version.py').write_text("VERSION='0.1.1'\n");self.new.write_text("VERSION='0.1.0'\n")
  update.deploy(self.files,{},'0.1.1','0.1.0',rollback_of='synthetic-backup')
  self.assertIn('0.1.0',(self.app/'version.py').read_text());self.preserved()
 def test_corrupt_database_refused_before_code_swap(self):
  (self.state/'state.sqlite').write_bytes(b'not a database')
  with self.assertRaises(sqlite3.DatabaseError):self.deploy()
  self.assertIn('0.1.0',(self.app/'version.py').read_text())
 def test_failed_preflight_restarts_old_without_swap(self):
  with patch.object(update,'preflight',side_effect=RuntimeError('candidate fails')):
   with self.assertRaises(RuntimeError):self.deploy()
  self.assertIn('0.1.0',(self.app/'version.py').read_text());self.assertEqual(self.actions[-1],'start');self.preserved()
 def test_failed_health_restores_code_preserves_state(self):
  versions=[]
  def health(config,version):
   versions.append(version)
   if version=='0.1.1':raise update.Unsafe('health failure')
  with patch.object(update,'wait_healthy',side_effect=health):
   with self.assertRaises(update.Unsafe):self.deploy()
  self.assertEqual(versions,['0.1.1','0.1.0']);self.assertIn('0.1.0',(self.app/'version.py').read_text());self.preserved()
 def test_rename_failure_restores_old_directory(self):
  original=os.rename
  def rename(src,dst):
   if Path(src).name.startswith('.profile-switcher-stage-'):raise OSError('injected failure')
   return original(src,dst)
  with patch.object(update.os,'rename',side_effect=rename):
   with self.assertRaises(OSError):self.deploy()
  self.assertIn('0.1.0',(self.app/'version.py').read_text());self.preserved()
 def test_backup_failure_never_swaps(self):
  with patch.object(update.shutil,'copytree',side_effect=OSError('backup failed')):
   with self.assertRaises(OSError):self.deploy()
  self.assertIn('0.1.0',(self.app/'version.py').read_text());self.preserved()
 def test_low_disk_refused_before_stop(self):
  with patch.object(update.shutil,'disk_usage',return_value=type('Disk',(),{'free':0})()):
   with self.assertRaises(update.Unsafe):self.deploy()
  self.assertEqual(self.actions,[])
 def test_inactive_service_refused_before_stop(self):
  with patch.object(update,'active',return_value=False):
   with self.assertRaises(update.Unsafe):self.deploy()
  self.assertEqual(self.actions,[])
 def test_private_backup_refuses_links(self):
  (self.state/'link').symlink_to(self.new)
  with self.assertRaises(update.Unsafe):self.deploy()
  self.assertIn('0.1.0',(self.app/'version.py').read_text())
 def test_version_parse_never_executes_source(self):
  (self.app/'version.py').write_text("raise RuntimeError('never execute')\nVERSION='0.1.1'\n")
  self.assertEqual(update.read_version(self.app),'0.1.1')
 def test_unknown_future_version_refused(self):
  (self.app/'version.py').write_text("VERSION='99.0.0'\n")
  with self.assertRaises(update.Unsafe):update.read_version(self.app)
class Trust(unittest.TestCase):
 def test_writable_parent_or_nonroot_source_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'file';p.write_text('safe')
   with self.assertRaises(update.Unsafe):update.trusted(p)
 def test_source_symlink_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'file';p.symlink_to('/etc/passwd')
   with self.assertRaises(update.Unsafe):update.trusted(p)
