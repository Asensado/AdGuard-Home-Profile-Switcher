import ssl,subprocess,tempfile,unittest
from pathlib import Path
from tls_support import load_context
class TLSPolicy(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.temp=tempfile.TemporaryDirectory();cls.cert=Path(cls.temp.name)/'certificate.pem';cls.key=Path(cls.temp.name)/'private.key'
  subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','2','-keyout',str(cls.key),'-out',str(cls.cert),'-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 @classmethod
 def tearDownClass(cls):cls.temp.cleanup()
 def setUp(self):self.key.chmod(0o600);self.config=dict(tls_cert=str(self.cert),tls_key=str(self.key),origin='https://127.0.0.1:8443')
 def test_valid_pair_and_san_and_minimum_tls(self):self.assertGreaterEqual(load_context(self.config).minimum_version,ssl.TLSVersion.TLSv1_2)
 def test_wrong_ip_and_dns_hostname_rejected(self):
  for origin in ['https://127.0.0.2:8443','https://wrong.example:8443']:
   with self.assertRaises(ValueError):load_context(dict(self.config,origin=origin))
 def test_private_key_must_not_be_world_readable_or_group_writable(self):
  for mode in [0o644,0o660,0o666]:
   self.key.chmod(mode)
   with self.assertRaises(ValueError):load_context(self.config)
