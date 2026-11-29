#!/usr/bin/env python3
"""Explicit loopback-only UI demo: synthetic API/identities, never contact real AdGuard."""
import argparse,hashlib,json,sys,tempfile,time,urllib.parse
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tests'))
from dashboard import App,Handler,Server,password_hash
from test_dashboard import FakeAPI
from version import VERSION,CHANNEL,RELEASES_URL
class DemoAPI(FakeAPI):
 def call(self,path,data=None):
  if path.startswith('/querylog?'):
   name=urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)['search'][0]
   return {'data':[{'question':{'name':name},'client':'127.0.0.1'}]}
  if path.startswith('/filtering/check_host?'):return {'reason':'FilteredBlackList','rules':[{'filter_list_id':1}]}
  if path=='/filtering/status':return {'enabled':True,'filters':[{'id':1,'name':'Example ad blocklist','enabled':True,'rules_count':100}]}
  return super().call(path,data)
class DemoApp(App):
 def session(self,ip,existing=''):
  token=super().session(ip,existing)
  # Demo convenience only: automatically authorized synthetic admin session.
  # This module cannot be started by the installed production systemd service.
  with self.db() as db:db.execute('INSERT OR REPLACE INTO admin_sessions VALUES (?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),time.time()+900,hashlib.sha256(self.master_hash().encode()).hexdigest()))
  return token
class DemoHandler(Handler):
 def reply(self,status,body,content='application/json',extra=None):
  if content.startswith('text/html') and isinstance(body,bytes):
   body=body.replace(b'<main>',b'<main><p class="notice">Demo data only. No live devices, DNS or passwords are changed.</p>')
  return super().reply(status,body,content,extra)
def main():
 parser=argparse.ArgumentParser();parser.add_argument('--port',type=int,default=8099);parser.add_argument('--initial',action='store_true');args=parser.parse_args()
 api=DemoAPI();api.client['name']='Example laptop';api.leases[0].update(ip='127.0.0.1',hostname='Example laptop')
 api.other.update(name='Example phone',ids=['02:11:22:33:44:55'])
 with tempfile.TemporaryDirectory(prefix='profile-switcher-demo-') as state:
  config=dict(lan_cidr='127.0.0.0/8',excluded_ips=[],writes_enabled=True,development_http=True,origin=f'http://127.0.0.1:{args.port}',dhcp_interface='eth0')
  app=DemoApp(config,state,api);app.neighbor=lambda *a:None
  with app.db() as db:db.execute('UPDATE security SET verifier=?,initial=?,bootstrap_digest=?',(password_hash('password' if args.initial else 'demo-password-only'),int(args.initial),hashlib.sha256(b'demo-setup-code').hexdigest()))
  app.releases.status=lambda:dict(version=VERSION,channel=CHANNEL,checked=True,url=RELEASES_URL,available=None)
  server=Server(('127.0.0.1',args.port),DemoHandler);server.app=app;server.tls=None
  print(f'Synthetic loopback demo: http://127.0.0.1:{args.port}/',flush=True)
  try:server.serve_forever()
  except KeyboardInterrupt:pass
  finally:server.server_close()
if __name__=='__main__':main()
