#!/usr/bin/env python3
"""Run ONLY via unshare --net; no network device is moved out of the host."""
import copy,json,os,re,secrets,select,shutil,socket,struct,subprocess,sys,tempfile,threading,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from dashboard import API,App,Denied,profile_data

def run(*args):subprocess.run(args,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
if os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):raise SystemExit('Refusing: isolated network namespace required')
if {x['ifname'] for x in json.loads(subprocess.check_output(['ip','-j','link']))} != {'lo'}:raise SystemExit('Refusing: namespace must initially contain only loopback')
run('ip','link','set','lo','up')
run('ip','link','add','eth0','type','veth','peer','name','dd-client')
run('ip','link','set','eth0','up');run('ip','link','set','dd-client','up')
run('ip','addr','add','192.168.50.10/24','dev','eth0')

# Isolated upstream supplies a recognizable address, without Internet access.
upstream=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);upstream.bind(('127.0.0.1',15353));upstream.settimeout(.2)
stop=threading.Event()
def dnsstub():
 while not stop.is_set():
  try:data,peer=upstream.recvfrom(4096)
  except socket.timeout:continue
  except OSError:return
  if len(data)<12:continue
  i=12;labels=[]
  while i<len(data) and data[i]:
   size=data[i];labels.append(data[i+1:i+1+size].decode('ascii'));i+=1+size
  hostname='.'.join(labels).lower()
  i+=1
  if i+4>len(data):continue
  qtype=struct.unpack('!H',data[i:i+2])[0]
  q=data[12:i+4]
  answer=b'\xc0\x0c'+struct.pack('!HHIH',1,1,0,4)+socket.inet_aton('203.0.113.55') if qtype==1 else b''
  response=data[:2]+struct.pack('!HHHHH',0x8180,1,int(bool(answer)),0,0)+q+answer
  upstream.sendto(response,peer)
thread=threading.Thread(target=dnsstub,daemon=True);thread.start()

def checksum(data):
 total=sum(struct.unpack('!%dH'%(len(data)//2),data))
 while total>>16:total=(total&65535)+(total>>16)
 return (~total)&65535

def dhcp_send(sock,mac,xid,kind,requested=None,server=None):
 boot=struct.pack('!BBBBIHH4s4s4s4s16s64s128s',1,1,6,0,xid,0,0x8000,b'\0'*4,b'\0'*4,b'\0'*4,b'\0'*4,mac+b'\0'*10,b'\0'*64,b'\0'*128)
 options=b'\x35\x01'+bytes([kind])+b'\x3d\x07\x01'+mac+b'\x37\x04\x01\x03\x06\x33'
 if requested:options+=b'\x32\x04'+socket.inet_aton(requested)
 if server:options+=b'\x36\x04'+socket.inet_aton(server)
 payload=(boot+b'\x63\x82\x53\x63'+options+b'\xff').ljust(300,b'\0')
 udp=struct.pack('!HHHH',68,67,len(payload)+8,0)+payload
 ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),secrets.randbelow(65536),0,64,17,0,b'\0'*4,b'\xff'*4)
 ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
 sock.send(b'\xff'*6+mac+b'\x08\x00'+ip+udp)

def receive(sock,xid,kind):
 deadline=time.monotonic()+8
 while time.monotonic()<deadline:
  ready,_,_=select.select([sock],[],[],.3)
  if not ready:continue
  frame=sock.recv(65535)
  if len(frame)<14+20 or frame[12:14]!=b'\x08\x00':continue
  ip=frame[14:];ihl=(ip[0]&15)*4
  if ip[9]!=17 or len(ip)<ihl+8:continue
  sport,dport,_,_=struct.unpack('!HHHH',ip[ihl:ihl+8])
  if (sport,dport)!=(67,68):continue
  data=ip[ihl+8:]
  if len(data)<240 or data[0]!=2 or struct.unpack('!I',data[4:8])[0]!=xid:continue
  options={};i=240
  while i<len(data):
   key=data[i];i+=1
   if key==255:break
   if key==0:continue
   n=data[i];i+=1;options[key]=data[i:i+n];i+=n
  if options.get(53)!=bytes([kind]):continue
  return socket.inet_ntoa(data[16:20]),socket.inet_ntoa(options[54])
 raise RuntimeError('Timed out waiting for DHCP message '+str(kind))

def acquire(macstr,preferred=None):
 sock=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800));sock.bind(('dd-client',0));sock.setblocking(False)
 mac=bytes.fromhex(macstr.replace(':',''));xid=secrets.randbits(32)
 try:
  dhcp_send(sock,mac,xid,1,requested=preferred)
  offered,server=receive(sock,xid,2)
  dhcp_send(sock,mac,xid,3,offered,server)
  ack,_=receive(sock,xid,5)
  assert offered==ack
  run('ip','addr','add',ack+'/32','dev','dd-client')
  run('ip','neigh','replace',ack,'lladdr',macstr,'nud','permanent','dev','eth0')
  return ack
 finally:sock.close()

def dnsquery(source,hostname='blocked.example'):
 sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sock.settimeout(8);sock.bind((source,0))
 name=b''.join(bytes([len(x)])+x.encode() for x in hostname.split('.'))+b'\0'
 query=secrets.token_bytes(2)+struct.pack('!HHHHH',0x0100,1,0,0,0)+name+struct.pack('!HH',1,1)
 try:sock.sendto(query,('192.168.50.10',53));data,_=sock.recvfrom(4096)
 finally:sock.close()
 return data

# This optional integration test requires root, iproute2, PyYAML and a supplied
# AdGuard binary/config. The network namespace guards above execute BEFORE binds.
import argparse,yaml
parser=argparse.ArgumentParser()
parser.add_argument('--binary',default='/opt/AdGuardHome/AdGuardHome')
parser.add_argument('--base-config',default='/opt/AdGuardHome/AdGuardHome.yaml')
args=parser.parse_args()
with tempfile.TemporaryDirectory(prefix='profile-switcher-isolated-') as tmp:
 directory=Path(tmp);directory.chmod(0o700)
 cfg=yaml.safe_load(Path(args.base_config).read_text())
 # Remove all installation-specific users, clients, URLs, rewrites, filters and keys.
 cfg['users']=[];cfg['http_proxy']='';cfg['filters']=[];cfg['whitelist_filters']=[];cfg['user_rules']=['||blocked.example^']
 cfg['clients']={'persistent':[]}
 cfg['tls']={'enabled':False}
 cfg['http']={'address':'127.0.0.1:18081'}
 cfg['querylog']={'enabled':True,'interval':'6h','anonymize_client_ip':False}
 cfg['statistics']={'enabled':False,'interval':'24h'}
 cfg['log']={'enabled':False,'file':''}
 cfg['dns']={'bind_hosts':['192.168.50.10'],'port':53,'upstream_dns':['127.0.0.1:15353'],
             'bootstrap_dns':[],'fallback_dns':[],'upstream_mode':'load_balance','ratelimit':0,
             'cache_size':0,'cache_enabled':False,'enable_dnssec':False,'serve_plain_dns':True,
             'use_private_ptr_resolvers':False,'local_ptr_upstreams':[]}
 cfg['filtering']={'filtering_enabled':True,'protection_enabled':True,'parental_enabled':False,
                   'safebrowsing_enabled':False,'safe_search':{'enabled':False},'rewrites':[],
                   'blocking_mode':'default','blocked_response_ttl':0,'filters_update_interval':0,'safe_fs_patterns':[str(directory/'*')]}
 cfg['dhcp']={'enabled':True,'interface_name':'eth0','local_domain_name':'lan',
              'dhcpv4':{'gateway_ip':'192.168.50.1','subnet_mask':'255.255.255.0',
                        'range_start':'192.168.50.100','range_end':'192.168.50.120','lease_duration':86400},
              'dhcpv6':{'range_start':''}}
 configfile=directory/'AdGuardHome.yaml';configfile.write_text(yaml.safe_dump(cfg));configfile.chmod(0o600)
 credentials=dict(adguard_url='http://127.0.0.1:18081',adguard_user='isolated',adguard_password='unused-in-empty-namespace',
                  lan_cidr='192.168.50.0/24',excluded_ips=['192.168.50.10'],dhcp_interface='eth0',writes_enabled=True)
 api=API(credentials);log=(directory/'test.log').open('wb')
 process=subprocess.Popen([args.binary,'--config',str(configfile),'--work-dir',tmp,'--no-check-update'],stdout=log,stderr=subprocess.STDOUT)
 try:
  for attempt in range(80):
   if process.poll() is not None:raise RuntimeError('Isolated AdGuard exited; inspect compatible configuration')
   try:status=api.call('/status');break
   except Exception:time.sleep(.1)
  else:raise RuntimeError('Isolated API startup timed out')
  print('Real isolated AdGuard version:',status.get('version'))
  # Local file filter supplies a nonzero active list for dashboard preflight.
  fixture=directory/'fixture.txt';fixture.write_text('||blocked.example^\n||dnscheck-*.example.com^\n')
  try:api.call('/filtering/add_url',dict(name='Isolated fixture',url=str(fixture)))
  except json.JSONDecodeError:pass  # This version returns a plain-text add-filter receipt. Never repeat the write.
  if not any(f.get('url')==str(fixture) and f.get('rules_count',0)>0 for f in api.call('/filtering/status').get('filters') or []):raise RuntimeError('Isolated fixture filter did not load')
  a='02:aa:bb:cc:dd:01';b='02:aa:bb:cc:dd:02'
  first=acquire(a)
  base=profile_data(dict(name='Isolated client',ids=[a],tags=[],upstreams=[],ignore_querylog=False),'standard')
  api.call('/clients/add',base)
  if not dnsquery(first).endswith(socket.inet_aton('0.0.0.0')):raise RuntimeError('Real Standard MAC filtering failed')
  off=profile_data(base,'off');api.call('/clients/update',dict(name=base['name'],data=off))
  if not dnsquery(first).endswith(socket.inet_aton('203.0.113.55')):raise RuntimeError('Real Off filtering failed')
  print('PASS: real DHCP MAC selection, Standard blocking and Off upstream response.')
  app=App(credentials,directory/'state',api)
  password=secrets.token_urlsafe(24)
  with app.db() as db:db.execute('UPDATE security SET verifier=?,initial=0',(__import__('security').password_hash(password),))
  token=app.session(first);digest=app.device(first,token)
  def proof():
   name=app.challenge(digest);dnsquery(first,name)
   for _ in range(50):
    try:app.attribution(first,digest);return
    except Denied:time.sleep(.1)
   raise RuntimeError('Real query-log attribution timed out')
  proof();app.change(first,token,'standard',password,duration=900)
  if not dnsquery(first).endswith(socket.inet_aton('0.0.0.0')):raise RuntimeError('Dashboard Standard write failed')
  proof();app.rename(first,token,'Renamed isolated client')
  if app.client_for_mac(a)['ids']!=[a]:raise RuntimeError('Rename changed the device target')
  proof();result=app.check_site(first,token,'blocked.example')
  if result['results'][0]['blocked'] is not True:raise RuntimeError('Explanation disagrees with actual DNS')
  with app.db() as db:db.execute('UPDATE temporary_profiles SET expires=?',(time.time()-1,))
  restarted=App(credentials,directory/'state',api);restarted.qol.expire_due()
  if not dnsquery(first).endswith(socket.inet_aton('203.0.113.55')):raise RuntimeError('Temporary restore did not resume after restart')
  if restarted.client_for_mac(a)['name']!='Renamed isolated client':raise RuntimeError('Restore lost the display name')
  second=acquire(b)
  newtoken=app.session(second)
  if app.client_for_mac(b) is not None:raise RuntimeError('New device inherited a persistent client')
  try:app.device(second,token)
  except Denied:pass
  else:raise RuntimeError('Another device accepted the first device cookie')
  print('PASS: real DNS proof, device-only write, rename, explanation, restart restoration and second-device isolation.')
  print('Isolated integration passed. No live interfaces, DNS, DHCP or client settings changed.')
 finally:
  process.terminate()
  try:process.wait(timeout=8)
  except subprocess.TimeoutExpired:process.kill();process.wait()
  log.close();stop.set();upstream.close();thread.join(timeout=1)
