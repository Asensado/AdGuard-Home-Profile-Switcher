"""Device-scoped timers, activity summaries and filtering explanations."""
import copy,json,logging,re,threading,time,urllib.parse
KEYS=('use_global_settings','filtering_enabled','safebrowsing_enabled','parental_enabled','safe_search','use_global_blocked_services','blocked_services')
def protection(client):
 if client is None or client.get('use_global_settings',True):return {'use_global_settings':True}
 return {k:copy.deepcopy(client.get(k)) for k in KEYS}
def domain_name(value):
 if not isinstance(value,str):raise ValueError('Enter a domain such as example.com.')
 try:name=value.strip().rstrip('.').encode('idna').decode('ascii').lower()
 except UnicodeError:raise ValueError('Enter a valid domain name.') from None
 if len(name)>253 or '.' not in name or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',label) for label in name.split('.')) or name.split('.')[-1].isdigit():raise ValueError('Enter only a domain such as example.com, without a URL, path or IP address.')
 return name
class QoL:
 def __init__(self,app):
  self.app=app;self.started=False
  with app.db() as db:db.executescript('''CREATE TABLE IF NOT EXISTS temporary_profiles(mac TEXT PRIMARY KEY,before TEXT NOT NULL,applied TEXT NOT NULL,expires REAL NOT NULL);
   CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY AUTOINCREMENT,mac TEXT NOT NULL,ts REAL NOT NULL,kind TEXT NOT NULL,message TEXT NOT NULL);
   CREATE INDEX IF NOT EXISTS activity_device ON activity(mac,id);''')
 def event(self,mac,kind,message):
  try:
   with self.app.db() as db:
    db.execute('INSERT INTO activity(mac,ts,kind,message) VALUES (?,?,?,?)',(mac,time.time(),kind,message[:240]))
    db.execute('DELETE FROM activity WHERE ts<?',(time.time()-14*86400,))
    db.execute('DELETE FROM activity WHERE mac=? AND id NOT IN (SELECT id FROM activity WHERE mac=? ORDER BY id DESC LIMIT 100)',(mac,mac))
  except Exception:logging.warning('Could not save device activity summary')
 def history(self,mac):
  with self.app.db() as db:rows=db.execute('SELECT ts,kind,message FROM activity WHERE mac=? AND ts>=? ORDER BY id DESC LIMIT 30',(mac,time.time()-14*86400)).fetchall()
  return [dict(time=r[0],kind=r[1],message=r[2]) for r in rows]
 def row(self,mac):
  with self.app.db() as db:return db.execute('SELECT before,applied,expires FROM temporary_profiles WHERE mac=?',(mac,)).fetchone()
 def status(self,mac):
  from dashboard import current_profile
  row=self.row(mac)
  if not row:return None
  before=json.loads(row[0]);label='default' if before.get('use_global_settings') else current_profile(before)
  return dict(expires=row[2],returns_to=label)
 def prepare(self,mac,old,new,duration):
  previous=self.row(mac)
  with self.app.db() as db:
   if duration:
    baseline=previous[0] if previous else json.dumps(protection(old))
    db.execute('INSERT OR REPLACE INTO temporary_profiles VALUES (?,?,?,?)',(mac,baseline,json.dumps(protection(new)),time.time()+duration))
  return previous
 def undo_prepare(self,mac,previous):
  with self.app.db() as db:
   if previous:db.execute('INSERT OR REPLACE INTO temporary_profiles VALUES (?,?,?,?)',(mac,*previous))
   else:db.execute('DELETE FROM temporary_profiles WHERE mac=?',(mac,))
 def restore(self,mac,automatic=True):
  with self.app.lock:
   if not self.app.config.get('writes_enabled') or self.app.password_initial():return False
   row=self.row(mac)
   if not row:return True
   baseline,applied=json.loads(row[0]),json.loads(row[1]);current=self.app.client_for_mac(mac)
   actual=protection(current)
   if current is None or actual not in (baseline,applied):
    with self.app.db() as db:db.execute('DELETE FROM temporary_profiles WHERE mac=?',(mac,))
    self.event(mac,'restore_skipped','Temporary profile ended without overwriting settings changed outside the dashboard.')
    return True
   if actual!=baseline:
    restored=copy.deepcopy(current);restored.update(baseline)
    for key in ('whois_info','disallowed','disallowed_rule'):restored.pop(key,None)
    self.app.api.call('/clients/update',dict(name=current['name'],data=restored))
    readback=self.app.client_for_mac(mac)
    if readback is None or protection(readback)!=baseline:raise RuntimeError('Temporary profile restore readback failed')
   with self.app.db() as db:db.execute('DELETE FROM temporary_profiles WHERE mac=?',(mac,))
   self.event(mac,'profile_restored','Previous protection settings restored'+(' automatically.' if automatic else ' on request.'))
   return True
 def expire_due(self):
  with self.app.lock:
   if not self.app.config.get('writes_enabled') or self.app.password_initial():return
   with self.app.db() as db:rows=db.execute('SELECT mac FROM temporary_profiles WHERE expires<=?',(time.time(),)).fetchall()
   for (mac,) in rows:
    try:self.restore(mac)
    except Exception:logging.warning('Temporary profile restore will retry for MAC %s',mac)
 def start(self):
  if self.started:return
  self.started=True
  def recover():
   while True:
    try:self.expire_due()
    except Exception:logging.warning('Temporary profile recovery check will retry')
    time.sleep(5)
  threading.Thread(target=recover,daemon=True,name='profile-recovery').start()
 def explain(self,ip,name):
  filters=self.app.api.call('/filtering/status')
  names={str(f.get('id')):str(f.get('name') or 'Blocklist')[:120] for f in (filters.get('filters') or [])+(filters.get('whitelist_filters') or [])}
  names['0']='Custom filtering rules'
  descriptions={'FilteredBlackList':'Blocked by a blocklist or custom rule.','FilteredSafeBrowsing':'Blocked by malware/phishing protection.','FilteredParental':'Blocked by adult-content protection.','FilteredInvalid':'Blocked because this is an invalid DNS request.','FilteredSafeSearch':'SafeSearch filtering applies.','FilteredBlockedService':'Blocked by a service restriction.','NotFilteredNotFound':'No matching DNS blocking rule.','NotFilteredWhiteList':'Allowed by an exception rule.','NotFilteredError':'AdGuard could not complete the filtering check.','Rewrite':'A DNS rewrite applies.','RewriteEtcHosts':'A local hosts entry applies.','RewriteRule':'A DNS rewrite rule applies.'}
  results=[]
  for qtype in ('A','AAAA'):
   result=self.app.api.call('/filtering/check_host?'+urllib.parse.urlencode(dict(name=name,client=ip,qtype=qtype)))
   reason=result.get('reason','');known=reason in descriptions
   results.append(dict(type=qtype,reason=reason if known else 'Unknown',blocked=reason.startswith('Filtered') if known and reason!='NotFilteredError' else None,summary=descriptions.get(reason,'The filtering result could not be interpreted.'),lists=sorted({names.get(str(r.get('filter_list_id')),'Filtering rule') for r in (result.get('rules') or [])})[:5]))
  log=self.app.api.call('/querylog/config')
  return dict(domain=name,results=results,logging=dict(enabled=bool(log.get('enabled')),retention_hours=log.get('interval',0)/3600000),note='DNS-rule check for this device, not a test of website availability or every resource it uses. No settings changed.')
