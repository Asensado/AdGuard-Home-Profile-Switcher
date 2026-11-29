"""Release identity and bounded, cached GitHub metadata; never executes updates."""
import json,re,threading,time,urllib.request
VERSION='0.1.1'
CHANNEL='beta'
REPOSITORY='Asensado/AdGuard-Home-Profile-Switcher'
RELEASES_URL='https://github.com/'+REPOSITORY+'/releases'
TAG=re.compile(r'^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([a-zA-Z0-9.-]+))?$')

def identity(tag,prerelease=False):
 match=TAG.fullmatch(tag) if isinstance(tag,str) else None
 if not match:return None
 major,minor,patch,suffix=match.groups()
 channel='beta' if prerelease or suffix else 'stable'
 if suffix and suffix.lower().startswith(('alpha','rc')):channel='release candidate' if suffix.lower().startswith('rc') else 'alpha'
 return dict(version=tag.removeprefix('v'),channel=channel,core=(int(major),int(minor),int(patch)),suffix=suffix)

def version_key(item):
 # Stable beats a prerelease with the same core; numeric prerelease components compare numerically.
 parts=tuple((0,int(p)) if p.isdigit() else (1,p.lower()) for p in (item.get('suffix') or '').split('.'))
 return (*item['core'],1 if item['channel']=='stable' else 0,parts)

def parse_releases(payload):
 if not isinstance(payload,list):raise ValueError('Unexpected GitHub release response')
 result=[]
 for row in payload[:30]:
  if not isinstance(row,dict) or row.get('draft'):continue
  item=identity(row.get('tag_name'),row.get('prerelease') is True)
  if not item:continue
  item['url']=RELEASES_URL+'/tag/'+row['tag_name'];result.append(item)
 return sorted(result,key=version_key,reverse=True)

class ReleaseCache:
 def __init__(self):self.lock=threading.Lock();self.until=0;self.data=None
 def fetch(self):
  class NoRedirect(urllib.request.HTTPRedirectHandler):
   def redirect_request(self,*args,**kwargs):return None
  opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
  request=urllib.request.Request('https://api.github.com/repos/'+REPOSITORY+'/releases?per_page=20',headers={'Accept':'application/vnd.github+json','User-Agent':'AdGuardHomeProfileSwitcher/'+VERSION})
  with opener.open(request,timeout=4) as response:
   raw=response.read(1000001)
  if len(raw)>1000000:raise ValueError('Release metadata is too large')
  return parse_releases(json.loads(raw))
 def status(self):
  with self.lock:
   if time.time()<self.until and self.data is not None:return self.data
   data=dict(version=VERSION,channel=CHANNEL,url=RELEASES_URL,checked=False,available=None)
   try:
    releases=self.fetch();current=identity(VERSION,CHANNEL!='stable')
    data['available']=next(({k:r[k] for k in ['version','channel','url']} for r in releases if version_key(r)>version_key(current)),None)
    data['checked']=True
   except Exception:
    data['message']='Update check unavailable. Profile switching is unaffected.'
   self.until=time.time()+(3600 if data['checked'] else 300);self.data=data
   return data
