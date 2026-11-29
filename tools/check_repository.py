#!/usr/bin/env python3
"""Release hygiene: assets, version consistency and known household-data exclusion."""
import json,re,sys
from html.parser import HTMLParser
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from version import VERSION,CHANNEL,REPOSITORY
class Page(HTMLParser):
 def __init__(self):super().__init__();self.ids=[];self.assets=[]
 def handle_starttag(self,tag,attrs):
  a=dict(attrs)
  if a.get('id'):self.ids.append(a['id'])
  if tag=='script' and a.get('src'):self.assets.append(a['src'])
  if tag=='link' and a.get('rel')=='stylesheet':self.assets.append(a.get('href'))
def main():
 release=json.loads((ROOT/'RELEASE.json').read_text())
 assert release['version']==VERSION and release['channel']==CHANNEL
 assert release['repository']==REPOSITORY and release['tag']=='v'+VERSION
 assert release['prerelease']==(CHANNEL!='stable')
 ids=set()
 for p in (ROOT/'static').glob('*.html'):
  page=Page();page.feed(p.read_text());assert len(page.ids)==len(set(page.ids)),('Duplicate HTML id',p)
  ids.update(page.ids)
  for asset in page.assets:assert asset.startswith('/') and (ROOT/'static'/asset[1:]).is_file(),('Missing asset',p,asset)
  assert VERSION in p.read_text(),('Missing version',p)
 for p in (ROOT/'static').glob('*.js'):
  for ident in re.findall(r"(?:\$|byId)\('([^']+)'\)",p.read_text()):assert ident in ids,('Missing HTML control',p,ident)
 # Block exact origin-household identifiers; generic example/private subnets are allowed.
 forbidden=['192.168.'+'1.', 'asensado'+'.me', '/home/'+'gabrielbuena', 'RkLF08'+'GfrKVR', '04:95:e6:'+ '5c:54:', 'e0:2b:e9:'+ 'a6:0a:7c', 'SHUB-'+'RECOVERY', '15'+'% royalty', 'Source-'+'Available License', 'codex-lxc'+'110-temporary']
 for p in ROOT.rglob('*'):
  if not p.is_file() or any(part in {'.git','__pycache__','.venv','artifacts','build'} for part in p.relative_to(ROOT).parts):continue
  if p.suffix in {'.pyc','.jpg','.woff2'}:continue
  assert p.suffix not in {'.key','.pem','.crt','.sqlite','.db','.jsonl'},('Private/runtime file',p)
  text=p.read_text(errors='replace')
  for needle in forbidden:assert needle.casefold() not in text.casefold(),('Household identifier',p)
  for marker in ['-----BEGIN '+'PRIVATE KEY-----','-----BEGIN '+'OPENSSH PRIVATE KEY-----']:assert marker not in text,('Private key',p)
 for required in ['README.md','LICENSE','SECURITY.md','THIRD_PARTY.md','docs/MAINTENANCE.md','docs/TROUBLESHOOTING.md','docs/SECURITY-REVIEW.md','docs/TESTING.md']:
  assert (ROOT/required).is_file(),required
 for p in [ROOT/'README.md',*(ROOT/'docs').glob('*.md')]:
  for link in re.findall(r'\]\(([^)]+)\)',p.read_text()):
   if link.startswith(('http:','https:','#','mailto:')):continue
   target=link.split('#')[0]
   if target:assert (p.parent/target).is_file(),('Broken local documentation link',p,link)
 print('Release metadata, HTML/JS assets, local documentation links and known-private-data checks passed.')
if __name__=='__main__':main()
