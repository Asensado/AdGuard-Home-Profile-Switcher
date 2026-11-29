'use strict';
(()=>{
 if(location.protocol==='http:'&&location.hostname!=='127.0.0.1'){
  const notice=document.createElement('p');notice.className='transport-notice';notice.textContent='LAN HTTP · Passwords are not encrypted in transit. Use HTTPS on shared or untrusted networks.';document.querySelector('header').append(notice);
 }
 fetch('/api/preferences',{credentials:'same-origin',cache:'no-store'}).then(r=>r.ok?r.json():null).then(data=>{if(data&&document.querySelector('footer'))document.querySelector('footer').hidden=!data.show_footer;}).catch(()=>{});
 fetch('/api/version',{credentials:'same-origin',cache:'no-store'}).then(r=>r.ok?r.json():null).then(data=>{
  if(!data)return;
  document.querySelectorAll('.release-badge').forEach(b=>b.textContent=`v${data.version} · ${data.channel}`);
  if(data.available&&document.getElementById('releaseBanner')){
   const link=document.getElementById('releaseLink'),url=new URL(data.available.url);
   if(url.origin!=='https://github.com'||!url.pathname.startsWith('/Asensado/AdGuard-Home-Profile-Switcher/releases/'))return;
   document.getElementById('releaseMessage').textContent=`Update available: v${data.available.version} · ${data.available.channel}.`;
   link.href=url.href;document.getElementById('releaseBanner').hidden=false;
  }
 }).catch(()=>{});
})();
