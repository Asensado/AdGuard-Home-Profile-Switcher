'use strict';
(()=>{
 const verses=[
  ['Let all your things be done with charity.','1 Corinthians 16:14'],
  ['Let us not be weary in well doing.','Galatians 6:9 (excerpt)'],
  ['The LORD is my shepherd; I shall not want.','Psalm 23:1'],
  ['Trust in the LORD with all thine heart; and lean not unto thine own understanding.','Proverbs 3:5'],
  ['Be not overcome of evil, but overcome evil with good.','Romans 12:21'],
  ['This is the day which the LORD hath made; we will rejoice and be glad in it.','Psalm 118:24']
 ];
 let verse;
 window.SwitcherAppearance=data=>{
  const footer=document.querySelector('footer');if(footer)footer.hidden=!data.show_footer;
  if(!verse){verse=document.createElement('aside');verse.className='daily-verse';verse.setAttribute('aria-label','Bible verse');
   const [text,reference]=verses[Math.floor(Date.now()/86400000)%verses.length];
   const quote=document.createElement('p'),citation=document.createElement('small');quote.textContent='“'+text+'”';citation.textContent=reference+' · KJV';verse.append(quote,citation);document.querySelector('main')?.after(verse);}
  verse.hidden=data.show_verses!==true;
 };
 if(location.protocol==='http:'&&location.hostname!=='127.0.0.1'){
  const notice=document.createElement('p');notice.className='transport-notice';notice.textContent='LAN HTTP · Passwords are not encrypted in transit. Use HTTPS on shared or untrusted networks.';document.querySelector('header').append(notice);
 }
 fetch('/api/preferences',{credentials:'same-origin',cache:'no-store'}).then(r=>r.ok?r.json():null).then(data=>{if(data)window.SwitcherAppearance(data);}).catch(()=>{});
 function seen(version,write=false){try{if(write)localStorage.setItem('switcher-whats-new',version);return localStorage.getItem('switcher-whats-new')===version;}catch{return false;}}
 const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),6000);
 fetch('/api/version',{credentials:'same-origin',cache:'no-store',signal:controller.signal}).then(r=>r.ok?r.json():null).then(data=>{
  if(!data)return;
  document.querySelectorAll('.release-badge').forEach(b=>b.textContent=`v${data.version} · ${data.channel}`);
  if(location.pathname==='/whats-new')seen(data.version,true);
  else if(!seen(data.version)){
   const notice=document.createElement('aside');notice.className='release-banner';notice.setAttribute('aria-label','What’s New');
   const text=document.createElement('span'),link=document.createElement('a');text.textContent=`What’s New in v${data.version} · `;link.href='/whats-new';link.textContent='Read the changes';notice.append(text,link);document.querySelector('header').after(notice);
  }
  if(data.available&&document.getElementById('releaseBanner')){
   const link=document.getElementById('releaseLink'),url=new URL(data.available.url);
   if(url.origin!=='https://github.com'||!url.pathname.startsWith('/Asensado/AdGuard-Home-Profile-Switcher/releases/'))return;
   document.getElementById('releaseMessage').textContent=`Installed v${data.version} is behind v${data.available.version} (${data.available.channel}). Review the release notes and back up before updating.`;
   link.href=url.href;const banner=document.getElementById('releaseBanner');banner.setAttribute('role','status');banner.classList.add('update-warning');banner.hidden=false;
  }else if(data.checked===false){
   const notice=document.createElement('p');notice.className='transport-notice';notice.textContent='Update check unavailable. Your installed version is shown; profile switching is unaffected.';document.querySelector('header').append(notice);
  }
 }).catch(()=>{}).finally(()=>clearTimeout(timeout));
})();
