'use strict';
const $ = id => document.getElementById(id);
let busy=false, loading=false, remembered=false, initial=true, readOnly=true, pending=null, duration=0, timer=null;
const sleep = ms => new Promise(resolve=>setTimeout(resolve,ms));
async function request(path,body) {
  const controller=new AbortController(), timeout=setTimeout(()=>controller.abort(),10000);
  try {
    const response=await fetch(path,{method:body===undefined?'GET':'POST',credentials:'same-origin',cache:'no-store',signal:controller.signal,headers:body===undefined?{}:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
    const data=await response.json();
    if(!response.ok){const error=new Error(data.error||'Request failed.');error.code=data.code;throw error;}
    return data;
  } finally {clearTimeout(timeout);}
}
function controlsDisabled(disabled) {
  document.querySelectorAll('button').forEach(button=>{if(button.id!=='themeToggle')button.disabled=disabled;});
  document.querySelectorAll('[data-profile]').forEach(button=>{button.disabled=disabled||initial||readOnly;});
}
function indicator(state,text) {
  $('dnsIndicator').setAttribute('data-state',state);$('dnsStateLabel').textContent={active:'Active',applying:'Checking',error:'Error'}[state];$('dnsStateDetail').textContent=text;
}
async function device() {
  try{return await request('/api/device');}
  catch(error){if(error.code!=='browser_expired')throw error;await request('/api/session',{});return request('/api/device');}
}
function display(data) {
  initial=data.password_change_required===true;readOnly=data.read_only===true;remembered=data.master_remembered===true;
  $('deviceName').textContent=data.name||'This device';$('controls').hidden=false;$('retry').hidden=true;
  $('setupNotice').hidden=!initial;

  $('forgetMaster').hidden=!remembered;$('masterStatus').textContent=remembered?'Permission remembered in this browser for this device.':'';
  const label={family:'Family',standard:'Standard',off:'Off',custom:'Custom'}[data.profile]||'Custom';
  $('status').textContent=initial?'Setup required · profile changes locked':`Current: ${label}${data.inherited?' (AdGuard default)':''}${readOnly?' · Read-only mode':''}`;
  document.querySelectorAll('[data-profile]').forEach(button=>button.setAttribute('aria-pressed',String(button.dataset.profile===data.profile)));
  if(document.activeElement!==$('nameInput'))$('nameInput').value=data.name||'';
  $('temporaryBanner').hidden=!data.temporary;
  if(data.temporary)$('temporaryText').textContent=`Returns to ${data.temporary.returns_to} settings at ${new Date(data.temporary.expires*1000).toLocaleString()}.`;
  controlsDisabled(busy||loading);
}
async function proof() {
  const data=await device();const image=new Image();image.src=`https://${data.challenge}/dns-check.png`;
  for(let i=0;i<12;i++){
    await sleep(350);
    try{await request('/api/ready');return;}catch(error){if(error.code!=='proof_pending'||i===11)throw error;}
  }
}
async function refreshHistory() {
  const data=await request('/api/history');$('historyList').replaceChildren();
  for(const event of data.events){const item=document.createElement('li');item.textContent=event.message;const when=document.createElement('time');when.textContent=new Date(event.time*1000).toLocaleString();item.append(when);$('historyList').append(item);}
  $('historyStatus').textContent=data.events.length?'':'No recent changes for this device.';
}
async function health() {
  await proof();const status=await request('/api/dns-status');display(await device());
  indicator('active',status.profile==='off'?'Off is applied. Optional filtering is disabled.':'This device’s DNS path and profile are verified.');
}
function schedule(){clearTimeout(timer);timer=setTimeout(()=>{if(!document.hidden&&!busy&&!loading)load();else schedule();},60000);}
async function load() {
  if(busy||loading)return;loading=true;controlsDisabled(true);indicator('applying','Verifying this device and DNS path.');
  try{await request('/api/session',{});const current=await device();if(current.password_change_required){window.location.replace('/setup');return;}display(current);await health();await refreshHistory();}
  catch(error){indicator('error',error.message);$('status').textContent=error.message;$('retry').hidden=false;$('controls').hidden=true;}
  finally{loading=false;controlsDisabled(false);schedule();}
}
async function action(fn,statusId='status') {
  if(busy||loading)return;busy=true;controlsDisabled(true);
  try{await proof();await fn();display(await device());await refreshHistory();}
  catch(error){$(statusId).textContent=error.message;indicator('error',error.message);if(error.code==='master_required')remembered=false;}
  finally{busy=false;controlsDisabled(false);schedule();}
}
async function apply(profile,password,remember=false) {
  await action(async()=>{
    indicator('applying','Applying the profile to this device.');
    // Never replay a write automatically after a timeout or reconnect.
    await request('/api/profile',{profile,password,remember,duration});
    await health();
  });
}
document.querySelectorAll('[data-profile]').forEach(button=>button.addEventListener('click',()=>{
  if(busy||loading||initial||readOnly)return;pending=button.dataset.profile;duration=Number($('profileDuration').value);
  if(pending==='family'||remembered)apply(pending,'');
  else{$('passwordForm').hidden=false;$('password').focus();}
}));
$('passwordForm').addEventListener('submit',async event=>{
  event.preventDefault();const password=$('password').value,remember=$('rememberMaster').checked,profile=pending;
  $('password').value='';$('rememberMaster').checked=false;$('passwordForm').hidden=true;
  if(profile)await apply(profile,password,remember);
});
$('cancel').addEventListener('click',()=>{$('password').value='';$('passwordForm').hidden=true;pending=null;});
$('nameForm').addEventListener('submit',event=>{event.preventDefault();action(async()=>{await request('/api/name',{name:$('nameInput').value});$('nameStatus').textContent='Name saved for this device.';},'nameStatus');});
$('clearHistory').addEventListener('click',()=>{
  if(!window.confirm('Clear recent dashboard activity for this device? AdGuard DNS logs are not cleared.'))return;
  action(()=>request('/api/history/clear',{}),'historyStatus');
});
$('refreshHistory').addEventListener('click',()=>action(async()=>{},'historyStatus'));
$('restoreProfile').addEventListener('click',()=>action(async()=>{await request('/api/profile/restore',{});await health();}));
$('forgetMaster').addEventListener('click',()=>action(()=>request('/api/master/forget',{})));
$('retry').addEventListener('click',load);
window.addEventListener('online',()=>{for(const id of ['password'])$(id).value='';pending=null;load();});
document.addEventListener('visibilitychange',()=>{if(!document.hidden)load();});
load();
