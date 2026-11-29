'use strict';
const byId = id => document.getElementById(id);
let checking = false;
const wait = ms => new Promise(resolve=>setTimeout(resolve,ms));
async function api(path,body) {
  const controller = new AbortController(), timer=setTimeout(()=>controller.abort(),10000);
  try {
    const response=await fetch(path,{method:body?'POST':'GET',credentials:'same-origin',signal:controller.signal,headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined});
    const data=await response.json();
    if(!response.ok){const error=new Error(data.error||'Could not verify this device.');error.code=data.code;throw error;}
    return data;
  } finally {clearTimeout(timer);}
}
async function currentDevice() {
  try {return await api('/api/device');}
  catch(error){if(error.code!=='browser_expired')throw error;await api('/api/session',{});return api('/api/device');}
}
async function explain() {
  if(checking)return;
  checking=true;byId('blockedCheck').disabled=true;byId('blockedSummary').textContent='Checking this device’s DNS filtering…';
  try {
    const device=await currentDevice();byId('blockedDevice').textContent=device.name||'This device';
    const probe=new Image();probe.src=`https://${device.challenge}/dns-check.png`;
    for(let attempt=0;attempt<8;attempt++){
      await wait(400);
      try{await api('/api/ready');break;}
      catch(error){if(error.code!=='proof_pending'||attempt===7)throw error;}
    }
    const data=await api('/api/check-site',{domain:byId('blockedDomain').value});
    const blocked=data.results.some(r=>r.blocked===true), unknown=data.results.some(r=>r.blocked===null);
    byId('blockedTitle').textContent=blocked?'Site blocked':unknown?'Filtering result needs review':'No DNS block found';
    byId('blockedSummary').setAttribute('data-result',blocked?'blocked':'clear');
    const title=document.createElement('strong');title.textContent=data.domain;
    const lines=data.results.map(result=>{
      const line=document.createElement('p');line.textContent=`${result.type}: ${result.summary}${result.lists.length?' Lists: '+result.lists.join(', ')+'.':''}`;return line;
    });
    const note=document.createElement('p');note.textContent=data.note;byId('blockedSummary').replaceChildren(title,...lines,note);
    const log=data.logging;
    byId('blockedPrivacy').textContent='This check isn’t added to the dashboard’s activity list. '+(log?.enabled ? `AdGuard DNS query logging is enabled${Number.isFinite(log.retention_hours)&&log.retention_hours>0?' (retention: '+log.retention_hours+' hours)':''}.`:'AdGuard may retain DNS query logs.');
  } catch(error){byId('blockedTitle').textContent='Could not verify the block';byId('blockedSummary').textContent=error.message+' Open the protection dashboard if this device needs confirmation.';}
  finally{checking=false;byId('blockedCheck').disabled=false;}
}
byId('blockedForm').addEventListener('submit',event=>{event.preventDefault();explain();});
async function start() {
  try {
    await api('/api/session',{});const device=await currentDevice();byId('blockedDevice').textContent=device.name||'This device';
    let domain='';try{domain=decodeURIComponent(window.location.hash.slice(1));}catch(_){}
    if(domain){byId('blockedDomain').value=domain;await explain();}
  } catch(error){byId('blockedSummary').textContent=error.message+' Open the protection dashboard to confirm this device.';}
}
start();
