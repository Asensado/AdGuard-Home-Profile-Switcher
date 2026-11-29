'use strict';
(()=>{
 const $=id=>document.getElementById(id),S=window.Switcher;let busy=false;
 async function refresh(){const data=await S.api('/api/history');$('historyList').replaceChildren();for(const event of data.events){const item=document.createElement('li');item.textContent=event.message;const time=document.createElement('time');time.textContent=new Date(event.time*1000).toLocaleString();item.append(time);$('historyList').append(item);}$('historyStatus').textContent=data.events.length?'Activity for this verified device.':'No recent changes for this device.';}
 async function run(fn){if(busy)return;busy=true;try{await S.session();await S.proof();await fn();await refresh();}catch(error){$('historyStatus').textContent=error.message;$('historyList').replaceChildren();}finally{busy=false;}}
 $('refreshHistory').addEventListener('click',()=>run(async()=>{}));
 $('clearHistory').addEventListener('click',()=>{if(window.confirm('Clear this device’s dashboard activity? AdGuard DNS logs are not cleared.'))run(()=>S.api('/api/history/clear',{}));});
 run(async()=>{});
})();
