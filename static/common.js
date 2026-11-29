'use strict';
window.Switcher=(()=>{
  const api=async(path,body)=>{
    const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),10000);
    try{const response=await fetch(path,{method:body===undefined?'GET':'POST',credentials:'same-origin',cache:'no-store',signal:controller.signal,headers:body===undefined?{}:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});const data=await response.json();if(!response.ok){const error=new Error(data.error||'Request failed');error.code=data.code;throw error;}return data;}finally{clearTimeout(timer);}
  };
  async function device(){try{return await api('/api/device');}catch(error){if(error.code!=='browser_expired')throw error;await api('/api/session',{});return api('/api/device');}}
  async function proof(){const data=await device();const image=new Image();image.src=`https://${data.challenge}/dns-check.png`;for(let i=0;i<12;i++){await new Promise(r=>setTimeout(r,350));try{await api('/api/ready');return;}catch(error){if(error.code!=='proof_pending'||i===11)throw error;}}}
  async function session(){await api('/api/session',{});return device();}
  return Object.freeze({api,device,proof,session});
})();
