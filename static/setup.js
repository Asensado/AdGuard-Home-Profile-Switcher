'use strict';
(()=>{
 const $=id=>document.getElementById(id),S=window.Switcher;let busy=false;
 async function start(){try{const data=await S.session();if(!data.password_change_required){$('setupPassword').hidden=true;$('setupProfiles').hidden=false;$('setupStatus').textContent='Master password is configured. Review the quick guide.';}else $('setupStatus').textContent='Device identity verified. Use your private server-console setup code.';}catch(error){$('setupStatus').textContent=error.message;}}
 $('firstPasswordForm').addEventListener('submit',async event=>{event.preventDefault();if(busy)return;const new_password=$('newPassword').value,bootstrap_code=$('bootstrapCode').value;if(new_password!==$('confirmPassword').value){$('setupStatus').textContent='The new passwords do not match.';return;}busy=true;$('secureSetup').disabled=true;for(const id of ['newPassword','confirmPassword','bootstrapCode'])$(id).value='';try{await S.proof();await S.api('/api/password',{current_password:'password',new_password,bootstrap_code});$('setupPassword').hidden=true;$('setupProfiles').hidden=false;$('setupStatus').textContent='Master password saved. The one-time setup code has been invalidated.';}catch(error){$('setupStatus').textContent=error.message;}finally{busy=false;$('secureSetup').disabled=false;}});
 $('nextSetup').addEventListener('click',()=>{$('setupProfiles').hidden=true;$('setupDevice').hidden=false;$('setupStatus').textContent='Ready. Finish by opening the device controls.';});
 start();
})();
