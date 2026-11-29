const {test}=require('node:test');
const assert=require('node:assert/strict');
const vm=require('node:vm'),fs=require('node:fs'),path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'../static/app.js'),'utf8');
function harness(initial={}){
 const state={profile:'family',calls:[],events:[],initial:false,remembered:false,confirmed:false,name:'Example laptop',...initial};
 const nodes={},events={},winEvents={},docEvents={},timers=new Set();
 const node=id=>nodes[id]||=( {id,value:'',hidden:false,disabled:false,textContent:'',children:[],checked:false,attrs:{},append(x){this.children.push(x);},replaceChildren(...x){this.children=x;},setAttribute(k,v){this.attrs[k]=v;},focus(){},addEventListener(k,fn){events[id+':'+k]=fn;}} );
 for(const match of fs.readFileSync(path.join(__dirname,'../static/index.html'),'utf8').matchAll(/id="([^"]+)"/g))node(match[1]);
 node('profileDuration').value='0';
 const profiles=['family','standard','off'].map(p=>Object.assign(node(p),{dataset:{profile:p},addEventListener(k,fn){events[p+':'+k]=fn;}}));
 const document={activeElement:null,hidden:false,getElementById:node,createElement:t=>({...node(t+Math.random())}),querySelectorAll:s=>s==='[data-profile]'?profiles:Object.values(nodes),addEventListener:(k,fn)=>docEvents[k]=fn};
 const window={addEventListener:(k,fn)=>winEvents[k]=fn,confirm:()=>state.confirmed,location:{replace:url=>{state.redirect=url;}}};
 const context=vm.createContext({document,window,navigator:{},Image:class{set src(v){state.probe=v;}},AbortController,Date,JSON,Number,Error,TypeError,Promise,console,
  setTimeout:(fn,ms)=>{if(ms>=1000)return 0;const t=setTimeout(fn,0);timers.add(t);return t;},clearTimeout:t=>{clearTimeout(t);timers.delete(t);},
  fetch:async(url,options={})=>{const body=options.body===undefined?undefined:JSON.parse(options.body);state.calls.push([url,body]);let data={},ok=true;
   if(url==='/api/device')data={profile:state.profile,name:state.name,inherited:false,password_change_required:state.initial,read_only:state.initial||!!state.readOnly,master_remembered:state.remembered,challenge:'dnscheck-'+Math.random().toString(16).slice(2)+'.example.com',temporary:state.temporary};
   else if(url==='/api/dns-status')data={state:'active',profile:state.profile};
   else if(url==='/api/history')data={events:state.events};
   else if(url==='/api/profile'){
    if(state.writeFails)throw new TypeError('Connection lost');
    if(state.wrongPassword){ok=false;data={error:'Incorrect master password',code:'master_required'};}
    else {state.profile=body.profile;if(body.remember)state.remembered=true;state.temporary=body.duration?{expires:Date.now()/1000+body.duration,returns_to:'family'}:null;}
   } else if(url==='/api/name')state.name=body.name;
   else if(url==='/api/history/clear')state.events=[];
   else if(url==='/api/master/forget')state.remembered=false;
   else if(url==='/api/profile/restore'){state.profile='family';state.temporary=null;}
   return {ok,status:ok?200:403,json:async()=>data};
  }});
 vm.runInContext(source,context);
 return {state,nodes,events,winEvents,docEvents,context,run:s=>vm.runInContext(s,context),close:()=>{for(const t of timers)clearTimeout(t);}};
}
async function settled(h){for(let i=0;i<100;i++){if(!h.run('busy || loading'))return;await new Promise(r=>setTimeout(r,2));}throw Error('UI did not settle');}
async function using(initial,fn){const h=harness(initial);try{await settled(h);await fn(h);}finally{h.close();}}
test('startup verifies DNS without mutating profiles and renders active',()=>using({},async h=>{assert.equal(h.nodes.dnsStateLabel.textContent,'Active');assert(!h.state.calls.some(([u])=>u==='/api/profile'));assert.match(h.state.probe,/dnscheck-/);}));
test('initial setup routes to guided setup and locks profile buttons',()=>using({initial:true},async h=>{assert.equal(h.state.redirect,'/setup');h.events['off:click']();assert(!h.state.calls.some(([u])=>u==='/api/profile'));}));
test('downgrade opens password prompt rather than writing',()=>using({},async h=>{h.events['standard:click']();assert.equal(h.nodes.passwordForm.hidden,false);assert(!h.state.calls.some(([u])=>u==='/api/profile'));}));
test('password submission targets only this device and clears input',()=>using({},async h=>{h.events['standard:click']();h.nodes.password.value='synthetic password';h.nodes.rememberMaster.checked=true;await h.events['passwordForm:submit']({preventDefault(){}});await settled(h);const writes=h.state.calls.filter(([u])=>u==='/api/profile');assert.equal(writes.length,1);assert.deepEqual(Object.keys(writes[0][1]).sort(),['duration','password','profile','remember']);assert.equal(writes[0][1].remember,true);assert.equal(h.nodes.password.value,'');assert.equal(h.nodes.rememberMaster.checked,false);assert.equal(h.state.profile,'standard');}));
test('cancel does not apply and removes typed password',()=>using({},async h=>{h.events['off:click']();h.nodes.password.value='synthetic';h.events['cancel:click']();assert.equal(h.nodes.password.value,'');assert(!h.state.calls.some(([u])=>u==='/api/profile'));}));
test('network failure is not automatically replayed',()=>using({writeFails:true},async h=>{await h.run("apply('standard','synthetic')");assert.equal(h.state.calls.filter(([u])=>u==='/api/profile').length,1);assert.equal(h.nodes.dnsStateLabel.textContent,'Error');}));
test('remembered permission skips prompt but still needs fresh proof',()=>using({remembered:true},async h=>{const probes=h.state.calls.filter(([u])=>u==='/api/ready').length;h.events['off:click']();await settled(h);assert.equal(h.state.profile,'off');assert(h.state.calls.filter(([u])=>u==='/api/ready').length>probes);}));
test('read-only state prevents profile clicks',()=>using({readOnly:true},async h=>{h.events['family:click']();assert(!h.state.calls.some(([u])=>u==='/api/profile'));assert.equal(h.nodes.family.disabled,true);}));
test('temporary duration sent only as supported selection value',()=>using({},async h=>{h.nodes.profileDuration.value='900';h.events['family:click']();await settled(h);assert.equal(h.state.calls.find(([u])=>u==='/api/profile')[1].duration,900);assert.equal(h.nodes.temporaryBanner.hidden,false);}));
test('name text is rendered as text, not injected markup',()=>using({},async h=>{h.nodes.nameInput.value='<img src=x onerror=alert(1)>';await h.events['nameForm:submit']({preventDefault(){}});await settled(h);assert.equal(h.nodes.deviceName.textContent,'<img src=x onerror=alert(1)>');const write=h.state.calls.find(([u])=>u==='/api/name');assert.deepEqual(Object.keys(write[1]),['name']);}));
test('clear cancellation preserves history',()=>using({events:[{message:'Keep me',time:1}]},async h=>{h.events['clearHistory:click']();await settled(h);assert.equal(h.state.events.length,1);assert(!h.state.calls.some(([u])=>u==='/api/history/clear'));}));
test('confirmed clear is device scoped with proof',()=>using({confirmed:true,events:[{message:'Remove',time:1}]},async h=>{h.events['clearHistory:click']();await settled(h);assert.equal(h.state.events.length,0);assert.deepEqual(h.state.calls.find(([u])=>u==='/api/history/clear')[1],{});}));
test('forget permission does not change profile',()=>using({remembered:true,profile:'off'},async h=>{h.events['forgetMaster:click']();await settled(h);assert.equal(h.state.remembered,false);assert.equal(h.state.profile,'off');}));
test('reconnect clears password and does not replay prior write',()=>using({},async h=>{h.nodes.password.value='synthetic';h.winEvents.online();await settled(h);assert.equal(h.nodes.password.value,'');assert(!h.state.calls.some(([u])=>u==='/api/profile'));}));
test('password failure does not mark profile successful',()=>using({wrongPassword:true},async h=>{await h.run("apply('off','wrong')");assert.equal(h.state.profile,'family');assert.equal(h.nodes.dnsStateLabel.textContent,'Error');}));

function releaseHarness({available=null,preferences={show_footer:true,show_verses:true},seen=null,pathname='/',checked=true}={}){
 const created=[],nodes={},store=new Map(seen?[['switcher-whats-new',seen]]:[]);
 function node(name){return {name,hidden:true,textContent:'',children:[],attrs:{},classList:{add(){}},setAttribute(k,v){this.attrs[k]=v;},append(...children){this.children.push(...children);},after(n){created.push(n);}};}
 for(const name of ['header','footer','main','releaseBanner','releaseLink','releaseMessage','badge'])nodes[name]=node(name);
 const document={createElement:node,querySelector:s=>nodes[s],querySelectorAll:()=>[nodes.badge],getElementById:id=>nodes[id]};
 const window={};const context=vm.createContext({window,document,location:{protocol:'http:',hostname:'127.0.0.1',pathname},Date,URL,AbortController,setTimeout,clearTimeout,localStorage:{getItem:k=>store.get(k),setItem:(k,v)=>store.set(k,v)},fetch:async path=>({ok:true,json:async()=>path==='/api/preferences'?preferences:{version:'0.1.1',channel:'beta',checked,available}})});
 vm.runInContext(fs.readFileSync(path.join(__dirname,'../static/version.js'),'utf8'),context);
 return {nodes,created,window,store};
}
async function releaseSettled(){for(let i=0;i<8;i++)await Promise.resolve();}
test('outdated version warning shows installed/latest and beta release',async()=>{const h=releaseHarness({available:{version:'0.1.2',channel:'beta',url:'https://github.com/Asensado/AdGuard-Home-Profile-Switcher/releases/tag/v0.1.2'}});await releaseSettled();assert.equal(h.nodes.releaseBanner.hidden,false);assert.match(h.nodes.releaseMessage.textContent,/Installed v0.1.1 is behind v0.1.2 \(beta\)/);});
test('unsafe release link cannot activate update banner',async()=>{const h=releaseHarness({available:{version:'99',channel:'beta',url:'https://evil.example/code'}});await releaseSettled();assert.equal(h.nodes.releaseBanner.hidden,true);});
test('new installed version has Whats New notice without loading remote HTML',async()=>{const h=releaseHarness({seen:'0.1.0'});await releaseSettled();assert(h.created.some(n=>n.attrs['aria-label']==='What’s New'&&n.children[1].href==='/whats-new'));});
test('reading Whats New suppresses same-version notice in this browser',async()=>{const h=releaseHarness({pathname:'/whats-new'});await releaseSettled();assert.equal(h.store.get('switcher-whats-new'),'0.1.1');assert(!h.created.some(n=>n.attrs['aria-label']==='What’s New'));});
test('verses can be disabled while footer stays visible and vice versa',async()=>{const h=releaseHarness({preferences:{show_footer:true,show_verses:false}});await releaseSettled();let verse=h.created.find(n=>n.attrs['aria-label']==='Bible verse');assert.equal(verse.hidden,true);assert.equal(h.nodes.footer.hidden,false);h.window.SwitcherAppearance({show_footer:false,show_verses:true});assert.equal(verse.hidden,false);assert.equal(h.nodes.footer.hidden,true);});
test('offline update check is honest and does not say current or outdated',async()=>{const h=releaseHarness({checked:false});await releaseSettled();assert.equal(h.nodes.releaseBanner.hidden,true);assert(h.nodes.header.children.some(n=>n.textContent.includes('Update check unavailable')));});
