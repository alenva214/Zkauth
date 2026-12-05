'use strict';
const $=id=>document.getElementById(id);
function statusMessage(message,error=false){const el=$('status');if(el){el.textContent=message;el.classList.toggle('status-error',error);}}
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const encoder=new TextEncoder();
async function api(path,data){const r=await fetch('/api/'+path,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':$('csrf').content},body:JSON.stringify(data)});const j=await r.json();if(!r.ok)throw Error(j.error||'Request failed');return j;}
function username(){const name=$('name').value;if(!/^[a-zA-Z0-9_]{3,32}$/.test(name))throw Error('Use 3–32 letters, digits or underscores.');return name;}
function download(bytes,name){const url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));const a=document.createElement('a');a.href=url;a.download=name+'.edkey';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function validate(p,name,mode){const m=JSON.parse(p.message);if(!Array.isArray(m)||m.length!==6||m[0]!=='KeySign-Ed25519-v1'||m[1]!==location.origin||m[2]!==mode||m[3]!==name||m[4]!==p.id||!/^[0-9a-f]{64}$/.test(m[5])||!Number.isFinite(p.remaining_ms))throw Error('Invalid challenge');}
async function sign(key,message){return hex(await crypto.subtle.sign('Ed25519',key,encoder.encode(message)));}
function errorMessage(e){return e.name==='NotSupportedError'?'Your browser does not support Ed25519. Update your browser.':e.message;}
$('register')?.addEventListener('click',async()=>{
 const b=$('register');b.disabled=true;let bytes;
 try{
  const name=username(),token=window.turnstile?.getResponse();if(!token)throw Error('Complete human verification first.');
  statusMessage('Generating your credential…');
  const {grant}=await api('register/check',{name,captcha:token});
  const pair=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
  bytes=new Uint8Array(await crypto.subtle.exportKey('pkcs8',pair.privateKey));
  const public_key=hex(await crypto.subtle.exportKey('raw',pair.publicKey));
  const p=await api('start',{mode:'register',name,grant,public_key});validate(p,name,'register');
  const signature=await sign(pair.privateKey,p.message);
  download(bytes,name);
  await api('finish',{id:p.id,signature});statusMessage('Registered. Keep your downloaded key safe. Use the sign-in link below.');
 }catch(e){statusMessage(errorMessage(e),true);}finally{bytes?.fill(0);b.disabled=false;window.turnstile?.reset();}
});
$('logout')?.addEventListener('click',async()=>{try{await api('logout',{});location.assign('/login');}catch(e){statusMessage(e.message,true);}});
let editing=null;
function resetEditor(){editing=null;$('note-title').value='';$('note').value='';$('editor-title').textContent='New note';$('cancel-edit').hidden=true;}
$('cancel-edit')?.addEventListener('click',resetEditor);
$('save-note')?.addEventListener('click',async()=>{let b=$('save-note');b.disabled=true;try{await api('note',{action:editing?'update':'create',id:editing,title:$('note-title').value,body:$('note').value});location.reload();}catch(e){statusMessage(e.message,true);}finally{b.disabled=false;}});
document.querySelectorAll('.edit-note').forEach(b=>b.addEventListener('click',()=>{let card=b.closest('.note-card');editing=card.dataset.id;$('note-title').value=card.querySelector('.note-title').textContent;$('note').value=card.querySelector('.note-body').textContent;$('editor-title').textContent='Edit note';$('cancel-edit').hidden=false;$('note-title').focus();}));
document.querySelectorAll('.delete-note').forEach(b=>b.addEventListener('click',async()=>{if(!confirm('Delete this note permanently?'))return;b.disabled=true;try{await api('note',{action:'delete',id:b.closest('.note-card').dataset.id});location.reload();}catch(e){statusMessage(e.message,true);b.disabled=false;}}));


let pending=null,ticker=null,busy=false;
function clearChallenge(message){pending=null;clearInterval(ticker);ticker=null;$('key').value='';$('key').disabled=true;$('login').disabled=true;$('name').disabled=false;$('generate').disabled=false;$('generate').textContent='Generate new challenge';if(message)statusMessage(message,true);}
function tick(){if(!pending)return;const left=Math.max(0,pending.deadline-performance.now());$('countdown').textContent=Math.ceil(left/1000)+' seconds';$('time-progress').value=left/1000;if(left<=0&&!busy)clearChallenge('Challenge expired. Generate a new challenge.');}
$('generate')?.addEventListener('click',async()=>{
 if(busy)return;busy=true;clearChallenge();$('generate').disabled=true;$('name').disabled=true;
 try{const name=username();statusMessage('Requesting challenge…');const sent=performance.now();const p=await api('start',{mode:'login',name});validate(p,name,'login');pending={id:p.id,message:p.message,deadline:sent+Math.min(60000,p.remaining_ms)};$('challenge-panel').hidden=false;$('challenge-value').textContent=p.message;$('key').disabled=false;$('login').disabled=false;$('generate').disabled=false;statusMessage('Challenge issued. Select your key and verify before time expires.');ticker=setInterval(tick,200);}
 catch(e){clearChallenge(errorMessage(e));}finally{busy=false;tick();}
});
$('login')?.addEventListener('click',async()=>{
 if(busy||!pending)return;if(performance.now()>=pending.deadline){tick();return;}
 const f=$('key').files[0];if(!f||f.size!==48){statusMessage('Select a valid KeySign Ed25519 key file.',true);return;}
 busy=true;$('login').disabled=true;$('generate').disabled=true;$('key').disabled=true;let bytes;
 try{bytes=new Uint8Array(await f.arrayBuffer());const key=await crypto.subtle.importKey('pkcs8',bytes,'Ed25519',false,['sign']);bytes.fill(0);const signature=await sign(key,pending.message);if(performance.now()>=pending.deadline)throw Error('Challenge expired. Generate a new challenge.');statusMessage('Verifying signature…');await api('finish',{id:pending.id,signature});location.assign('/dashboard');}
 catch(e){clearChallenge(errorMessage(e));}finally{bytes?.fill(0);busy=false;}
});

function fromB64(s){return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0));}
function toB64(b){return btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
async function passkey(mode){
 if(!window.PublicKeyCredential)throw Error('Passkeys are unavailable in this browser.');
 let name=mode==='add'?undefined:username(),grant;
 if(mode==='register'){const token=window.turnstile?.getResponse();if(!token)throw Error('Complete human verification first.');({grant}=await api('register/check',{name,captcha:token}));}
 const {options:o}=await api('passkey/start',{mode,name,grant});
 o.challenge=fromB64(o.challenge);
 if(o.user)o.user.id=fromB64(o.user.id);
 for(const k of ['allowCredentials','excludeCredentials'])if(o[k])o[k]=o[k].map(c=>({...c,id:fromB64(c.id)}));
 statusMessage('Complete verification in your credential manager within 60 seconds.');
 const c=await navigator.credentials[mode==='login'?'get':'create']({publicKey:o});
 const response={clientDataJSON:toB64(c.response.clientDataJSON)};
 for(const k of ['attestationObject','authenticatorData','signature','userHandle'])if(c.response[k])response[k]=toB64(c.response[k]);
 await api('passkey/finish',{credential:{id:c.id,rawId:toB64(c.rawId),type:c.type,response,clientExtensionResults:c.getClientExtensionResults()}});
 if(mode==='login')location.assign('/dashboard');else if(mode==='add')statusMessage('Passkey added successfully.');else statusMessage('Passkey registered. You can now sign in.');
}
for(const [id,mode] of [['passkey-register','register'],['passkey-login','login'],['passkey-add','add']])$(id)?.addEventListener('click',async()=>{
 if(busy)return;busy=true;const buttons=['passkey-register','passkey-login','passkey-add','register','generate','login'].map($).filter(Boolean);const states=buttons.map(b=>b.disabled);buttons.forEach(b=>b.disabled=true);
 try{await passkey(mode);}catch(e){statusMessage(e.name==='NotSupportedError'?'This credential manager does not support Ed25519 passkeys. Use the key-file option.':e.name==='NotAllowedError'?'Passkey request cancelled, timed out or unavailable.':e.message,true);}finally{busy=false;buttons.forEach((b,i)=>b.disabled=states[i]);if(mode==='register')window.turnstile?.reset();}
});

$('file-add')?.addEventListener('click',async()=>{
 if(busy)return;busy=true;const b=$('file-add');b.disabled=true;let bytes;
 try{const name=b.dataset.name;const pair=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);bytes=new Uint8Array(await crypto.subtle.exportKey('pkcs8',pair.privateKey));const public_key=hex(await crypto.subtle.exportKey('raw',pair.publicKey));const p=await api('start',{mode:'add',name,public_key});validate(p,name,'add');const signature=await sign(pair.privateKey,p.message);download(bytes,name);await api('finish',{id:p.id,signature});statusMessage('Backup key registered. Keep your file safe.');}catch(e){statusMessage(errorMessage(e),true);}finally{bytes?.fill(0);busy=false;b.disabled=false;}
});
