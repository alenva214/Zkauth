'use strict';
const P=2n**256n-2n**32n-977n,N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n,G=[0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n];
const mod=(x,m=P)=>(x%m+m)%m;
function inv(x){let a=mod(x),b=P,u=1n,v=0n;while(b){let q=a/b;[a,b]=[b,a%b];[u,v]=[v,u-q*v];}if(a!==1n)throw Error('Invalid inverse');return mod(u);}
function add(a,b){if(!a)return b;if(!b)return a;let [x,y]=a,[u,v]=b;if(x===u&&mod(y+v)===0n)return null;let m=mod(x===u?3n*x*x*inv(2n*y):(v-y)*inv(u-x));let z=mod(m*m-x-u);return [z,mod(m*(x-z)-y)];}
function mul(k,a=G){let r=null;while(k){if(k&1n)r=add(r,a);a=add(a,a);k>>=1n;}return r;}
const hx=x=>x.toString(16).padStart(64,'0'), enc=a=>a.map(hx);
function integer(bytes){let x=0n;for(const b of bytes)x=(x<<8n)|BigInt(b);return x;}
function wipe(bytes){if(bytes){crypto.getRandomValues(bytes);bytes.fill(0);}}
function randomScalar(){let b=new Uint8Array(32);try{for(;;){crypto.getRandomValues(b);let x=integer(b);if(x>0n&&x<N)return x;}}finally{wipe(b);}}
function keyBytes(d){let b=new Uint8Array(32);for(let i=31;i>=0;i--){b[i]=Number(d&255n);d>>=8n;}return b;}
const $=id=>document.getElementById(id);
function statusMessage(message,error=false){const el=$('status');if(el){el.textContent=message;el.classList.toggle('status-error',error);}}
async function api(path,data){let r=await fetch('/api/'+path,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':$('csrf').content},body:JSON.stringify(data)});let j=await r.json();if(!r.ok)throw Error(j.error||'Request failed');return j;}
function download(bytes,name){let url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));let a=document.createElement('a');a.href=url;a.download=name+'.zkey';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
async function run(mode){let d=0n,k=0n,bytes=null,backup=null;let input=$('key'),grant=null;$(mode).disabled=true;statusMessage('Working…');try{
 let name=$('name').value;if(!/^[a-zA-Z0-9_]{3,32}$/.test(name))throw Error('Use 3–32 letters, digits or underscores.');
 if(mode==='register'){const token=window.turnstile?.getResponse();if(!token)throw Error('Complete human verification first.');grant=(await api('register/check',{name,captcha:token})).grant;d=randomScalar();backup=keyBytes(d);}else{let f=input.files[0];if(!f||f.size!==32)throw Error('Select a 32-byte ZKAuth key file.');bytes=new Uint8Array(await f.arrayBuffer());d=integer(bytes);if(d<=0n||d>=N)throw Error('Invalid key.');}
 k=randomScalar();let payload={mode,name,R:enc(mul(k))};if(mode==='register'){payload.Q=enc(mul(d));payload.grant=grant;}let proof=await api('start',payload);if(!/^[0-9a-f]{64}$/.test(proof.c))throw Error('Invalid challenge');let c=BigInt('0x'+proof.c);if(c<=0n||c>=N)throw Error('Invalid challenge');let s=hx(mod(k+c*d,N));
 // Best effort: BigInt assignments release references, not guaranteed erasure.
 d=0n;k=0n;wipe(bytes);if(input)input.value='';
 if(mode==='register'){download(backup,name);wipe(backup);backup=null;}
 await api('finish',{id:proof.id,s});if(mode==='login'){location.assign('/dashboard');return;}statusMessage('Registered. Keep your downloaded key safe. Use the sign-in link below.');
 }catch(e){statusMessage(e.message,true);}finally{d=0n;k=0n;wipe(bytes);wipe(backup);if(input)input.value='';$(mode).disabled=false;if(mode==='register')window.turnstile?.reset();}}
$('register')?.addEventListener('click',()=>run('register'));$('logout')?.addEventListener('click',async()=>{try{await api('logout',{});location.assign('/login');}catch(e){statusMessage(e.message,true);}});


let editing=null;
function resetEditor(){editing=null;$('note-title').value='';$('note').value='';$('editor-title').textContent='New note';$('cancel-edit').hidden=true;}
$('cancel-edit')?.addEventListener('click',resetEditor);
$('save-note')?.addEventListener('click',async()=>{let b=$('save-note');b.disabled=true;try{await api('note',{action:editing?'update':'create',id:editing,title:$('note-title').value,body:$('note').value});location.reload();}catch(e){statusMessage(e.message,true);}finally{b.disabled=false;}});
document.querySelectorAll('.edit-note').forEach(b=>b.addEventListener('click',()=>{let card=b.closest('.note-card');editing=card.dataset.id;$('note-title').value=card.querySelector('.note-title').textContent;$('note').value=card.querySelector('.note-body').textContent;$('editor-title').textContent='Edit note';$('cancel-edit').hidden=false;$('note-title').focus();}));
document.querySelectorAll('.delete-note').forEach(b=>b.addEventListener('click',async()=>{if(!confirm('Delete this note permanently?'))return;b.disabled=true;try{await api('note',{action:'delete',id:b.closest('.note-card').dataset.id});location.reload();}catch(e){statusMessage(e.message,true);b.disabled=false;}}));

let pending=null, ticker=null, busy=false;
function clearChallenge(message){
 if(pending)pending.k=0n;
 pending=null;clearInterval(ticker);ticker=null;
 $('key').value='';$('key').disabled=true;$('login').disabled=true;
 $('name').disabled=false;$('generate').disabled=false;
 $('generate').textContent='Generate new challenge';
 if(message)statusMessage(message,true);
}
function tick(){
 if(!pending)return;
 const left=Math.max(0,pending.deadline-performance.now());
 $('countdown').textContent=Math.ceil(left/1000)+' seconds';
 $('time-progress').value=left/1000;
 if(left<=0&&!busy)clearChallenge('Challenge expired. Generate a new challenge to continue.');
}
$('generate')?.addEventListener('click',async()=>{
 if(busy)return;busy=true;clearChallenge();$('generate').disabled=true;$('name').disabled=true;
 let k=0n;
 try{
  const name=$('name').value;
  if(!/^[a-zA-Z0-9_]{3,32}$/.test(name))throw Error('Use 3–32 letters, digits or underscores.');
  statusMessage('Generating commitment and requesting challenge…');
  k=randomScalar();const R=enc(mul(k));const sent=performance.now();
  const p=await api('start',{mode:'login',name,R});
  if(!/^[0-9a-f]{64}$/.test(p.c)||!Number.isFinite(p.remaining_ms))throw Error('Invalid challenge');
  const c=BigInt('0x'+p.c);if(c<=0n||c>=N)throw Error('Invalid challenge');
  pending={k,c,id:p.id,deadline:sent+Math.min(60000,p.remaining_ms)};k=0n;
  $('challenge-panel').hidden=false;$('commitment').textContent=R.join(' / ');$('challenge-value').textContent=p.c;
  $('key').disabled=false;$('login').disabled=false;$('generate').disabled=false;
  statusMessage('Challenge issued. Select your key and verify before time expires.');
  ticker=setInterval(tick,200);
 }catch(e){clearChallenge(e.message);}finally{k=0n;busy=false;tick();}
});
$('login')?.addEventListener('click',async()=>{
 if(busy||!pending)return;
 if(performance.now()>=pending.deadline){tick();return;}
 const f=$('key').files[0];if(!f||f.size!==32){statusMessage('Select a 32-byte ZKAuth key file.',true);return;}

 busy=true;$('login').disabled=true;$('generate').disabled=true;$('key').disabled=true;
 let bytes=null,d=0n;
 try{
  bytes=new Uint8Array(await f.arrayBuffer());d=integer(bytes);
  if(d<=0n||d>=N)throw Error('Invalid key.');
  if(performance.now()>=pending.deadline)throw Error('Challenge expired. Generate a new challenge.');
  const s=hx(mod(pending.k+pending.c*d,N)),id=pending.id;
  pending.k=0n;d=0n;wipe(bytes);
  statusMessage('Verifying proof…');
  await api('finish',{id,s});location.assign('/dashboard');
 }catch(e){clearChallenge(e.message);}finally{d=0n;wipe(bytes);busy=false;}
});
