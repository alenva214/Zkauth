'use strict';
const out=document.getElementById('compat-results'),cap=document.getElementById('capabilities');
const buttons=[...document.querySelectorAll('.compat-test')];
(async()=>{let available='Unknown';try{available=await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();}catch(e){available=e.name+': '+e.message;}cap.textContent='Secure context: '+isSecureContext+'\nWebAuthn: '+!!window.PublicKeyCredential+'\nPlatform user-verifying authenticator: '+available+'\nBrowser: '+navigator.userAgent;})();
for(const b of buttons)b.addEventListener('click',async()=>{
 buttons.forEach(x=>x.disabled=true);
 const algs=b.dataset.algs.split(',').map(Number);
 const label=b.textContent;
 out.textContent+='\n'+label+' — started\n';
 try{
 const id=crypto.getRandomValues(new Uint8Array(32));
 const credential=await navigator.credentials.create({publicKey:{
 challenge:crypto.getRandomValues(new Uint8Array(32)),
 rp:{name:'KeySign compatibility test',id:location.hostname},
 user:{id,name:'compat-test-'+algs.join('_')+'-'+Date.now(),displayName:'Disposable KeySign test'},
 pubKeyCredParams:algs.map(alg=>({type:'public-key',alg})),
 authenticatorSelection:{residentKey:'required',userVerification:'required'},
 timeout:60000,attestation:'none'
 }});
 if(!credential)throw Error('No credential returned');
 const alg=credential.response.getPublicKeyAlgorithm?.();
 out.textContent+='SUCCESS — selected algorithm: '+(alg===-8?'EdDSA (-8)':alg===-7?'ECDSA (-7)':alg??'Not exposed by browser')+'\n';
 }catch(e){out.textContent+='FAILED — '+e.name+': '+e.message+'\n';}
 finally{buttons.forEach(x=>x.disabled=false);}
});