'use strict';
// Educational Ed25519, extended Edwards coordinates; not constant-time.
const Ed25519=(()=>{
const P=2n**255n-19n,L=2n**252n+27742317777372353535851937790883648493n;
const mod=x=>((x%P)+P)%P;
function pow(x,n){let r=1n;while(n){if(n&1n)r=mod(r*x);x=mod(x*x);n>>=1n;}return r;}
const inv=x=>pow(x,P-2n),D=mod(-121665n*inv(121666n));
const B=[15112221349535400772501151409588531511454012693041857206046113283949847762202n,46316835694926478169428394003475163141307993866256225615783033603165251855960n,1n];
B.push(mod(B[0]*B[1]));
function add(p,q){const [x,y,z,t]=p,[u,v,w,s]=q;const a=mod((y-x)*(v-u)),b=mod((y+x)*(v+u)),c=mod(2n*D*t*s),d=mod(2n*z*w),e=mod(b-a),f=mod(d-c),g=mod(d+c),h=mod(b+a);return [mod(e*f),mod(g*h),mod(f*g),mod(e*h)];}
function mul(n){let r=[0n,1n,1n,0n],q=B;while(n){if(n&1n)r=add(r,q);q=add(q,q);n>>=1n;}return r;}
function integer(b){let n=0n;for(let i=b.length-1;i>=0;i--)n=(n<<8n)|BigInt(b[i]);return n;}
function bytes(n){const b=new Uint8Array(32);for(let i=0;i<32;i++){b[i]=Number(n&255n);n>>=8n;}return b;}
function encode(p){const z=inv(p[2]),x=mod(p[0]*z),y=mod(p[1]*z);return bytes(y|((x&1n)<<255n));}
function concat(...parts){const b=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let i=0;for(const p of parts){b.set(p,i);i+=p.length;}return b;}
async function hash(b){return new Uint8Array(await crypto.subtle.digest('SHA-512',b));}
async function expand(seed){if(seed.length!==32)throw Error('Invalid seed');const h=await hash(seed);h[0]&=248;h[31]&=63;h[31]|=64;const a=integer(h.subarray(0,32)),prefix=h.slice(32);h.fill(0);return {a,prefix};}
async function publicKey(seed){const {a,prefix}=await expand(seed);prefix.fill(0);return encode(mul(a));}
async function sign(seed,message){const {a,prefix}=await expand(seed);let input;try{const A=encode(mul(a));input=concat(prefix,message);const r=integer(await hash(input))%L;const R=encode(mul(r)),k=integer(await hash(concat(R,A,message)))%L;return concat(R,bytes((r+k*a)%L));}finally{prefix.fill(0);input?.fill(0);}}
const header=Uint8Array.from([48,46,2,1,0,48,5,6,3,43,101,112,4,34,4,32]);
function pack(seed){return concat(header,seed);}
function unpack(b){if(b.length!==48||!header.every((v,i)=>b[i]===v))throw Error('Invalid KeySign key file');return b.slice(16);}
return {publicKey,sign,pack,unpack};
})();
