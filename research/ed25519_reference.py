"""Educational Ed25519 reference. Variable time; never use for production."""
import hashlib
import secrets
P=2**255-19
L=2**252+27742317777372353535851937790883648493
D=-121665*pow(121666,-1,P)%P
I=pow(2,(P-1)//4,P)
IDENTITY=(0,1)
def recover_x(y,sign):
    if not 0<=y<P: raise ValueError('Noncanonical y')
    x2=(y*y-1)*pow((D*y*y+1)%P,-1,P)%P
    x=pow(x2,(P+3)//8,P)
    if (x*x-x2)%P: x=x*I%P
    if (x*x-x2)%P or (x==0 and sign): raise ValueError('Invalid point')
    return P-x if x%2!=sign else x
BY=4*pow(5,-1,P)%P
B=(recover_x(BY,0),BY)
def add(A,B):
    x,y=A; u,v=B
    t=D*x*u*y*v%P
    return ((x*v+y*u)*pow((1+t)%P,-1,P)%P,(y*v+x*u)*pow((1-t)%P,-1,P)%P)
def multiply(n,point=B):
    if n<0: raise ValueError('Negative scalar')
    result=IDENTITY
    while n:
        if n&1: result=add(result,point)
        point=add(point,point)
        n>>=1
    return result
def encode(point):
    x,y=point
    return (y|((x&1)<<255)).to_bytes(32,'little')
def decode(data):
    if len(data)!=32: raise ValueError('Invalid point length')
    n=int.from_bytes(data,'little')
    y=n&((1<<255)-1)
    return recover_x(y,n>>255),y
def H(data): return hashlib.sha512(data).digest()
def scalar(data): return int.from_bytes(data,'little')
def expand(seed):
    if len(seed)!=32: raise ValueError('Seed must be 32 bytes')
    h=H(seed)
    a=bytearray(h[:32]); a[0]&=248; a[31]&=63; a[31]|=64
    return scalar(a),h[32:]
def public_key(seed):
    a,_=expand(seed)
    return encode(multiply(a))
def generate_keypair():
    seed=secrets.token_bytes(32)
    return seed,public_key(seed)
def sign(seed,message):
    a,prefix=expand(seed)
    A=encode(multiply(a))
    r=scalar(H(prefix+message))%L
    R=encode(multiply(r))
    k=scalar(H(R+A+message))%L
    S=(r+k*a)%L
    return R+S.to_bytes(32,'little')
def verify(public,message,signature):
    try:
        if len(signature)!=64: return False
        A=decode(public); R=decode(signature[:32]); S=scalar(signature[32:])
        if S>=L or A==IDENTITY: return False
        if multiply(L,A)!=IDENTITY or multiply(L,R)!=IDENTITY: return False
        k=scalar(H(signature[:32]+public+message))%L
        return multiply(S)==add(R,multiply(k,A))
    except (ValueError,TypeError): return False
if __name__=='__main__':
    seed=bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
    pk=public_key(seed); sig=sign(seed,b'')
    assert pk.hex()=='d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'
    assert sig.hex()=='e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'
    assert verify(pk,b'',sig)
    assert sign(seed,b'')==sig
    assert not verify(pk,b'tampered',sig)
    assert not verify(pk,b'',sig[:-1]+bytes([sig[-1]^1]))
    assert not verify(pk,b'',sig[:32]+L.to_bytes(32,'little'))
    assert not verify(encode(IDENTITY),b'',sig)
    seed2,pk2=generate_keypair()
    msg=b'KeySign authentication challenge'
    sig2=sign(seed2,msg)
    assert verify(pk2,msg,sig2) and not verify(pk,msg,sig2)
    print('RFC 8032 vector 1 and additional tests: PASS')
