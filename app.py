import os, sqlite3, secrets, time, re, json
from webauthn import generate_registration_options, generate_authentication_options, verify_registration_response, verify_authentication_response, options_to_json
from webauthn.helpers.structs import PublicKeyCredentialParameters, COSEAlgorithmIdentifier, AuthenticatorSelectionCriteria, ResidentKeyRequirement, UserVerificationRequirement, PublicKeyCredentialDescriptor
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
import cbor2
from urllib.request import urlopen, Request
from urllib.parse import urlencode, urlparse
import psycopg
from psycopg.rows import dict_row
from flask import Flask, request, session, jsonify, render_template, redirect, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from contextlib import contextmanager
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
app=Flask(__name__)
app.config['SESSION_COOKIE_NAME']='keysign_session'
DUMMY=Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
ON_RENDER=os.environ.get('RENDER')=='true'
if ON_RENDER and not os.environ.get('ZKAUTH_SECRET'): raise RuntimeError('ZKAUTH_SECRET required')
app.secret_key=os.environ.get('ZKAUTH_SECRET') or secrets.token_hex(32)
if ON_RENDER: app.wsgi_app=ProxyFix(app.wsgi_app,x_for=1,x_proto=1)
app.config.update(MAX_CONTENT_LENGTH=32768,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SECURE=True,SESSION_COOKIE_SAMESITE='Strict',PERMANENT_SESSION_LIFETIME=1800)
ORIGIN=os.environ.get('ZKAUTH_ORIGIN') or os.environ.get('RENDER_EXTERNAL_URL') or 'https://localhost:5000'
TURNSTILE_SITE_KEY=os.environ.get('TURNSTILE_SITE_KEY')
TURNSTILE_SECRET_KEY=os.environ.get('TURNSTILE_SECRET_KEY')
if ON_RENDER and not (TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY):raise RuntimeError('Turnstile keys required')
def verify_captcha(token):
 if not TURNSTILE_SECRET_KEY or not isinstance(token,str) or not 1<=len(token)<=2048:return False
 try:
  data=urlencode({'secret':TURNSTILE_SECRET_KEY,'response':token}).encode()
  with urlopen(Request('https://challenges.cloudflare.com/turnstile/v0/siteverify',data=data),timeout=8) as response:
   result=json.load(response)
  return result.get('success') is True and result.get('hostname')==urlparse(ORIGIN).hostname and result.get('action')=='register'
 except (OSError,ValueError):return False
DATABASE_URL=os.environ.get('DATABASE_URL')
if ON_RENDER and not DATABASE_URL: raise RuntimeError('DATABASE_URL required')
DB=os.environ.get('ZKAUTH_DB','zkauth.db')
os.umask(0o077)
if not DATABASE_URL: os.makedirs(os.path.dirname(os.path.abspath(DB)),exist_ok=True)
class PostgresConnection:
 def __init__(self,c): self.c=c
 def execute(self,sql,params=()):
  if sql=='BEGIN IMMEDIATE':
   # Serialize short write transactions to preserve single-use ed_proofs and rate limits.
   return self.c.execute('SELECT pg_advisory_xact_lock(81273491)')
  return self.c.execute(sql.replace('?', '%s'),params)
 def executescript(self,sql):
  for statement in sql.split(';'):
   if statement.strip(): self.c.execute(statement)

@contextmanager
def db():
 if DATABASE_URL:
  with psycopg.connect(DATABASE_URL,sslmode='require',connect_timeout=10,row_factory=dict_row,prepare_threshold=None,options='-c search_path=zkauth,pg_catalog') as c:
   yield PostgresConnection(c)
  return
 c=sqlite3.connect(DB,timeout=10);c.row_factory=sqlite3.Row
 try:
  with c: yield c
 finally: c.close()
with db() as c:
 if DATABASE_URL:
  c.execute('BEGIN IMMEDIATE')
  c.execute('CREATE SCHEMA IF NOT EXISTS zkauth')
  c.execute('REVOKE ALL ON SCHEMA zkauth FROM PUBLIC')
 else: c.execute('PRAGMA journal_mode=WAL')
 c.executescript('CREATE TABLE IF NOT EXISTS ed_users(name TEXT PRIMARY KEY,public_key TEXT NOT NULL); CREATE TABLE IF NOT EXISTS ed_proofs(id TEXT PRIMARY KEY,sid TEXT,mode TEXT,name TEXT,public_key TEXT,message TEXT,expires DOUBLE PRECISION); CREATE TABLE IF NOT EXISTS rates(ip TEXT,t DOUBLE PRECISION); CREATE INDEX IF NOT EXISTS rates_idx ON rates(ip,t); CREATE TABLE IF NOT EXISTS ed_sessions(sid TEXT PRIMARY KEY,name TEXT NOT NULL,expires DOUBLE PRECISION NOT NULL); CREATE TABLE IF NOT EXISTS ed_activity(name TEXT NOT NULL,t DOUBLE PRECISION NOT NULL,event TEXT NOT NULL); CREATE INDEX IF NOT EXISTS activity_idx ON ed_activity(name,t); CREATE TABLE IF NOT EXISTS ed_legacy_notes(name TEXT PRIMARY KEY,body TEXT NOT NULL);')
with db() as c:
 c.execute('BEGIN IMMEDIATE')
 c.execute('CREATE TABLE IF NOT EXISTS ed_notes(id TEXT PRIMARY KEY, name TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, created DOUBLE PRECISION NOT NULL, updated DOUBLE PRECISION NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS ed_grants(sid TEXT PRIMARY KEY, name TEXT NOT NULL, token TEXT NOT NULL, expires DOUBLE PRECISION NOT NULL)')
 c.execute('CREATE INDEX IF NOT EXISTS user_notes_owner ON ed_notes(name,updated)')
 c.execute("INSERT INTO ed_notes SELECT 'legacy-' || name,name,'Previous note',body,0,0 FROM ed_legacy_notes WHERE body<>'' ON CONFLICT(id) DO NOTHING")
 c.execute("DELETE FROM ed_legacy_notes WHERE body<>''")
@app.after_request
def headers(r):
 r.headers.update({'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Permissions-Policy':'camera=(), microphone=(), geolocation=()'})
 if request.path=='/register':
  r.headers['Content-Security-Policy']=r.headers['Content-Security-Policy'].replace("script-src 'self'","script-src 'self' https://challenges.cloudflare.com")+"; frame-src https://challenges.cloudflare.com"
 if ON_RENDER: r.headers['Strict-Transport-Security']='max-age=31536000'
 return r
@app.before_request
def guard():
 if request.method=='POST':
  if request.headers.get('Origin')!=ORIGIN or not request.is_json or not session.get('sid') or request.headers.get('X-CSRF-Token')!=session.get('csrf'):return jsonify(error='Request rejected'),403
  with db() as c:
   c.execute('BEGIN IMMEDIATE'); now=time.time();c.execute('DELETE FROM rates WHERE t<?',(now-60,));ip=request.remote_addr or ''
   if c.execute('SELECT count(*) AS count FROM rates WHERE ip=?',(ip,)).fetchone()['count']>=30:return jsonify(error='Rate limit; retry later'),429
   c.execute('INSERT INTO rates VALUES (?,?)',(ip,now))
def current_user():
 sid=session.get('sid')
 if not sid:return None
 with db() as c:
  r=c.execute('SELECT name FROM ed_sessions WHERE sid=? AND expires>?',(sid,time.time())).fetchone()
 return r['name'] if r else None
@app.get('/healthz')
def health():
 with db() as c:c.execute('SELECT 1').fetchone()
 return 'ok'
@app.get('/')
def index():
 if current_user():return redirect(url_for('dashboard'))
 if 'sid' not in session:session['sid']=secrets.token_hex(32);session['csrf']=secrets.token_hex(32)
 return render_template('index.html',csrf=session['csrf'],user='')
@app.get('/register')
@app.get('/login')
def auth_page():
 if current_user():return redirect(url_for('dashboard'))
 if 'sid' not in session:session['sid']=secrets.token_hex(32);session['csrf']=secrets.token_hex(32)
 return render_template('auth.html',csrf=session['csrf'],mode=request.path[1:],turnstile_site_key=TURNSTILE_SITE_KEY)
@app.post('/api/register/check')
def register_check():
 j=request.get_json()
 name=j.get('name') if isinstance(j,dict) else None
 if not isinstance(name,str) or not re.fullmatch('[a-zA-Z0-9_]{3,32}',name):return jsonify(error='Invalid username'),400
 if not verify_captcha(j.get('captcha')):return jsonify(error='Human verification failed. Please retry.'),403
 with db() as c:
  c.execute('BEGIN IMMEDIATE')
  c.execute('DELETE FROM ed_grants WHERE expires<=? OR sid=?',(time.time(),session['sid']))
  if c.execute('SELECT name FROM ed_users WHERE name=?',(name,)).fetchone():return jsonify(error='Username already taken. Choose another username.'),409
  grant=secrets.token_hex(32)
  c.execute('INSERT INTO ed_grants VALUES (?,?,?,?)',(session['sid'],name,grant,time.time()+120))
 return jsonify(ok=True,grant=grant)
@app.post('/api/start')
def start():
 try:
  j=request.get_json();name=j['name'];mode=j['mode']
  if not isinstance(name,str) or not re.fullmatch('[a-zA-Z0-9_]{3,32}',name) or mode not in ('register','login','add'):raise ValueError()
  with db() as c:
   c.execute('BEGIN IMMEDIATE')
   c.execute('DELETE FROM ed_proofs WHERE expires<=?',(time.time(),))
   if mode=='add':
    if fresh_user()!=name:return jsonify(error='Fresh authentication required'),403
    u=c.execute('SELECT public_key FROM ed_users WHERE name=?',(name,)).fetchone()
    if not u or u['public_key']:return jsonify(error='A key file credential already exists'),409
    public=j['public_key']
    if not isinstance(public,str) or not re.fullmatch('[0-9a-f]{64}',public):raise ValueError()
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
   elif mode=='register':
    grant=j.get('grant')
    row=c.execute('SELECT token FROM ed_grants WHERE sid=? AND name=? AND expires>?',(session['sid'],name,time.time())).fetchone()
    if not row or not isinstance(grant,str) or not secrets.compare_digest(row['token'],grant):return jsonify(error='Human verification required'),403
    c.execute('DELETE FROM ed_grants WHERE sid=?',(session['sid'],))
    if c.execute('SELECT name FROM ed_users WHERE name=?',(name,)).fetchone():return jsonify(error='Username already taken. Choose another username.'),409
    public=j['public_key']
    if not isinstance(public,str) or not re.fullmatch('[0-9a-f]{64}',public):raise ValueError()
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
   else:
    u=c.execute('SELECT public_key FROM ed_users WHERE name=?',(name,)).fetchone()
    public=u['public_key'] if u and u['public_key'] else DUMMY
    if not u or not u['public_key']:mode='dummy'
   c.execute('DELETE FROM ed_proofs WHERE sid=?',(session['sid'],))
   pid=secrets.token_hex(32)
   message=json.dumps(['KeySign-Ed25519-v1',ORIGIN,j['mode'],name,pid,secrets.token_hex(32)],separators=(',',':'))
   expires=time.time()+60
   c.execute('INSERT INTO ed_proofs VALUES (?,?,?,?,?,?,?)',(pid,session['sid'],mode,name,public,message,expires))
  return jsonify(id=pid,message=message,remaining_ms=max(0,int((expires-time.time())*1000)))
 except (ValueError,KeyError,TypeError):return jsonify(error='Invalid input'),400
@app.post('/api/finish')
def finish():
 j=request.get_json()
 if not isinstance(j,dict) or not isinstance(j.get('id'),str):return jsonify(error='Invalid input'),400
 with db() as c:
  c.execute('BEGIN IMMEDIATE')
  r=c.execute('SELECT * FROM ed_proofs WHERE id=? AND sid=?',(j['id'],session['sid'])).fetchone()
  if not r:return jsonify(error='Invalid or consumed challenge'),401
  c.execute('DELETE FROM ed_proofs WHERE id=?',(r['id'],))
 if r['expires']<=time.time():return jsonify(error='Challenge expired. Generate a new challenge.'),401
 try:
  sig=j['signature']
  if not isinstance(sig,str) or not re.fullmatch('[0-9a-f]{128}',sig):raise ValueError()
  Ed25519PublicKey.from_public_bytes(bytes.fromhex(r['public_key'])).verify(bytes.fromhex(sig),r['message'].encode('utf-8'))
  if r['mode']=='dummy':raise ValueError()
 except (InvalidSignature,ValueError,KeyError,TypeError):return jsonify(error='Authentication failed'),401
 if r['mode']=='add':
  if fresh_user()!=r['name']:return jsonify(error='Fresh authentication required'),403
  with db() as c:
   c.execute('BEGIN IMMEDIATE')
   updated=c.execute("UPDATE ed_users SET public_key=? WHERE name=? AND public_key=''",(r['public_key'],r['name']))
   if not updated.rowcount:return jsonify(error='A key file credential already exists'),409
 elif r['mode']=='register':
  try:
   with db() as c:c.execute('INSERT INTO ed_users VALUES (?,?)',(r['name'],r['public_key']))
  except (sqlite3.IntegrityError,psycopg.errors.UniqueViolation):return jsonify(error='Username already taken. Choose another username.'),409
 else:
  old=session['sid'];new=secrets.token_hex(32)
  with db() as c:
   c.execute('DELETE FROM ed_sessions WHERE sid=? OR expires<=?',(old,time.time()))
   c.execute('INSERT INTO ed_sessions VALUES (?,?,?)',(new,r['name'],time.time()+1800))
   c.execute('INSERT INTO ed_activity VALUES (?,?,?)',(r['name'],time.time(),'Successful login'))
  session.clear();session['sid']=new;session['csrf']=secrets.token_hex(32);session.permanent=True;session['fresh']=time.time()
 return jsonify(ok=True)
@app.post('/api/logout')
def logout():
 with db() as c:
  c.execute('DELETE FROM ed_proofs WHERE sid=?',(session['sid'],))
  c.execute('DELETE FROM ed_sessions WHERE sid=?',(session['sid'],))
 session.clear();return jsonify(ok=True)
@app.get('/api/account')
def account():
 user=current_user()
 if not user:return jsonify(error='Unauthorized'),401
 return jsonify(user=user)
def stamp(t):
 return datetime.fromtimestamp(t,timezone.utc).strftime('%d %b %Y, %H:%M UTC') if t else 'Unknown (legacy note)'
@app.get('/dashboard')
@app.get('/notes')
@app.get('/activity')
def dashboard():
 user=current_user()
 if not user:return redirect('/login')
 with db() as c:
  notes=c.execute('SELECT * FROM ed_notes WHERE name=? ORDER BY updated DESC,id',(user,)).fetchall()
  events=c.execute('SELECT t,event FROM ed_activity WHERE name=? ORDER BY t DESC LIMIT 10',(user,)).fetchall()
 return render_template('dashboard.html',user=user,csrf=session['csrf'],notes=notes,stamp=stamp,page=request.path[1:],events=[(stamp(e['t']),e['event']) for e in events])
@app.post('/api/note')
def note():
 user=current_user()
 if not user:return jsonify(error='Unauthorized'),401
 j=request.get_json()
 if not isinstance(j,dict):return jsonify(error='Invalid note'),400
 action=j.get('action','create'); nid=j.get('id')
 if action not in ('create','update','delete'):return jsonify(error='Invalid action'),400
 if action!='create' and (not isinstance(nid,str) or len(nid)>100):return jsonify(error='Invalid note ID'),400
 if action!='delete':
  title=j.get('title','Untitled');body=j.get('body')
  if not isinstance(title,str) or not title.strip() or len(title)>120 or not isinstance(body,str) or not body.strip() or len(body)>2000:return jsonify(error='Enter a title and note (maximum 2000 characters)'),400
 with db() as c:
  c.execute('BEGIN IMMEDIATE')
  if action=='create':
   if c.execute('SELECT count(*) AS count FROM ed_notes WHERE name=?',(user,)).fetchone()['count']>=200:return jsonify(error='Note limit reached'),409
   nid=secrets.token_hex(16);now=time.time()
   c.execute('INSERT INTO ed_notes VALUES (?,?,?,?,?,?)',(nid,user,title.strip(),body,now,now))
  else:
   if action=='update':r=c.execute('UPDATE ed_notes SET title=?,body=?,updated=? WHERE id=? AND name=?',(title.strip(),body,time.time(),nid,user))
   else:r=c.execute('DELETE FROM ed_notes WHERE id=? AND name=?',(nid,user))
   if not r.rowcount:return jsonify(error='Note not found'),404
 return jsonify(ok=True,id=nid)

RP_ID=urlparse(ORIGIN).hostname
with db() as c:
 c.execute('CREATE TABLE IF NOT EXISTS passkeys(id TEXT PRIMARY KEY,name TEXT NOT NULL,public_key TEXT NOT NULL,sign_count INTEGER NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS passkey_pending(sid TEXT PRIMARY KEY,mode TEXT NOT NULL,name TEXT NOT NULL,challenge TEXT NOT NULL,expires DOUBLE PRECISION NOT NULL)')
def fresh_user():
 u=current_user()
 return u if u and time.time()-session.get('fresh',0)<120 else None
@app.post('/api/passkey/start')
def passkey_start():
 j=request.get_json()
 if not isinstance(j,dict):return jsonify(error='Invalid request'),400
 mode=j.get('mode');name=j.get('name')
 if mode=='add':
  name=fresh_user()
  if not name:return jsonify(error='Sign out and sign in again before adding a credential.'),403
 elif mode not in ('register','login') or not isinstance(name,str) or not re.fullmatch('[a-zA-Z0-9_]{3,32}',name):return jsonify(error='Invalid username'),400
 challenge=secrets.token_bytes(32)
 with db() as c:
  c.execute('BEGIN IMMEDIATE')
  if mode=='register':
   grant=j.get('grant')
   row=c.execute('SELECT token FROM ed_grants WHERE sid=? AND name=? AND expires>?',(session['sid'],name,time.time())).fetchone()
   if not row or not isinstance(grant,str) or not re.fullmatch('[0-9a-f]{64}',grant) or not secrets.compare_digest(row['token'],grant):return jsonify(error='Human verification required'),403
   c.execute('DELETE FROM ed_grants WHERE sid=?',(session['sid'],))
   if c.execute('SELECT name FROM ed_users WHERE name=?',(name,)).fetchone():return jsonify(error='Username already taken'),409
  c.execute('DELETE FROM passkey_pending WHERE expires<=? OR sid=?',(time.time(),session['sid']))
  c.execute('INSERT INTO passkey_pending VALUES (?,?,?,?,?)',(session['sid'],mode,name,challenge.hex(),time.time()+60))
 if mode=='login':
  # Discoverable credentials avoid exposing account-specific credential IDs.
  opts=generate_authentication_options(rp_id=RP_ID,challenge=challenge,timeout=60000,user_verification=UserVerificationRequirement.REQUIRED)
 else:
  import hashlib
  opts=generate_registration_options(rp_id=RP_ID,rp_name='KeySign',user_name=name,user_id=hashlib.sha256(('KeySign:'+name).encode()).digest(),challenge=challenge,timeout=60000,supported_pub_key_algs=[COSEAlgorithmIdentifier.EDDSA],authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED,user_verification=UserVerificationRequirement.REQUIRED))
 return jsonify(options=json.loads(options_to_json(opts)))
@app.post('/api/passkey/finish')
def passkey_finish():
 j=request.get_json()
 if not isinstance(j,dict) or not isinstance(j.get('credential'),dict):return jsonify(error='Invalid credential'),400
 credential=j['credential']
 with db() as c:
  c.execute('BEGIN IMMEDIATE')
  p=c.execute('SELECT * FROM passkey_pending WHERE sid=?',(session['sid'],)).fetchone()
  c.execute('DELETE FROM passkey_pending WHERE sid=?',(session['sid'],))
 if not p or p['expires']<=time.time():return jsonify(error='Challenge expired or consumed'),401
 try:
  if p['mode']=='login':
   with db() as c:
    c.execute('BEGIN IMMEDIATE')
    row=c.execute('SELECT * FROM passkeys WHERE id=? AND name=?',(credential.get('id'),p['name'])).fetchone()
    if not row:raise ValueError()
    import hashlib
    handle=credential.get('response',{}).get('userHandle')
    if not handle or base64url_to_bytes(handle)!=hashlib.sha256(('KeySign:'+p['name']).encode()).digest():raise ValueError()
    result=verify_authentication_response(credential=credential,expected_challenge=bytes.fromhex(p['challenge']),expected_rp_id=RP_ID,expected_origin=ORIGIN,credential_public_key=bytes.fromhex(row['public_key']),credential_current_sign_count=row['sign_count'],require_user_verification=True)
    c.execute('UPDATE passkeys SET sign_count=? WHERE id=?',(result.new_sign_count,row['id']))
    new=secrets.token_hex(32)
    c.execute('DELETE FROM ed_sessions WHERE sid=? OR expires<=?',(session['sid'],time.time()))
    c.execute('INSERT INTO ed_sessions VALUES (?,?,?)',(new,p['name'],time.time()+1800))
    c.execute('INSERT INTO ed_activity VALUES (?,?,?)',(p['name'],time.time(),'Successful passkey login'))
   session.clear();session['sid']=new;session['csrf']=secrets.token_hex(32);session.permanent=True;session['fresh']=time.time()
  else:
   if p['mode']=='add' and fresh_user()!=p['name']:raise ValueError()
   result=verify_registration_response(credential=credential,expected_challenge=bytes.fromhex(p['challenge']),expected_rp_id=RP_ID,expected_origin=ORIGIN,require_user_verification=True,supported_pub_key_algs=[COSEAlgorithmIdentifier.EDDSA])
   cose=cbor2.loads(result.credential_public_key)
   if cose.get(1)!=1 or cose.get(3)!=-8 or cose.get(-1)!=6 or len(cose.get(-2,b''))!=32:raise ValueError()
   with db() as c:
    c.execute('BEGIN IMMEDIATE')
    if p['mode']=='register':c.execute('INSERT INTO ed_users VALUES (?,?)',(p['name'],''))
    c.execute('INSERT INTO passkeys VALUES (?,?,?,?)',(bytes_to_base64url(result.credential_id),p['name'],result.credential_public_key.hex(),result.sign_count))
 except Exception:
  return jsonify(error='Passkey verification failed. Try again or use your key file.'),401
 return jsonify(ok=True)

@app.get('/compatibility')
def compatibility():
 if 'sid' not in session:session['sid']=secrets.token_hex(32);session['csrf']=secrets.token_hex(32)
 return render_template('compat.html',csrf=session['csrf'],user=current_user() or '')
if __name__=='__main__':app.run(host='127.0.0.1',port=5000,ssl_context='adhoc',debug=False)
