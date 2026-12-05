import os, sqlite3, secrets, time, re, json
from urllib.request import urlopen, Request
from urllib.parse import urlencode, urlparse
import psycopg
from psycopg.rows import dict_row
from flask import Flask, request, session, jsonify, render_template, redirect, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from contextlib import contextmanager
from datetime import datetime, timezone
P=2**256-2**32-977
N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def add(a,b):
 if a is None:return b
 if b is None:return a
 x,y=a; u,v=b
 if x==u and (y+v)%P==0:return None
 m=((3*x*x)*pow(2*y,-1,P) if a==b else (v-y)*pow(u-x,-1,P))%P
 z=(m*m-x-u)%P
 return z,(m*(x-z)-y)%P
def mul(k,a):
 r=None
 while k:
  if k&1:r=add(r,a)
  a=add(a,a);k>>=1
 return r
def scalar(v,limit):
 if not isinstance(v,str) or not re.fullmatch('[0-9a-f]{64}',v):raise ValueError()
 x=int(v,16)
 if x>=limit:raise ValueError()
 return x
def point(v):
 if not isinstance(v,list) or len(v)!=2:raise ValueError()
 x,y=[scalar(t,P) for t in v]
 if (y*y-x*x*x-7)%P:raise ValueError()
 return x,y
def hx(x):return f'{x:064x}'
app=Flask(__name__)
ON_RENDER=os.environ.get('RENDER')=='true'
if ON_RENDER and not os.environ.get('ZKAUTH_SECRET'): raise RuntimeError('ZKAUTH_SECRET required')
app.secret_key=os.environ.get('ZKAUTH_SECRET') or secrets.token_hex(32)
if ON_RENDER: app.wsgi_app=ProxyFix(app.wsgi_app,x_for=1,x_proto=1)
app.config.update(MAX_CONTENT_LENGTH=8192,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SECURE=True,SESSION_COOKIE_SAMESITE='Strict',PERMANENT_SESSION_LIFETIME=1800)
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
   # Serialize short write transactions to preserve single-use proofs and rate limits.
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
 c.executescript('CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,x TEXT,y TEXT); CREATE TABLE IF NOT EXISTS proofs(id TEXT PRIMARY KEY,sid TEXT,mode TEXT,name TEXT,x TEXT,y TEXT,rx TEXT,ry TEXT,c TEXT,expires DOUBLE PRECISION); CREATE TABLE IF NOT EXISTS rates(ip TEXT,t DOUBLE PRECISION); CREATE INDEX IF NOT EXISTS rates_idx ON rates(ip,t); CREATE TABLE IF NOT EXISTS auth_sessions(sid TEXT PRIMARY KEY,name TEXT NOT NULL,expires DOUBLE PRECISION NOT NULL); CREATE TABLE IF NOT EXISTS activity(name TEXT NOT NULL,t DOUBLE PRECISION NOT NULL,event TEXT NOT NULL); CREATE INDEX IF NOT EXISTS activity_idx ON activity(name,t); CREATE TABLE IF NOT EXISTS notes(name TEXT PRIMARY KEY,body TEXT NOT NULL);')
with db() as c:
 c.execute('BEGIN IMMEDIATE')
 c.execute('CREATE TABLE IF NOT EXISTS user_notes(id TEXT PRIMARY KEY, name TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, created DOUBLE PRECISION NOT NULL, updated DOUBLE PRECISION NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS registration_grants(sid TEXT PRIMARY KEY, name TEXT NOT NULL, token TEXT NOT NULL, expires DOUBLE PRECISION NOT NULL)')
 c.execute('CREATE INDEX IF NOT EXISTS user_notes_owner ON user_notes(name,updated)')
 c.execute("INSERT INTO user_notes SELECT 'legacy-' || name,name,'Previous note',body,0,0 FROM notes WHERE body<>'' ON CONFLICT(id) DO NOTHING")
 c.execute("DELETE FROM notes WHERE body<>''")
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
  r=c.execute('SELECT name FROM auth_sessions WHERE sid=? AND expires>?',(sid,time.time())).fetchone()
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
  c.execute('DELETE FROM registration_grants WHERE expires<=? OR sid=?',(time.time(),session['sid']))
  if c.execute('SELECT name FROM users WHERE name=?',(name,)).fetchone():return jsonify(error='Username already taken. Choose another username.'),409
  grant=secrets.token_hex(32)
  c.execute('INSERT INTO registration_grants VALUES (?,?,?,?)',(session['sid'],name,grant,time.time()+120))
 return jsonify(ok=True,grant=grant)
@app.post('/api/start')
def start():
 try:
  j=request.get_json(); name=j['name'];mode=j['mode']; R=point(j['R'])
  if not isinstance(name,str) or not re.fullmatch('[a-zA-Z0-9_]{3,32}',name) or mode not in ('register','login'):raise ValueError()
  with db() as c:
   c.execute('BEGIN IMMEDIATE');c.execute('DELETE FROM proofs WHERE expires<?',(time.time(),))
   if mode=='register':
    grant=j.get('grant')
    if not isinstance(grant,str):return jsonify(error='Human verification required'),403
    row=c.execute('SELECT token FROM registration_grants WHERE sid=? AND name=? AND expires>?',(session['sid'],name,time.time())).fetchone()
    if not row or not secrets.compare_digest(row['token'],grant):return jsonify(error='Human verification required'),403
    c.execute('DELETE FROM registration_grants WHERE sid=?',(session['sid'],))
    u=c.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
    if u:return jsonify(error='Username already taken. Choose another username.'),409
    Q=point(j['Q'])
   else:
    u=c.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
    Q=point([u['x'],u['y']]) if u else G
    if not u: mode='dummy'
   c.execute('DELETE FROM proofs WHERE sid=?',(session['sid'],))
   pid=secrets.token_hex(32);challenge=secrets.randbelow(N-1)+1
   expires=time.time()+60
   c.execute('INSERT INTO proofs VALUES (?,?,?,?,?,?,?,?,?,?)',(pid,session['sid'],mode,name,*map(hx,Q),*map(hx,R),hx(challenge),expires))
  return jsonify(id=pid,c=hx(challenge),remaining_ms=max(0,int((expires-time.time())*1000)))
 except (ValueError,KeyError,TypeError):return jsonify(error='Invalid input'),400
@app.post('/api/finish')
def finish():
 j=request.get_json()
 if not isinstance(j,dict) or not isinstance(j.get('id'),str):return jsonify(error='Invalid input'),400
 with db() as c:
  c.execute('BEGIN IMMEDIATE');r=c.execute('SELECT * FROM proofs WHERE id=? AND sid=?',(j['id'],session['sid'])).fetchone()
  if not r:return jsonify(error='Invalid or consumed proof'),401
  c.execute('DELETE FROM proofs WHERE id=?',(r['id'],))
 # commit consumption before verification, including invalid responses
 try:
  s=scalar(j['s'],N);Q=point([r['x'],r['y']]);R=point([r['rx'],r['ry']]);challenge=scalar(r['c'],N)
  if r['expires']<=time.time():return jsonify(error='Challenge expired. Generate a new challenge.'),401
  valid=mul(s,G)==add(R,mul(challenge,Q))
  if not valid or r['mode']=='dummy':raise ValueError()
 except (ValueError,KeyError,TypeError):return jsonify(error='Authentication failed'),401
 if r['mode']=='register':
  try:
   with db() as c:c.execute('INSERT INTO users VALUES (?,?,?)',(r['name'],r['x'],r['y']))
  except (sqlite3.IntegrityError,psycopg.errors.UniqueViolation):return jsonify(error='Username already taken. Choose another username.'),409
 else:
  old=session['sid'];new=secrets.token_hex(32)
  with db() as c:
   c.execute('DELETE FROM auth_sessions WHERE sid=? OR expires<=?',(old,time.time()))
   c.execute('INSERT INTO auth_sessions VALUES (?,?,?)',(new,r['name'],time.time()+1800))
   c.execute('INSERT INTO activity VALUES (?,?,?)',(r['name'],time.time(),'Successful login'))
  session.clear();session['sid']=new;session['csrf']=secrets.token_hex(32);session.permanent=True
 return jsonify(ok=True)
@app.post('/api/logout')
def logout():
 with db() as c:
  c.execute('DELETE FROM proofs WHERE sid=?',(session['sid'],))
  c.execute('DELETE FROM auth_sessions WHERE sid=?',(session['sid'],))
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
  notes=c.execute('SELECT * FROM user_notes WHERE name=? ORDER BY updated DESC,id',(user,)).fetchall()
  events=c.execute('SELECT t,event FROM activity WHERE name=? ORDER BY t DESC LIMIT 10',(user,)).fetchall()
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
   if c.execute('SELECT count(*) AS count FROM user_notes WHERE name=?',(user,)).fetchone()['count']>=200:return jsonify(error='Note limit reached'),409
   nid=secrets.token_hex(16);now=time.time()
   c.execute('INSERT INTO user_notes VALUES (?,?,?,?,?,?)',(nid,user,title.strip(),body,now,now))
  else:
   if action=='update':r=c.execute('UPDATE user_notes SET title=?,body=?,updated=? WHERE id=? AND name=?',(title.strip(),body,time.time(),nid,user))
   else:r=c.execute('DELETE FROM user_notes WHERE id=? AND name=?',(nid,user))
   if not r.rowcount:return jsonify(error='Note not found'),404
 return jsonify(ok=True,id=nid)
if __name__=='__main__':app.run(host='127.0.0.1',port=5000,ssl_context='adhoc',debug=False)
