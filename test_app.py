import os,tempfile,unittest
from unittest.mock import patch
os.environ.pop('DATABASE_URL',None)
os.environ.pop('RENDER',None)
os.environ['ZKAUTH_ORIGIN']='https://localhost:5000'
folder=tempfile.TemporaryDirectory();os.environ['ZKAUTH_DB']=folder.name+'/test.db'
from app import app,db
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
def key(d):return Ed25519PrivateKey.from_private_bytes(bytes([d])*32)
def pub(d):return key(d).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
class Tests(unittest.TestCase):
 def setUp(self):
  self.client=app.test_client();self.client.get('/',base_url='https://localhost:5000')
  with db() as c:
   for t in ('ed_users','ed_proofs','rates','ed_sessions','ed_activity','ed_legacy_notes','ed_notes','ed_grants'):c.execute('DELETE FROM '+t)
 def post(self,path,data):
  with self.client.session_transaction() as s:csrf=s['csrf']
  return self.client.post('/api/'+path,json=data,base_url='https://localhost:5000',headers={'Origin':'https://localhost:5000','X-CSRF-Token':csrf})
 def start(self,mode,d=7,k=3,name='alice'):
  j={'mode':mode,'name':name}
  if mode=='register':
   with patch('app.verify_captcha',return_value=True):
    check=self.post('register/check',{'name':name,'captcha':'mock'})
   self.assertEqual(check.status_code,200)
   j['grant']=check.json['grant'];j['public_key']=pub(d)
  r=self.post('start',j);self.assertEqual(r.status_code,200);return r.json
 def finish(self,p,d=7,k=3):return self.post('finish',{'id':p['id'],'signature':key(d).sign(p['message'].encode()).hex()})
 def register(self):self.assertEqual(self.finish(self.start('register')).status_code,200)
 def test_login_replay(self):
  self.register();p=self.start('login');self.assertEqual(self.finish(p).status_code,200);self.assertEqual(self.finish(p).status_code,401)
 def test_wrong_key(self):
  self.register();p=self.start('login');self.assertEqual(self.finish(p,8).status_code,401);self.assertEqual(self.finish(p).status_code,401)
 def test_expired(self):
  self.register();p=self.start('login')
  with db() as c:c.execute('UPDATE ed_proofs SET expires=0')
  self.assertEqual(self.finish(p).status_code,401)
 def test_invalid_signature(self):self.assertEqual(self.post('finish',{'id':'missing','signature':'bad'}).status_code,401)
 def test_registration_proof(self):self.assertEqual(self.finish(self.start('register'),8).status_code,401)
 def test_dashboard_and_logout(self):
  self.assertEqual(self.client.get('/dashboard').status_code,302)
  self.assertEqual(self.client.get('/api/account').status_code,401)
  self.register();self.assertEqual(self.finish(self.start('login')).status_code,200)
  self.assertEqual(self.post('note',{'body':'private note'}).status_code,200)
  self.assertIn(b'private note',self.client.get('/notes').data)
  self.assertEqual(self.post('logout',{}).status_code,200)
  self.assertEqual(self.client.get('/api/account').status_code,401)
 def test_multiple_notes_and_ownership(self):
  self.register();self.assertEqual(self.finish(self.start('login')).status_code,200)
  one=self.post('note',{'title':'First','body':'alpha'}).json['id']
  two=self.post('note',{'title':'Second','body':'beta'}).json['id']
  self.assertNotEqual(one,two)
  self.assertEqual(self.post('note',{'action':'update','id':one,'title':'Edited','body':'changed'}).status_code,200)
  self.assertIn(b'changed',self.client.get('/notes').data)
  self.assertEqual(self.post('note',{'action':'delete','id':two}).status_code,200)
  with db() as c:
   c.execute('INSERT INTO ed_notes VALUES (?,?,?,?,?,?)',('other-note','bob','Secret','other private body',1,1))
  self.assertNotIn(b'other private body',self.client.get('/notes').data)
  self.assertEqual(self.post('note',{'action':'delete','id':'other-note'}).status_code,404)
  self.assertEqual(self.post('note',{'action':'update','id':'other-note','title':'bad','body':'bad'}).status_code,404)
 def test_unknown_user_challenge(self):
  p=self.start('login')
  self.assertIn('remaining_ms',p)
  # Dummy public point is G: even a mathematically valid proof for d=1 must fail.
  self.assertEqual(self.finish(p,1).status_code,401)
  self.assertEqual(self.client.get('/api/account').status_code,401)
 def test_regenerate_invalidates_old(self):
  self.register();old=self.start('login');new=self.start('login',k=4)
  self.assertEqual(self.finish(old).status_code,401)
  self.assertEqual(self.finish(new,k=4).status_code,200)
 def test_case_sensitive_username(self):
  self.assertEqual(self.finish(self.start('register',name='Alice')).status_code,200)
  self.assertEqual(self.finish(self.start('login',name='alice')).status_code,401)
  self.assertEqual(self.finish(self.start('register',d=8,name='alice'),8).status_code,200)
  self.assertEqual(self.finish(self.start('login',name='Alice')).status_code,200)
 def test_captcha_required(self):
  self.assertEqual(self.post('register/check',{'name':'alice'}).status_code,403)
  self.assertEqual(self.post('start',{'mode':'register','name':'alice','public_key':pub(7)}).status_code,403)
 def test_grant_bound_and_single_use(self):
  with patch('app.verify_captcha',return_value=True):
   grant=self.post('register/check',{'name':'alice','captcha':'mock'}).json['grant']
  j={'mode':'register','name':'bob','R':list(map(hx,G)),'Q':list(map(hx,G)),'grant':grant}
  self.assertEqual(self.post('start',j).status_code,403)
  j['name']='alice'
  self.assertEqual(self.post('start',j).status_code,200)
  self.assertEqual(self.post('start',j).status_code,403)
if __name__=='__main__':unittest.main()
