"""Unprivileged outbound transport. No root key, subprocess, sudo or Docker.

Forward root-signed readiness/receipts and retrieve opaque signed tickets.
The root executor must independently validate every ticket and local plan.
"""
import base64,json,os,pathlib,re,secrets,ssl,stat,tempfile,time,urllib.request,urllib.error
ORIGIN='https://deploy-odisseu-clavico.ovalcord9.chatgpt.site'
PREFIX='/api/contabo/release/'
PROTOCOL='odisseu-contabo-release-machine-v1'
OUT=pathlib.Path('/run/odisseu-sealed-release-public')
IN=pathlib.Path('/var/lib/odisseu-release-transport')
MAX=16384

def need(v):
 if not v:raise ValueError('release-transport-refused')
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def decoded(raw):
 need(type(raw) is bytes and 0<len(raw)<=MAX);v=json.loads(raw.decode('ascii'));need(canonical(v)==raw);return v
def read(path,owners,modes,max_size=MAX):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid in owners and stat.S_IMODE(s.st_mode) in modes and 0<s.st_size<=max_size)
  if stat.S_IMODE(s.st_mode)==0o440:need(s.st_gid in (0,os.getegid()))
  with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(max_size+1)
  need(len(raw)==s.st_size);return raw
 finally:os.close(fd)
def envelope(route,payload,key,at=None,nonce=None):
 need(route=='poll');at=int(time.time()) if at is None else at;nonce=secrets.token_hex(24) if nonce is None else nonce
 data=canonical(payload).decode('ascii');sig=key.sign('\n'.join((PROTOCOL,'POST '+PREFIX+route,str(at),nonce,data,'')).encode('ascii'))
 return canonical(dict(protocol=PROTOCOL,at=at,nonce=nonce,data=data,signature=base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')))
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**kw):raise ValueError('redirect-refused')
def send(route,body,token):
 need(route in ('poll','readiness','receipt') and type(body) is bytes and 0<len(body)<=MAX)
 url=ORIGIN+PREFIX+route
 q=urllib.request.Request(url,data=body,method='POST',headers={'Content-Type':'application/json','OAI-Sites-Authorization':'Bearer '+token})
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
 try:r=opener.open(q,timeout=10)
 except urllib.error.HTTPError as x:r=x
 with r:
  need(r.status in (200,409) and r.url==url);raw=r.read(MAX+1);need(len(raw)<=MAX);return r.status,json.loads(raw)
def forwardable(raw,route,now):
 e=decoded(raw)
 need(set(e)=={'protocol','at','nonce','data','signature'} and e['protocol']==PROTOCOL and type(e['at']) is int and abs(now-e['at'])<=25 and re.fullmatch('[a-f0-9]{48}',e['nonce']) and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']))
 data=decoded(e['data'].encode('ascii'))
 need(data.get('kind')==('root-readiness' if route=='readiness' else 'root-receipt'))
 return raw
def store_ticket(directory,raw):
 # No authority here. Root uses separately pinned Site signature before
 # consuming this opaque file. A network attacker cannot pick a path.
 need(type(raw) is str and len(raw)<=MAX);b=raw.encode('ascii');e=decoded(b);need(set(e)=={'payload','signature'} and type(e['payload']) is str and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']))
 st=directory.lstat();need(directory.resolve()==directory and stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700)
 fd,tmp=tempfile.mkstemp(prefix='.transport-',dir=directory)
 try:
  with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
  os.replace(tmp,directory/'ticket.json')
  d=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
  try:os.fsync(d)
  finally:os.close(d)
 finally:
  if os.path.lexists(tmp):os.unlink(tmp)
def cycle(key,token,out=OUT,inbox=IN,clock=lambda:int(time.time()),transport=send):
 for route in ('receipt','readiness'):
  p=out/(route+'.json')
  if not p.exists():continue
  raw=read(p,(0,),(0o444,))
  try:forwardable(raw,route,clock())
  except ValueError:continue # root must refresh signature; do not edit it
  code,res=transport(route,raw,token);need(code in (200,409) and isinstance(res,dict))
 code,res=transport('poll',envelope('poll',{'kind':'release-poll'},key,clock()),token)
 need(code==200 and set(res)=={'state','envelope'} and res['state']=='sealed-poll')
 if res['envelope'] is None:return 'SEALED_TRANSPORT_IDLE'
 store_ticket(inbox,res['envelope']);return 'SEALED_TICKET_STAGED_NO_AUTHORITY'
def main():
 from cryptography.hazmat.primitives.serialization import load_der_private_key
 directory=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY'])
 key=load_der_private_key(read(directory/'transport-key',(0,os.getuid()),(0o400,0o440),256),password=None)
 token=read(directory/'site-token',(0,os.getuid()),(0o400,0o440),512).decode('ascii');need(re.fullmatch('[A-Za-z0-9_-]{43}',token))
 print(cycle(key,token),flush=True)
if __name__=='__main__':
 try:main()
 except Exception as e:print('SEALED_TRANSPORT_REFUSED',type(e).__name__,flush=True);raise SystemExit(2)
