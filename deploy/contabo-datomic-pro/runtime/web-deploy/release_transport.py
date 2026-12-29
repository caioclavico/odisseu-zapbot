"""Unprivileged outbound transport. No root key, subprocess, sudo or Docker.

Forward root-signed readiness/receipts and retrieve opaque signed tickets.
The root executor must independently validate every ticket and local plan.
"""
import base64,hashlib,json,os,pathlib,re,secrets,ssl,stat,tempfile,time,urllib.request,urllib.error
ORIGIN='https://deploy-odisseu-clavico.ovalcord9.chatgpt.site'
PREFIX='/api/contabo/release/'
PROTOCOL='odisseu-contabo-release-machine-v1'
OUT=pathlib.Path('/run/odisseu-sealed-release-public')
IN=pathlib.Path('/var/lib/odisseu-release-transport')
MAX=16384
PREP_PREFIX='/api/contabo/prepare/'
MAX_ARTIFACT=2*1024*1024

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
def envelope(route,payload,key,at=None,nonce=None,prefix=PREFIX):
 need((prefix==PREFIX and route=='poll') or (prefix==PREP_PREFIX and route in ('poll','artifact')));at=int(time.time()) if at is None else at;nonce=secrets.token_hex(24) if nonce is None else nonce
 data=canonical(payload).decode('ascii');sig=key.sign('\n'.join((PROTOCOL,'POST '+prefix+route,str(at),nonce,data,'')).encode('ascii'))
 return canonical(dict(protocol=PROTOCOL,at=at,nonce=nonce,data=data,signature=base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')))
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**kw):raise ValueError('redirect-refused')
def send(route,body,token):
 need(route in ('poll','readiness','receipt','progress') and type(body) is bytes and 0<len(body)<=MAX)
 url=ORIGIN+PREFIX+route
 q=urllib.request.Request(url,data=body,method='POST',headers={'Content-Type':'application/json','OAI-Sites-Authorization':'Bearer '+token})
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
 try:r=opener.open(q,timeout=10)
 except urllib.error.HTTPError as x:r=x
 with r:
  need(r.status in (200,409,503) and r.url==url);raw=r.read(MAX+1);need(len(raw)<=MAX);return r.status,json.loads(raw)
def forwardable(raw,route,now):
 e=decoded(raw)
 need(set(e)=={'protocol','at','nonce','data','signature'} and e['protocol']==PROTOCOL and type(e['at']) is int and abs(now-e['at'])<=25 and re.fullmatch('[a-f0-9]{48}',e['nonce']) and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']))
 data=decoded(e['data'].encode('ascii'))
 need(data.get('kind')=={'readiness':'root-readiness','receipt':'root-receipt','progress':'root-release-progress'}[route])
 return raw
def store_ticket(directory,raw,name='ticket.json'):
 # No authority here. Root uses separately pinned Site signature before
 # consuming this opaque file. A network attacker cannot pick a path.
 need(name in ('ticket.json','prepare-ticket.json') and type(raw) is str and len(raw)<=MAX);b=raw.encode('ascii');e=decoded(b);need(set(e)=={'payload','signature'} and type(e['payload']) is str and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']))
 st=directory.lstat();need(directory.resolve()==directory and stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700)
 fd,tmp=tempfile.mkstemp(prefix='.transport-',dir=directory)
 try:
  with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
  os.replace(tmp,directory/name)
  d=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
  try:os.fsync(d)
  finally:os.close(d)
 finally:
  if os.path.lexists(tmp):os.unlink(tmp)
def cycle(key,token,out=OUT,inbox=IN,clock=lambda:int(time.time()),transport=send):
 for route in ('progress','receipt','readiness'):
  p=out/('release-progress.json' if route=='progress' else route+'.json')
  if not p.exists():continue
  try:
   raw=read(p,(0,),(0o444,))
   try:forwardable(raw,route,clock())
   except ValueError:continue # root must refresh signature; do not edit it
   code,res=transport(route,raw,token);need(code in (200,409,503) and isinstance(res,dict))
  except Exception:
   # A display-only route must never prevent forwarding a terminal receipt.
   if route!='progress':raise
 code,res=transport('poll',envelope('poll',{'kind':'release-poll'},key,clock()),token)
 if code==503 and res=={'state':'executor-not-enrolled','ready':False}:return 'SEALED_RELEASE_DISABLED'
 need(code==200 and set(res)=={'state','envelope'} and res['state']=='sealed-poll')
 if res['envelope'] is None:return 'SEALED_TRANSPORT_IDLE'
 store_ticket(inbox,res['envelope']);return 'SEALED_TICKET_STAGED_NO_AUTHORITY'
def send_prep(route,body,token):
 need(route in ('poll','receipt','artifact','progress') and type(body) is bytes and 0<len(body)<=MAX)
 url=ORIGIN+PREP_PREFIX+route
 req=urllib.request.Request(url,data=body,method='POST',headers={'Content-Type':'application/json','OAI-Sites-Authorization':'Bearer '+token})
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
 try:r=opener.open(req,timeout=20)
 except urllib.error.HTTPError as x:r=x
 with r:
  need(r.status in (200,409,503) and r.url==url)
  limit=MAX_ARTIFACT if route=='artifact' and r.status==200 else MAX
  raw=r.read(limit+1);need(len(raw)<=limit)
  if route=='artifact' and r.status==200:
   need(r.headers.get_content_type()=='application/zip');return r.status,raw
  return r.status,json.loads(raw)
def store_artifact(directory,raw):
 st=directory.lstat();need(directory.resolve()==directory and stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700)
 fd,tmp=tempfile.mkstemp(prefix='.artifact-',dir=directory)
 try:
  with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
  os.replace(tmp,directory/'prepare-artifact.zip')
  d=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
  try:os.fsync(d)
  finally:os.close(d)
 finally:
  if os.path.lexists(tmp):os.unlink(tmp)
def prep_cycle(key,token,out=OUT,inbox=IN,clock=lambda:int(time.time()),transport=send_prep):
 for route in ('progress','receipt'):
  p=out/('prepare-'+route+'.json')
  if p.exists():
   try:
    raw=read(p,(0,),(0o444,));e=decoded(raw)
    if type(e.get('at')) is int and abs(clock()-e['at'])<=25:
     need(e.get('protocol')==PROTOCOL and decoded(e['data'].encode('ascii')).get('kind')=={'progress':'root-prep-progress','receipt':'root-prep-receipt'}[route])
     code,res=transport(route,raw,token);need(code in (200,409,503))
   except Exception:
    if route!='progress':raise
 code,res=transport('poll',envelope('poll',{'kind':'prepare-poll'},key,clock(),prefix=PREP_PREFIX),token)
 if code==503 and res=={'state':'preparation-not-enrolled'}:return 'PREPARATION_DISABLED'
 need(code==200 and set(res)=={'state','job'} and res['state']=='prepare-poll')
 j=res['job']
 if j is None:return 'PREPARATION_IDLE'
 need(type(j) is dict and set(j)=={'ticket','envelope'} and re.fullmatch('[a-f0-9]{48}',j['ticket']))
 e=decoded(j['envelope'].encode('ascii'));payload=decoded(e['payload'].encode('ascii'))
 # This is only an untrusted transport bound: root verifies both independently.
 need(payload.get('ticket')==j['ticket'] and payload.get('action')=='prepare-node-only' and type(payload.get('expiresAt')) is int and clock()<payload['expiresAt'])
 size=payload.get('artifactSize');digest=payload.get('artifactSha256')
 need(type(size) is int and 0<size<=MAX_ARTIFACT and isinstance(digest,str) and re.fullmatch('[a-f0-9]{64}',digest))
 code,blob=transport('artifact',envelope('artifact',{'kind':'prepare-artifact','ticket':j['ticket']},key,clock(),prefix=PREP_PREFIX),token)
 need(code==200 and type(blob) is bytes and len(blob)==size and hashlib.sha256(blob).hexdigest()==digest)
 # Publish ticket last. Root rejects a mismatched artifact on any race.
 store_artifact(inbox,blob);store_ticket(inbox,j['envelope'],'prepare-ticket.json')
 return 'PREPARATION_ARTIFACT_STAGED_NO_AUTHORITY'
def main():
 from cryptography.hazmat.primitives.serialization import load_der_private_key
 directory=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY'])
 key=load_der_private_key(read(directory/'transport-key',(0,os.getuid()),(0o400,0o440),256),password=None)
 token=read(directory/'site-token',(0,os.getuid()),(0o400,0o440),512).decode('ascii');need(re.fullmatch('[A-Za-z0-9_-]{43}',token))
 failed=False
 try:print(prep_cycle(key,token),flush=True)
 except Exception as e:print('SEALED_PREPARATION_TRANSPORT_REFUSED',type(e).__name__,flush=True);failed=True
 # Release mode is separately gated by Site; disabled is a normal idle state.
 try:print(cycle(key,token),flush=True)
 except Exception as e:print('SEALED_RELEASE_TRANSPORT_REFUSED',type(e).__name__,flush=True);failed=True
 if failed:raise SystemExit(2)
if __name__=='__main__':
 try:main()
 except Exception as e:print('SEALED_TRANSPORT_REFUSED',type(e).__name__,flush=True);raise SystemExit(2)
