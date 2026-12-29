"""Unprivileged proof transport. No release, Docker or shell."""
import base64,json,os,pathlib,re,secrets,ssl,time,urllib.request,urllib.error
from release_transport import canonical,decoded,read,need,NoRedirect,ORIGIN,MAX,PROTOCOL,OUT,IN
PREFIX='/api/contabo/proofs/'
def send(route,body,token):
 need(route in ('poll','progress') and type(body) is bytes and 0<len(body)<=MAX);url=ORIGIN+PREFIX+route
 req=urllib.request.Request(url,data=body,method='POST',headers={'Content-Type':'application/json','OAI-Sites-Authorization':'Bearer '+token});opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
 try:r=opener.open(req,timeout=10)
 except urllib.error.HTTPError as x:r=x
 with r:
  need(r.status in (200,409,503) and r.url==url);raw=r.read(MAX+1);need(len(raw)<=MAX);return r.status,json.loads(raw)
def poll_envelope(key,now):
 nonce=secrets.token_hex(24);data=canonical({'kind':'proof-poll'}).decode('ascii');sig=key.sign('\n'.join((PROTOCOL,'POST '+PREFIX+'poll',str(now),nonce,data,'')).encode('ascii'))
 return canonical(dict(protocol=PROTOCOL,at=now,nonce=nonce,data=data,signature=base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')))
def cycle(key,token,out=OUT,inbox=IN,clock=lambda:int(time.time()),transport=send):
 import tempfile,stat
 p=out/'proof-progress.json'
 if p.exists():
  raw=read(p,(0,),(0o444,));e=decoded(raw)
  if type(e.get('at')) is int and abs(clock()-e['at'])<=25:
   need(e.get('protocol')==PROTOCOL and decoded(e['data'].encode('ascii')).get('kind') in ('root-proof-heartbeat','root-proof-progress','root-proof-recovery-progress'))
   code,res=transport('progress',raw,token);need(code in (200,409,503))
 code,res=transport('poll',poll_envelope(key,clock()),token)
 if code==503 and res=={'state':'proof-executor-not-enrolled'}:return 'PROOFS_DISABLED'
 need(code==200 and set(res)=={'state','envelope'} and res['state']=='proof-poll')
 if res['envelope'] is None:return 'PROOFS_IDLE'
 b=res['envelope'].encode('ascii');need(0<len(b)<=4096);e=decoded(b);need(set(e)=={'payload','signature'} and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']))
 data=decoded(e['payload'].encode('ascii'));need(data.get('action')=='generate-proofs-no-release' and re.fullmatch('[a-f0-9]{48}',data.get('ticket','')) and type(data.get('expiresAt')) is int and clock()<data['expiresAt'])
 st=inbox.lstat();need(inbox.resolve()==inbox and stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700)
 fd,tmp=tempfile.mkstemp(prefix='.proof-ticket-',dir=inbox)
 try:
  with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
  os.replace(tmp,inbox/'proof-ticket.json');d=os.open(inbox,os.O_RDONLY|os.O_DIRECTORY)
  try:os.fsync(d)
  finally:os.close(d)
 finally:
  if os.path.lexists(tmp):os.unlink(tmp)
 return 'PROOF_TICKET_STAGED_NO_AUTHORITY'
