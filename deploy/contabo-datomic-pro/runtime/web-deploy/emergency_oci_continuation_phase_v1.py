"""Typed owner-only CLI, fixed root transport for continuation receipt."""
import os,sys,pathlib,subprocess,re,uuid,base64,secrets,time,json,ssl,urllib.request,urllib.error
SRC=pathlib.Path(__file__).resolve().parent;PUBLIC=pathlib.Path('/opt/odisseu-emergency-witness-reviewed-v1-c5270953');sys.path.insert(0,str(PUBLIC));sys.path.insert(0,str(SRC))
from plan_contract import canonical,decode,require,sha,matches,HEX40,HEX64,TICKET
from machine_v2 import PROTOCOL,PREFIX,MAX
from transport_v2 import ORIGIN,NoRedirect
ROUTE='release/emergency-witness-image-v1-prepared-continuation';KIND='root-emergency-witness-image-v1-prepared-continuation'
def clock():return int(time.time())
def packet(data,key,at,nonce=None):
 require(data['kind']==KIND,'emergency-continuation-machine-kind');nonce=secrets.token_hex(24) if nonce is None else nonce;require(matches(TICKET,nonce),'emergency-continuation-machine-nonce');raw=canonical(data).decode('ascii');sig=key.sign('\n'.join((PROTOCOL,'POST '+PREFIX+ROUTE,str(at),nonce,raw,'')).encode('ascii'));require(type(sig)is bytes and len(sig)==64,'emergency-continuation-machine-signature');out=canonical({'protocol':PROTOCOL,'at':at,'nonce':nonce,'data':raw,'signature':base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')});require(len(out)<=MAX,'emergency-continuation-machine-size');return out

def relay_child():
 from release_transport import read
 require(os.geteuid()!=0 and sys.argv[1:]==['relay-child'],'emergency-continuation-relay-child');raw=sys.stdin.buffer.read(MAX+1);e=decode(raw,MAX);require(set(e)=={'protocol','at','nonce','data','signature'} and e['protocol']==PROTOCOL and type(e['at'])is int and abs(clock()-e['at'])<=25 and matches(TICKET,e['nonce']) and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']) and decode(e['data'].encode(),MAX)['kind']==KIND,'emergency-continuation-relay-envelope')
 cred=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY']);token=read(cred/'site-token',(0,os.getuid()),(0o400,0o440),512).decode('ascii');require(re.fullmatch('[A-Za-z0-9_-]{43}',token),'emergency-continuation-relay-token');url=ORIGIN+PREFIX+ROUTE;req=urllib.request.Request(url,data=raw,method='POST',headers={'Content-Type':'application/json','OAI-Sites-Authorization':'Bearer '+token});opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
 try:r=opener.open(req,timeout=30)
 except urllib.error.HTTPError as ex:r=ex
 with r:
  require(r.status in (200,409,503) and r.url==url,'emergency-continuation-relay-response');v=r.read(MAX+1);require(len(v)<=MAX,'emergency-continuation-relay-size');print(canonical({'http':r.status,'response':json.loads(v)}).decode(),flush=True)

def relay(raw):
 args=['/usr/bin/systemd-run','--pipe','--wait','--collect','--quiet','--unit=odisseu-emergency-oci-relay-'+uuid.uuid4().hex,'-p','User=odisseu-release-v2-transport','-p','Group=odisseu-release-v2-transport','-p','NoNewPrivileges=yes','-p','CapabilityBoundingSet=','-p','PrivateTmp=yes','-p','PrivateDevices=yes','-p','ProtectSystem=strict','-p','ProtectHome=yes','-p','ProtectKernelTunables=yes','-p','ProtectKernelModules=yes','-p','ProtectControlGroups=yes','-p','RestrictSUIDSGID=yes','-p','RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6','-p','InaccessiblePaths=-/run/docker.sock -/var/run/docker.sock -/opt/odisseu-contabo-production -/opt/odisseu-contabo-sealed-release-v1 -/opt/odisseu-contabo-sealed-release-v2 -/opt/odisseu-independent-recovery-v1','-p','LoadCredential=site-token:/opt/odisseu-contabo-sealed-release-v2/identity/site-token','/usr/bin/python3','-I','-B',str(SRC/'emergency_oci_continuation_phase_v1.py'),'relay-child']
 q=subprocess.run(args,input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=45);require(q.returncode==0,'emergency-continuation-relay-failed-preserved');v=decode(q.stdout.strip(),MAX);require(v['http']==200 and type(v['response'])is dict,'emergency-continuation-site-refused-preserved');return v['response']

def main():
 if sys.argv[1:]==['relay-child']:return relay_child()
 require(os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode,'emergency-continuation-root')
 from emergency_oci_continuation_entry_v1 import review,continue_promotion,finish_completed,relay_data,attempt,read
 import argparse
 p=argparse.ArgumentParser();p.add_argument('phase',choices=('review','continue','finish-prepared','relay-prepared'));p.add_argument('review');p.add_argument('ticket');p.add_argument('pins',nargs='*');q=p.parse_args();require(matches(HEX64,q.review) and matches(TICKET,q.ticket),'emergency-continuation-cli-pins')
 if q.phase=='review':
  require(len(q.pins)==3 and matches(HEX40,q.pins[0]) and matches(HEX40,q.pins[1]) and matches(HEX64,q.pins[2]),'emergency-continuation-review-args');artifact=read(SRC/'supplement.zip',0o444,1024*1024);require(sha(artifact)==q.pins[2],'emergency-continuation-zip-pin');print(canonical(review(q.review,q.ticket,q.pins[0],q.pins[1],artifact,SRC)).decode(),flush=True);return
 if q.phase=='continue':
  require(len(q.pins)==1 and matches(HEX64,q.pins[0]),'emergency-continuation-owner-args');_,d,_,_=attempt(q.review,q.ticket);raw=read(d/'owner-input.json');require(sha(raw)==q.pins[0],'emergency-continuation-owner-pin');continue_promotion(q.review,q.ticket,raw,SRC)
 elif q.phase=='finish-prepared':
  require(not q.pins,'emergency-continuation-finish-args');finish_completed(q.review,q.ticket)
 else:require(not q.pins,'emergency-continuation-relay-args')
 data,key=relay_data(q.review,q.ticket);print('EMERGENCY_CONTINUATION_PREPARED_DURABLE_NO_RELEASE',flush=True);r=relay(packet(data,key,clock()));require(r.get('state')=='prepared-frozen' and r.get('preparedReceiptSha256')==sha(data['preparedReceiptEnvelope'].encode()) and r.get('releaseAuthority') is False,'emergency-continuation-site-receipt');print('EMERGENCY_CONTINUATION_SITE_ACK_NO_RELEASE',r['state'],flush=True)
if __name__=='__main__':
 try:main()
 except Exception as e:
  import traceback
  print('EMERGENCY_OCI_CONTINUATION_REFUSED_PRESERVED',type(e).__name__,str(e) if re.fullmatch('[a-z][a-z0-9-]{2,120}',str(e)) else '',[(pathlib.Path(f.filename).name,f.lineno,f.name) for f in traceback.extract_tb(e.__traceback__)][-12:],flush=True);raise SystemExit(2)
