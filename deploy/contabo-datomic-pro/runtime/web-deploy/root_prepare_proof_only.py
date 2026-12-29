"""Installed root entrypoint: prepare+proof only; release is never callable."""
import os,pathlib,pwd,stat,sys
if __name__=='__main__' and sys.flags.isolated:sys.path.insert(0,'/opt/odisseu-contabo-release-code')
from cryptography.hazmat.primitives.serialization import load_der_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from plan_contract import require,decode,pinned_ed25519_verifier
from preparation_bridge import cycle as prepare,read_exact
from root_bridge import write_public
from production_guard import guard
from proof_bridge import cycle as proofs

def main():
 base=pathlib.Path('/opt/odisseu-contabo-sealed-release-v1');require(os.geteuid()==0 and not os.path.lexists(base/'admitted'),'proof-only-no-admission')
 k=load_der_private_key(read_exact(base/'identity/root-signing.der',0,0o600,256),None);require(isinstance(k,Ed25519PrivateKey),'root-key')
 c=decode(read_exact(base/'identity/site-public.json',0,0o400,4096));require(set(c)=={'siteSPKI','siteKeySha256'},'site-public');verify=pinned_ed25519_verifier(c['siteSPKI'],c['siteKeySha256'])
 uid=pwd.getpwnam('odisseu-release-transport').pw_uid;require(uid>0,'uid');out=pathlib.Path('/run/odisseu-sealed-release-public');inbox=pathlib.Path('/var/lib/odisseu-release-transport')
 require(inbox.exists(),'transport-directory')
 from root_progress import Progress
 import time
 progress=Progress('prepare',k,lambda n,b:write_public(out,n,b),lambda:int(time.time())).start()
 try:print(prepare(base,inbox,uid,verify,k,lambda n,b:write_public(out,n,b),guard,on_progress=progress),flush=True)
 finally:progress.close()
 print(proofs(base,inbox,uid,out,verify,k),flush=True)
if __name__=='__main__':
 try:main()
 except Exception as e:print('PREPARATION_PROOFS_ROOT_REFUSED',type(e).__name__,flush=True);raise SystemExit(2)
