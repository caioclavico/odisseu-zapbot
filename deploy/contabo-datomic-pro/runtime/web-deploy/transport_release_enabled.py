"""Installed transport entrypoint; prep, proof and sealed release endpoints; no Docker/sudo."""
import os,pathlib,re,sys
if __name__=='__main__' and sys.flags.isolated:sys.path.insert(0,'/opt/odisseu-contabo-release-code')
from cryptography.hazmat.primitives.serialization import load_der_private_key
from release_transport import read,need,prep_cycle,cycle as release_cycle
from proof_transport import cycle as proof_cycle

def main():
 d=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY']);k=load_der_private_key(read(d/'transport-key',(0,os.getuid()),(0o400,0o440),256),None)
 token=read(d/'site-token',(0,os.getuid()),(0o400,0o440),512).decode('ascii');need(re.fullmatch('[A-Za-z0-9_-]{43}',token));failed=False
 for fn in (prep_cycle,proof_cycle,release_cycle):
  try:print(fn(k,token),flush=True)
  except Exception as e:print('PREPARATION_PROOFS_TRANSPORT_REFUSED',type(e).__name__,flush=True);failed=True
 if failed:raise SystemExit(2)
if __name__=='__main__':
 try:main()
 except Exception as e:print('PREPARATION_PROOFS_TRANSPORT_REFUSED',type(e).__name__,flush=True);raise SystemExit(2)
