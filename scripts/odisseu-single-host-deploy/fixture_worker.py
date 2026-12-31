"""Disposable isolated workload; no production imports."""
import json,os,socket,sys
from pathlib import Path
fd=int(sys.argv[1]);vault=Path(sys.argv[2]);fail=sys.argv[3]=='fail';s=socket.socket(fileno=fd);f=s.makefile('rwb',buffering=0)
# Independent kernel enforcement, not a simulated network or file flag.
try:open(vault/'state.db','rb')
except OSError:volume_denied=True
else:raise AssertionError('volume readable')
assert '0000000000000000' in next(x for x in Path('/proc/self/status').read_text().splitlines() if x.startswith('CapEff:'))
try:
 c=socket.create_connection(('127.0.0.1',int(sys.argv[4])),timeout=.5)
except OSError:network_denied=True
else:c.close();raise AssertionError('host network reachable')
def tx(v):f.write(json.dumps(v,separators=(',',':')).encode()+b'\n')
tx({'kind':'hello','volumeDenied':volume_denied,'networkDenied':network_denied,'netns':os.readlink('/proc/self/ns/net')})
drained=False;probes=0
for line in f:
 cmd=json.loads(line)
 if cmd=='probe':
  probes+=1
  if fail:tx({'status':500})
  elif probes<3:tx({'status':503})
  else:tx({'status':200,'nodeReady':True,'whatsappReady':True})
 elif cmd=='drain':drained=True;tx({'activeWrites':0,'failedWrites':0,'priorDrained':True})
 elif cmd=='write':tx({'writeRequest':not drained})
 elif cmd=='stop':tx({'stopping':True});break
 else:raise AssertionError('unknown fixture command')
