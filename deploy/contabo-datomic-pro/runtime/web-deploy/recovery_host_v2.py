"""Recovery-only read adapter wrapping the already enrolled Host methods.
The evidence module and its owner-pinned hash never change."""
from pathlib import Path
from plan_contract import require,sha,canonical,decode,HEX64,matches
from preparation_bridge import read_exact
from candidate_abandon_v2 import verify_incumbent_snapshot,verify_successor_metadata
from node_successor_v2 import NodeDocker
from github_node_pack_v2 import verify_enrollment
from recovery_code_v2 import installed_pin

CODE=Path('/opt/odisseu-contabo-release-code-v2')
CONFIG=Path('/etc/odisseu-contabo-release-v2')
UNIT='odisseu-contabo-host-controller-v1.service'

def snapshot(host,profile_sha):
    c=host.context();live=host.live_light(c);svc=host.service()
    require(live['ready'] is True and live['writerOpen'] is True and live['sourceRetired'] is True and
        svc['ActiveState']=='active' and svc['Result']=='success' and int(svc['MainPID'])>0,'abandon-runtime-ready')
    # Read controller start monotonic time, not mutable logs or data.
    started=host.call(['/usr/bin/systemctl','show',UNIT,'-p','ExecMainStartTimestampMonotonic','--value']).decode('ascii').strip()
    require(started.isdigit() and int(started)>0,'abandon-controller-start')
    holders={}
    for k,v in c['top']['roles'].items():
        d=host.docker.inspect('container',v['id']);st=d['State']
        require(d['Id']==v['id'] and d['Image']==v['image_id'] and st['Running'] is True and st['Pid']>0 and
            type(st['StartedAt']) is str and bool(st['StartedAt']),'abandon-holder')
        holders[k]={'id':d['Id'],'image':d['Image'],'pid':st['Pid'],'startedAt':st['StartedAt']}
    require(set(holders)=={'node','writer','writer-tunnel','peer','peer-tunnel','native-reader','postgres','transactor'} and
        len({v['id'] for v in holders.values()})==8,'abandon-eight-holders')
    return {'controller':{'pid':int(svc['MainPID']),'startedAt':started,'codeSha256':c['receipt']['controllerSha256']},
        'holders':holders,'profileSha256':profile_sha,'identity':live['identity']}

class RecoveryHost:
    def __init__(self,runtime):
        self.rt=runtime
        # Existing admitted_host_v2.enroll returns methods all bound to the
        # same pinned Host instance. Do not replace the enrolled module.
        self.host=runtime.e.observe.__self__
        require(runtime.e.heartbeat.__self__ is self.host and runtime.e.verify_legacy_terminal.__self__ is self.host,'abandon-host-binding')
        self.base=runtime.root;self.profile=runtime.profile.sha256
    def pin(self):
        manifest=read_exact(CODE/'manifest.json',0,0o444,65536)
        t=decode(read_exact(CONFIG/'transport-profile.json',0,0o444,8192),8192)
        require(t['profileSha256']==self.profile and t['codeManifestSha256']==sha(manifest),'abandon-code-current')
        return installed_pin(self.base,self.rt.verify,self.profile,sha(manifest))
    def baseline(self):
        import base64
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        d=self.rt.baseline_key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
        raw=read_exact(self.base/'public-baseline.json',0,0o400,32768)
        b,policy=verify_enrollment(raw,base64.b64encode(d).decode('ascii'),sha(d))
        require(policy==self.rt.policy,'abandon-baseline-policy');return b
    def verify_incumbent(self,p,s,live):
        i=self.pin();b=self.baseline()
        require(i['failed']==s and sha(canonical(s))==p['failureReceiptSha256'] and
            (b['previousSourceSha'],b['previousVersion'])==(p['previousSourceSha'],p['previousVersion']),
            'abandon-code-scope')
        actual=snapshot(self.host,self.profile)
        return verify_incumbent_snapshot(p,s,live,i['snapshot'],actual,self.rt.e.verify_legacy_terminal,b['baselineFileHashes'],
            lambda:{k:sha(NodeDocker().read_slot(actual['holders']['node']['id'],k,self.rt.policy)) for k in self.rt.policy.slots})
    def verify_successor(self,p):
        self.pin();return verify_successor_metadata(p,self.host.github())
