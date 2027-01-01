"""Actual Pro/SQL and unchanged public prior Node; hosted CI only.
Called by the existing isolated Pro coordinator lab, never production.
"""
import pathlib, time
from contract import require,digest
from journal import read,put
from steady_recovery import Recovery,enrollment,SCOPE
from datomic_pro_application_lab import ProLab,call

class ProSteadyAdapter:
    def __init__(self,lab,node,storage,native,boot,native_read,boot_read,interrupt=False):
        self.l=lab;self.node=node;self.storage=storage;self.native=native;self.boot=boot
        self.native_read=native_read;self.boot_read=boot_read
        self.interrupt=interrupt;self.restart_calls=0
    def storage_id(self,verify_native=False):
        l=self.l
        ids={k:l.owned('container',getattr(l,k)) for k in ('pg','tx','peer')}
        require(all(x['State']['Running'] and not x['HostConfig']['PortBindings'] for x in ids.values()),'steady-pro-storage-holders')
        l.owned('volume',l.pgvol)
        native=self.native_read(l) if verify_native else self.native
        return digest({**{k:x['Id'] for k,x in ids.items()},'volume':l.pgvol,'native':native})
    def observe(self):
        l=self.l;x=l.node_state('prior');st=x['State']
        require(x['Id']==self.node and self.storage_id()==self.storage and self.boot_read()==self.boot,'steady-pro-exact-pins')
        writer=l.maintenance('status')['phase']
        node='absent'
        if st['Running']:
            try:node=l.node_maintenance('status')['phase']
            except Exception:node='starting'
        return {'scope':SCOPE,'nodeId':x['Id'],'imageSha':x['Image'].removeprefix('sha256:'),'storageSha':self.storage,'bootSha':digest(self.boot),
                'startSha':digest(st['StartedAt']),'finishedSha':digest(st['FinishedAt']),'running':st['Running'],'exitCode':st['ExitCode'],'oom':st['OOMKilled'],
                'writerPhase':writer,'nodePhase':node,'exclusive':set(call('ps','-aq','--no-trunc','--filter','volume='+l.node_data).stdout.decode().split())=={x['Id']},'whatsappReady':False}
    def freeze(self):
        l=self.l;s=self.observe();require(not s['running'],'steady-pro-node-already-dead')
        if s['writerPhase']=='open':
            q=l.maintenance('enter?timeoutMs=10000');require(q['quiescent'] is True,'steady-pro-drain')
        if l.maintenance('status')['phase']=='quiescent':
            l.phase('quiescent');l.maintenance('freeze')
        l.phase('frozen')
    def restart(self):
        s=self.observe();require(not s['running'] and s['writerPhase']=='frozen','steady-pro-restart')
        self.restart_calls+=1;call('start',self.node,timeout=20)
        if self.interrupt:raise SystemExit('simulated-loop-interruption-after-docker-start')
    def verify_frozen(self):
        l=self.l;l.wait_node('prior',deadline_seconds=35)
        if l.node_maintenance('status')['phase']=='open':
            q=l.node_maintenance('enter?timeoutMs=10000','POST');require(q['quiescent'] is True and q['durable'] is True,'steady-pro-node-drain')
        l.node_phase('quiescent');l.phase('frozen');l.client('frozen')
        require(self.storage_id(True)==self.storage,'steady-pro-native-id')
    def resume(self):self.l.resume()
    def verify_open(self):
        l=self.l;l.wait_node('prior',deadline_seconds=15);l.phase('open');l.node_phase('open');l.client('prior-only')
        require(self.storage_id(True)==self.storage,'steady-pro-native-id')
    def preserve_safe(self):
        # Scope only the exact fixture holder; no broad docker stop/rm.
        s=self.observe()
        if s['running']:call('kill','--signal','KILL',self.node,timeout=15)
        self.freeze()
        s=self.observe();return not s['running'] and s['writerPhase']=='frozen'

def steady_case(base,builder,scope,native_identity,boot_id,cleanup_case):
    scope()
    root=base/'steady-recovery';root.mkdir(mode=0o700)
    runtime=root/'runtime';runtime.mkdir(mode=0o700)
    j=root/'incident';j.mkdir(mode=0o700);deploy=root/'journal';deploy.mkdir(mode=0o700)
    l=ProLab(runtime);l.images=builder.images.copy();l.pro=builder.pro
    try:
        l.setup_runtime();node=l.start_node('prior');l.phase('open');l.node_phase('open');l.client('initial')
        native=native_identity(l);boot=boot_id()
        storage=digest({**{k:l.owned('container',getattr(l,k))['Id'] for k in ('pg','tx','peer')},'volume':l.pgvol,'native':native})
        # Preserve an actual healthy enrollment before the injected incident.
        a=ProSteadyAdapter(l,node,storage,native,boot,native_identity,boot_id,interrupt=True)
        pin=enrollment(a.observe());put(root/'enrollment.json',pin)
        started=time.monotonic()
        call('kill','--signal','KILL',node,timeout=15)
        require(not a.observe()['running'],'steady-pro-injected-node-death')
        try:Recovery(j,deploy,a,read(root/'enrollment.json')).run()
        except SystemExit:pass
        else:raise ValueError('steady-pro-interruption-not-observed')
        live=a.observe();require(live['running'] and live['writerPhase']=='frozen' and a.restart_calls==1,'steady-pro-exact-restart-effect')
        # Reconstruct the coordinator/adapter; retain its root-local journal.
        b=ProSteadyAdapter(l,node,storage,native,boot,native_identity,boot_id)
        require(Recovery(j,deploy,b,read(root/'enrollment.json')).run()=='recovered','steady-pro-recovery')
        require(b.restart_calls==0 and b.observe()['startSha']==live['startSha'],'steady-pro-no-replay')
        d=read(j/'detected.json');r=read(j/'complete.json')
        require(d['role']=='node' and d['exitCode']==137 and r['whatsappReady'] is False and r['httpOnlyReady'] is True,'steady-pro-durable-diagnostic')
        # Old real HTTP trainer/kit receipt/platform block read back; same DB
        # native identity, same Node container, actual health, no Chromium.
        duration=round(time.monotonic()-started,3)
        require(duration<120,'steady-pro-lab-budget')
        print('PRO_STEADY_RECOVERY_ACTUAL_SAME_IMAGE_SQL_PASS',duration,'restartEffects=1','whatsappReady=false',flush=True)
        print('PRO_STEADY_RECOVERY_DURABLE_DIAGNOSTIC',d['role'],d['reason'],d['exitCode'],'no-replay',flush=True)
    finally:cleanup_case(l)
