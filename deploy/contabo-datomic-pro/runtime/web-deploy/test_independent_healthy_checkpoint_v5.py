import os,tempfile,pathlib,unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_healthy_checkpoint_v5 import HealthyCheckpoint
from test_prior_restore_reconciliation_v2 import envelope,verify,NOW
from plan_contract import canonical,decode,sha
from phase_journal import Journal
from candidate_builder import exclusive
from prior_restore_activation_v2 import exact
from independent_recovery_v1 import Enrollment
from independent_recovery_machine_v1 import parse
from independent_recovery_transport_v1 import cycle as transport
from independent_healthy_checkpoint_v5 import cycle as root_cycle
from healthy_checkpoint_activation_v5 import activate
import healthy_checkpoint_v5 as v
class CheckpointWeb(unittest.TestCase):
 def test_typed_web_checkpoint_with_original_normal_root_signatures(self):self.run_flow()
 def test_expired_stage_ack_resume_are_only_renewed_after_exact_no_claim(self):self.run_flow(expire=True)
 def run_flow(self,expire=False):
    f=HealthyCheckpoint();f.setUp();self.addCleanup(f.doCleanups);z=f.z;uid=os.getuid()
    d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);p=pathlib.Path(d.name).resolve();jpath=p/'journal';jpath.mkdir(mode=0o700);j=Journal(jpath,uid);inside=p/'in';inside.mkdir(mode=0o700);out=p/'out';out.mkdir(mode=0o755)
    ik=Ed25519PrivateKey.generate();sk=Ed25519PrivateKey.generate();tk=Ed25519PrivateKey.generate();manifest=f.q['independentCodeManifestSha256'];old=f.q['oldProfileSha256'];new=f.q['newProfileSha256'];q={k:f.q[k] for k in v.REQUEST};qs=sha(canonical(q));t=f.q['ticket']
    state={'profile':old,'poll':None,'stage':None,'complete':None,'resume':None,'starts':0,'now':NOW,'unclaimed':[],'ticket':t}
    state['ap']=envelope(z.site,v.PROTOCOL,f.q)
    def review(m):
        self.assertEqual(m,manifest);return {'reviewRequest':canonical(q).decode(),'reviewRequestSha256':qs,'newBaselineEnvelope':f.nb.decode(),'releaseAuthority':False}
    def stage(qhash,raw):
        self.assertEqual(qhash,qs);self.assertEqual(raw,state['ap']);a=raw;root=v.stage(f.x.j,a,verify(z.site),lambda p:(f.a,f.lineage,f.history,f.stable),f.proof,lambda:state['now'],z.root.sign,verify(z.root));stage=z.base/('prior-recovery-stage-'+state['ticket']);stage.mkdir(mode=0o700)
        for n,b in [('owner-approval.json',a),('root-receipt.json',root),('new-profile.json',f.nr),('new-host-profile.json',f.nh),('new-evidence.py',f.ev),('new-baseline.json',f.nb),('old-manifest.json',f.om),('new-manifest.json',f.nm)]:exclusive(stage/n,b)
        return root,f.nb
    def activate_call(ticket,ack):
        self.assertEqual(ticket,state['ticket']);stage=z.base/('prior-recovery-stage-'+state['ticket'])
        c=activate(stage,f.x.j,base=z.base,code=z.code,config=z.config,new_code=f.nc,inbox=z.inbox,outbox=z.out,transport_uid=uid,ack_raw=ack,verify_site=verify(z.site),verify_root=verify(z.root),sign_root=z.root.sign,verify_staged=lambda *a:True,verify_authority=lambda:f.stable,verify_new=lambda *a:f.stable,history=f.history,quiescent=lambda:True,clock=lambda:state['now'],owner_uid=uid)
        state['normal']=new;return c
    class Resume:
        def verify_current(self,*a):return state['normal']==new and state['profile']==old
        def repin_and_start(self,*a):state['starts']+=1;state['profile']=new
        def verify_new(self,*a):return state['profile']==new and state['starts']==1
    def no_claim(qhash,raw,phase):
        self.assertEqual(qhash,qs);p=decode(decode(raw)['payload'].encode());t=p['ticket'];stage=z.base/('prior-recovery-stage-'+t)
        if phase=='stage':self.assertFalse(stage.exists());self.assertFalse((f.x.j.path/('healthy-checkpoint-'+t+'-intent.json')).exists())
        else:self.assertFalse((stage/'activation.intent').exists())
        return sha(canonical({'phase':phase,'ownerEnvelopeSha256':sha(raw),'releaseAuthority':False}))
    def root():
        e=Enrollment(state['profile'],f.a['rootReceiptSha256'] if state['profile']==old else sha(state['stage']),manifest)
        return root_cycle(j,e,ik,verify(sk),verify(z.site),verify(z.root),inside,out,transport_uid=uid,clock=lambda:state['now'],normal_profile=state.get('normal',old),resume_adapter=Resume(),owner_uid=uid,review_call=review,stage_call=stage,activate_call=activate_call,read_stage=lambda t:z.base/('prior-recovery-stage-'+t),unclaimed_call=no_claim)
    def http(route,raw,token):
        b=parse(route,raw,state['now'],verify(tk if route in ('heartbeat-transport','poll') else ik))
        if route=='checkpoint-ready':
            self.assertEqual(b['reviewRequestSha256'],qs)
            if state['stage'] is None:state['poll']=state['ap'].decode()
            return 200,{'state':'checkpoint-review-ready','reviewRequestSha256':qs,'releaseAuthority':False}
        if route=='checkpoint-stage':
            r=b['rootReceiptEnvelope'].encode();state['stage']=r;rr=v.signed(r,v.ROOT_PROTOCOL,verify(z.root));a={k:rr[k] for k in v.PINS-{'rootReceiptSha256'}};a.update(protocol=v.ACK_PROTOCOL,action='activate-healthy-checkpoint',rootReceiptSha256=sha(r),approvedAt=state['now'],expiresAt=state['now']+60);
            if 'ack' not in state:state['ack']=envelope(z.site,v.ACK_PROTOCOL,a);state['poll']=state['ack'].decode()

            return 200,{'state':'root-checkpoint-staged','rootReceiptSha256':sha(r),'releaseAuthority':False}
        if route=='checkpoint-complete':
            c=b['completionEnvelope'].encode();state['complete']=c;cc=v.verify_completion(c,verify(z.root),state['ack'],verify(z.site),state['stage'],state['ap'],f.nb,f.nm);q={k:cc[k] for k in v.PINS};q.update(protocol=v.RESUME_PROTOCOL,action='resume-healthy-checkpoint',ackSha256=sha(state['ack']),activationCompleteSha256=sha(c),approvalSha256=sha(state['ap']),approvedAt=state['now'],expiresAt=state['now']+60);
            if 'resume_permission' not in state:state['resume_permission']=envelope(sk,v.RESUME_PROTOCOL,q);state['poll']=state['resume_permission'].decode()
            return 200,{'state':'github-verified','activationCompleteSha256':sha(c),'releaseAuthority':False}
        if route=='checkpoint-unclaimed':
            ph=b['phase'];old_sha=b['ownerEnvelopeSha256']
            if ph not in state['unclaimed']:
                state['unclaimed'].append(ph);self.assertFalse(b['releaseAuthority'])
                if ph=='stage':
                    self.assertEqual(old_sha,sha(state['ap']));state['ticket']='d'*48
                    fresh={**f.q,'ticket':state['ticket'],'approvedAt':state['now'],'expiresAt':state['now']+60};state['ap']=envelope(z.site,v.PROTOCOL,fresh);state['poll']=state['ap'].decode()
                elif ph=='activate':
                    self.assertEqual(old_sha,sha(state['ack']));fresh=decode(decode(state['ack'])['payload'].encode());fresh.update(approvedAt=state['now'],expiresAt=state['now']+60);state['ack']=envelope(z.site,v.ACK_PROTOCOL,fresh);state['poll']=state['ack'].decode()
                else:
                    self.assertEqual(old_sha,sha(state['resume_permission']));fresh=decode(decode(state['resume_permission'])['payload'].encode());fresh.update(approvedAt=state['now'],expiresAt=state['now']+60);state['resume_permission']=envelope(sk,v.RESUME_PROTOCOL,fresh);state['poll']=state['resume_permission'].decode()
            return 200,{'state':'checkpoint-unclaimed-recorded','ticket':b['ticket'],'phase':ph,'ownerEnvelopeSha256':old_sha,'releaseAuthority':False}
        if route=='checkpoint-resume':
            self.assertEqual(b['profileSha256'],new);state['resume']=b;state['poll']=None;return 200,{'state':'checkpoint-resume-recorded','ticket':b['ticket'],'releaseAuthority':False}
        if route=='poll':return 200,{'state':'recovery-poll','envelope':state['poll']}
        return 200,{'state':'heartbeat-recorded'}
    def tx():return transport(tk,'x'*43,state['profile'],manifest,out,inside,clock=lambda:state['now'],http=http,uid=uid,root_uid=uid,actions=('diagnose','restore-prior','full-recovery'))
    with patch('independent_healthy_checkpoint_v5.read',lambda file:exact(file,uid,0o400)):
        root();self.assertEqual(tx(),state['ticket'])
        if expire:
            state['now']+=61;self.assertEqual(root(),'CHECKPOINT_EXPIRED_UNCLAIMED_NO_RELEASE');self.assertEqual(tx(),state['ticket'])
        root();self.assertEqual(tx(),state['ticket'])
        if expire:
            state['now']+=61;self.assertEqual(root(),'CHECKPOINT_EXPIRED_UNCLAIMED_NO_RELEASE');self.assertEqual(tx(),state['ticket'])
        root();self.assertEqual(tx(),state['ticket'])
        if expire:
            state['now']+=61;self.assertEqual(root(),'CHECKPOINT_EXPIRED_UNCLAIMED_NO_RELEASE');self.assertEqual(tx(),state['ticket'])
        root();self.assertIsNone(tx())
    self.assertEqual(state['unclaimed'],['stage','activate','resume'] if expire else []);self.assertEqual(state['starts'],1);self.assertEqual(state['resume']['activationCompleteSha256'],sha(state['complete']));self.assertFalse(list(inside.iterdir()));self.assertFalse(state['resume']['releaseAuthority'])
