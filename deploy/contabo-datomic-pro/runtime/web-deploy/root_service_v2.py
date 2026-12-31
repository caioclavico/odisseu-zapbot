"""Common root V2 coordinator. No Site bearer and no outbound Site network.

Signed Site tickets come through unprivileged spool. All local execution
remains in the pinned runtime. Every durable claim or terminal proof is
reconciled before any new action; failures remain preserved, never retried.
"""
from pathlib import Path
import os,re,stat,tempfile,time,threading,fcntl
from plan_contract import require,canonical,decode,sha,matches,HEX64,TICKET,Refused,fields
from preparation_bridge import directory,read_exact
from candidate_builder import exclusive,sync
from candidate_pipeline_v2 import ACTIVE,signed_request
from lifecycle_v2 import verify_ticket
from phase_journal import PHASES
from machine_v2 import *

class Outbox:
    def __init__(self,root,key,clock,uid=0):
        self.root=Path(root);directory(self.root,uid,0o755);self.key=key;self.clock=clock
    def emit(self,route,data):
        raw=envelope(route,data,self.key,self.clock());dest=self.root/filename(route)
        fd,tmp=tempfile.mkstemp(prefix='.root-v2-',dir=self.root)
        try:
            with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fchmod(f.fileno(),0o444);os.fsync(f.fileno())
            os.replace(tmp,dest);sync(self.root)
        finally:
            if os.path.lexists(tmp):os.unlink(tmp)

class RootCoordinator:
    def __init__(self,runtime,inbox,outbox,prior_legacy_sha,*,clock=lambda:int(time.time()),transport_uid,owner_uid=0,genesis=None,prepare_gate=None):
        self.runtime=runtime;self.j=runtime.j;self.inbox=Path(inbox);directory(self.inbox,transport_uid,0o700)
        self.out=outbox;self.clock=clock;self.uid=owner_uid;self.transport_uid=transport_uid
        self.plans=runtime.root/'plans';directory(self.plans,owner_uid,0o700)
        self.receipts=runtime.root/'terminal';directory(self.receipts,owner_uid,0o700)
        require(matches(HEX64,prior_legacy_sha),'v2-root-initial-receipt')
        self.legacy=prior_legacy_sha;self.genesis=genesis;self.prepare_gate=prepare_gate
        self._progress_lock=threading.Lock();self._latest_progress={}
        self.runtime.pipeline.on_progress=self.candidate_progress

    def incoming(self,name,limit=MAX):
        require(name in ('prepare-ticket.json','prepare-artifact.zip','proofs-ticket.json','release-ticket.json','proofs-receipt-ack.json','abandon-ticket.json'),'v2-root-inbox')
        try:return read_exact(self.inbox/name,self.transport_uid,0o600,limit)
        except FileNotFoundError:return None

    def heartbeat(self,allowed=False,prior=None):
        self.out.emit('release/heartbeat',{'kind':'root-v2-heartbeat','profileSha256':self.runtime.profile.sha256,
                     'prepareAllowed':allowed,'priorReleaseReceiptSha256':prior if allowed else None})

    def active(self):
        with self.j.lock():
            if not os.path.lexists(self.j.path/ACTIVE):return None
            return self.j._checked(ACTIVE)

    def terminal_journal(self):
        with self.j.lock():
            if (self.j.path/'active.json').exists():
                s=self.j._checked('active.json')
                if s['state']!='failed-preserved':
                    # No automatic continuation after a crashed active phase.
                    if s['phase']=='completed' and s['state']=='complete':return s,None
                    s=self.j.fail_preserved('executor-interrupted-reconciliation-required')
                return s,'failed-preserved'
            rows=[]
            for f in sorted(self.j.path.glob('*-complete.json')):
                require(re.fullmatch('[a-f0-9]{48}-complete.json',f.name),'v2-terminal-filename')
                s=self.j._checked(f.name);claim=self.j._checked(s['ticket']+'.json')
                require(f.name==s['ticket']+'-complete.json' and s['planSha256']==claim['planSha256'] and
                    s['state']=='complete' and s['phase']=='completed' and [x['phase'] for x in s['receipts']]==list(PHASES),'v2-terminal-record')
                rows.append(s)
            if not rows:return None,None
            rows.sort(key=lambda x:x['claimedAt'])
            require(len({x['claimedAt'] for x in rows})==len(rows),'v2-terminal-order')
            return rows[-1],'completed'

    def allowed(self):
        with self.j.lock():
            require(not os.path.lexists(self.j.path/'active.json') and not os.path.lexists(self.j.path/ACTIVE),'v2-root-active')
            from candidate_abandon_v2 import abandoned_claims
            abandoned=abandoned_claims(self.j)
            release=[]
            for f in self.j.path.iterdir():
                if re.fullmatch('[a-f0-9]{48}\\.json',f.name):
                    claim=self.j._checked(f.name)
                    terminal=self.j._checked(claim['ticket']+'-complete.json')
                    require(terminal['ticket']==claim['ticket'] and terminal['planSha256']==claim['planSha256'] and
                      terminal['phase']=='completed' and terminal['state']=='complete' and
                      [x['phase'] for x in terminal['receipts']]==list(PHASES),'v2-root-unresolved-release')
                    release.append(terminal)
                elif re.fullmatch('candidate-ticket-[a-f0-9]{48}\\.json',f.name):
                    q=self.j._checked(f.name)
                    if q['ticket'] in abandoned:continue
                    c=self.j._checked('candidate-consumed-'+q['ticket']+'.json')
                    require(c['state']=='consumed' and any(t['ticket']==q['ticket'] for t in
                      [{'ticket':c['prepared']['prepareTicket']},{'ticket':c['prepared']['proofTicket']}]),'v2-root-orphan-candidate')
                    # Full release binding and paired consumed markers required.
                    for ticket in (c['prepared']['prepareTicket'],c['prepared']['proofTicket']):
                        require(self.j._checked('candidate-consumed-'+ticket+'.json')==c,'v2-root-consume-pair')
                    require(any(sha(canonical(s))==c['terminalSha256'] and s['planSha256']==c['planSha256']
                        for s in [self.j._checked(x.name) for x in self.j.path.glob('*-complete.json')]),'v2-root-consume-terminal')
            if release:
                release.sort(key=lambda x:x['claimedAt'])
                require(len({x['claimedAt'] for x in release})==len(release),'v2-root-order')
                latest=release[-1]
                consumed=[self.j._checked(f.name) for f in self.j.path.glob('candidate-consumed-*.json')]
                require(any(c['terminalSha256']==sha(canonical(latest)) and c['planSha256']==latest['planSha256'] for c in consumed),'v2-root-last-release-unconsumed')
                # Actual consumed proof and fresh live verification remain
                # required even if a previous root terminal was signed.
                plan=decode(read_exact(self.plans/(latest['planSha256']+'.json'),self.uid,0o400,MAX),MAX)
                require(self.runtime.e.verify_consumed(plan,latest,self.runtime.observe_heartbeat()) is True,'v2-root-live-consumed')
                return sha(canonical(latest))
            require(self.runtime.e.verify_legacy_terminal(self.legacy,self.runtime.observe_heartbeat()) is True,'v2-root-legacy-not-proven')
            return self.legacy

    def save_receipt(self,route,data):
        # Root-owned write-once receipt payload can be signed repeatedly with
        # new nonces. No transport acknowledgement grants execution authority.
        path=self.receipts/(route.replace('/','-')+'-'+data['ticket']+'.json')
        raw=canonical(data)
        if path.exists():require(read_exact(path,self.uid,0o400,MAX)==raw,'v2-receipt-diverged')
        else:exclusive(path,raw);sync(self.receipts)
        with self._progress_lock:
            self._latest_progress.pop(route.replace('/receipt','/progress'),None)
            self.out.emit(route,data)

    def candidate_receipt(self,s,kind):
        key='prepareTicket' if kind=='prepare' else 'proofTicket'
        file='candidate-prepared-' if kind=='prepare' else 'candidate-proved-'
        tid=s[key];name=file+tid+'.json'
        with self.j.lock():
            claim=self.j._checked('candidate-ticket-'+tid+'.json')
            require(claim['ticket']==tid and claim['sourceSha']==s['sourceSha'],'v2-receipt-candidate-claim')
            if s['stage']=='failed-preserved' and ((kind=='proofs')==('proofTicket' in s)):
                raw=canonical(s);state='failed-preserved'
            else:
                before=self.j._checked(name);raw=canonical(before)
                state='completed' if kind=='prepare' else 'completed-no-release'
        return {'kind':ROOT[kind+'/receipt'],'ticket':tid,'sourceSha':s['sourceSha'],'state':state,
                'receiptSha256':sha(raw),'releaseAuthority':False}

    def candidate_progress(self,q,claimed_at,phase,state,digest):
        route='prepare/progress' if q['action']=='prepare' else 'proofs/progress'
        data={'kind':ROOT[route],'ticket':q['ticket'],'sourceSha':q['sourceSha'],'claimedAt':claimed_at,
             'phase':phase,'state':state,'receiptSha256':digest}
        with self._progress_lock:
            self._latest_progress[route]=data;self.out.emit(route,data)

    def progress(self,s):
        digest=None if s['state']=='in-progress' else sha(canonical(s))
        data={'kind':'root-release-progress','ticket':s['ticket'],'sourceSha':s['sourceSha'],
            'phase':s['phase'],'state':s['state'],'receiptSha256':digest,'claimedAt':s['claimedAt'],'planSha256':s['planSha256']}
        with self._progress_lock:
            self._latest_progress['release/progress']=data;self.out.emit('release/progress',data)

    def plan_for(self,s,proof_receipt):
        # The relay ACK is advisory only. It cannot authorize any release.
        # It prevents creating a plan before the actual proof receipt is
        # accepted; Site independently rechecks the signed proof/plan/ticket.
        ack=self.incoming('proofs-receipt-ack.json')
        if ack is None:return None
        a=decode(ack,MAX)
        if not(fields(a,{'ticket','receiptSha256','at'}) and a['ticket']==proof_receipt['ticket'] and
               a['receiptSha256']==proof_receipt['receiptSha256'] and type(a['at']) is int and a['at']<=self.clock()):return None
        # At most one unexpired plan per proof; renewal preserves every binding.
        rows=[]
        for f in self.plans.glob('*.json'):
            raw=read_exact(f,self.uid,0o400,MAX);q=decode(raw,MAX)
            require(f.name==sha(raw)+'.json','v2-root-plan-name')
            if q['sourceSha']==s['sourceSha']:rows.append((q,raw))
        rows.sort(key=lambda r:r[0]['createdAt'])
        now=self.clock()
        if rows and rows[-1][0]['expiresAt']>now:
            q,raw=rows[-1];self.runtime.engine(q).readiness(raw,now);return q,raw
        raw=self.runtime.make_plan(s,now);q=decode(raw,MAX);engine=self.runtime.engine(q)
        if rows:engine.renew(rows[-1][1],raw,now)
        else:engine.readiness(raw,now)
        exclusive(self.plans/(sha(raw)+'.json'),raw);sync(self.plans)
        return q,raw

    def emit_abandonment(self):
        from candidate_abandon_v2 import abandoned_claims,completion
        with self.j.lock():
            if not abandoned_claims(self.j):return False
            n=list(self.j.path.glob('candidate-abandon-*-terminal.json'))
            require(len(n)==1,'v2-abandon-terminal-count')
            ticket=self.j._checked(n[0].name)['receipt']['ticket']
        self.save_receipt('release/abandon-complete',completion(self.j,ticket))
        return True

    def execute_once(self):
        terminal,status=self.terminal_journal();s=self.active()
        # An original failed record remains visible until explicit root archive.
        # Once archived, resend signed completion before any successor work.
        if s is None:self.emit_abandonment()
        if terminal is not None:
            if status is None:
                self.heartbeat();return 'V2_RELEASE_NEEDS_RECONCILIATION'
            data={'kind':'root-receipt','ticket':terminal['ticket'],'planSha256':terminal['planSha256'],
                  'state':status,'receiptSha256':sha(canonical(terminal))}
            if status=='completed' and s is not None and s['sourceSha']==terminal['sourceSha']:
                q=decode(read_exact(self.plans/(terminal['planSha256']+'.json'),self.uid,0o400,MAX),MAX)
                # No new release side effect; durable consumption is separate.
                self.runtime.pipeline.consume(q,terminal);s=self.active()
            # Re-sign the exact durable failed state on each root cycle. A
            # missed ephemeral progress packet cannot strand a failed release.
            if status=='failed-preserved':self.progress(terminal)
            self.save_receipt('release/receipt',data)
            if status=='completed' and s is None:
                raw=self.runtime.baseline_rotation(terminal)
                self.out.emit('release/baseline',{'kind':'root-baseline-rotation-v2','rotation':raw.decode('ascii')})
            if status!='completed':self.heartbeat();return 'V2_RELEASE_FAILED_PRESERVED'
        if s is None:
            self.heartbeat();prior=self.allowed()
            if terminal is None and self.genesis is not None:
                g=self.genesis();
                if g is not None:
                    routes={kind:route for route,kind in ROOT.items() if route in GENESIS_ROUTES}
                    require(g['kind'] in routes,'v2-genesis-kind')
                    self.out.emit(routes[g['kind']],g)
            if self.prepare_gate is not None and self.prepare_gate() is not True:
                self.heartbeat();return 'V2_HEALTHY_CHECKPOINT_REQUIRED_NO_RELEASE'
            self.heartbeat(True,prior)
            raw=self.incoming('prepare-ticket.json')
            if raw is None:return 'V2_IDLE'
            with self.j.lock():
                opaque=decode(raw,MAX);t=decode(opaque['payload'].encode('ascii'),MAX)
                require(matches(TICKET,t['ticket']),'v2-root-opaque-ticket')
                if (self.j.path/('candidate-ticket-'+t['ticket']+'.json')).exists():return 'V2_PREVIOUS_PREP'
            blob=self.incoming('prepare-artifact.zip',ARTIFACT_MAX)
            if blob is None:return 'V2_WAIT_ARTIFACT'
            self.heartbeat()
            try:self.runtime.pipeline.prepare(raw,blob,self.clock)
            except Exception:
                s=self.active()
                if s is not None and s['stage']=='failed-preserved':self.save_receipt('prepare/receipt',self.candidate_receipt(s,'prepare'))
                raise
            s=self.active();self.save_receipt('prepare/receipt',self.candidate_receipt(s,'prepare'))
            return 'V2_PREPARED_NO_RELEASE'
        self.heartbeat()
        if s['stage'] in ('prepare-intent','proof-intent'):
            with self.j.lock():
                require(self.j._checked(ACTIVE)==s,'v2-candidate-recovery-drift')
                s['stage']='failed-preserved';self.j._write(ACTIVE,s)
        if s['stage']=='failed-preserved':
            kind='proofs' if 'proofTicket' in s else 'prepare';self.save_receipt(kind+'/receipt',self.candidate_receipt(s,kind))
            raw=self.incoming('abandon-ticket.json')
            if raw is not None:
                require(kind=='proofs' and callable(getattr(self.runtime,'abandon',None)),'v2-abandon-disabled')
                self.runtime.abandon(raw,self.clock)
                require(self.emit_abandonment(),'v2-abandon-terminal-unavailable')
                return 'V2_CANDIDATE_ABANDONED_NO_RELEASE'
            return 'V2_CANDIDATE_FAILED_PRESERVED'
        if s['stage']=='prepared':
            self.save_receipt('prepare/receipt',self.candidate_receipt(s,'prepare'))
            raw=self.incoming('proofs-ticket.json')
            if raw is None:return 'V2_PREPARED_NO_RELEASE'
            q=decode(decode(raw,MAX)['payload'].encode('ascii'),MAX);require(matches(TICKET,q['ticket']),'v2-proof-opaque-ticket')
            with self.j.lock():
                if (self.j.path/('candidate-ticket-'+q['ticket']+'.json')).exists():return 'V2_PREVIOUS_PROOF'
            try:self.runtime.pipeline.prove(raw,self.clock)
            except Exception:
                s2=self.active()
                if s2 is not None and s2['stage']=='failed-preserved':self.save_receipt('proofs/receipt',self.candidate_receipt(s2,'proofs'))
                raise
            s=self.active();self.save_receipt('proofs/receipt',self.candidate_receipt(s,'proofs'))
            return 'V2_PROVED_NO_RELEASE'
        if s['stage']!='proved':return 'V2_CANDIDATE_NEEDS_RECONCILIATION'
        self.save_receipt('proofs/receipt',self.candidate_receipt(s,'proofs'))
        receipt=self.candidate_receipt(s,'proofs');got=self.plan_for(s,receipt)
        if got is None:return 'V2_WAIT_PROOF_RECEIPT'
        q,raw=got;digest=sha(raw)
        self.out.emit('release/readiness',{'kind':'root-readiness-v2','plan':raw.decode('ascii'),'planSha256':digest,
               'proofTicket':receipt['ticket'],'proofReceiptSha256':receipt['receiptSha256']})
        ticket=self.incoming('release-ticket.json')
        if ticket is None:return 'V2_READY_AWAITING_OWNER'
        qticket=decode(decode(ticket,MAX)['payload'].encode('ascii'),MAX);require(matches(TICKET,qticket['ticket']),'v2-release-opaque-ticket')
        with self.j.lock():
            if (self.j.path/(qticket['ticket']+'.json')).exists():return 'V2_PREVIOUS_RELEASE'
        # Stale previously consumed ticket or wrong plan never invokes adapter.
        verify_ticket(ticket,q,digest,now=self.clock(),verify_site=self.runtime.verify)
        try:self.runtime.engine(q,self.progress).execute(raw,ticket,self.clock)
        except Exception as exc:
            t,state=self.terminal_journal()
            if state=='failed-preserved':
                if t['phase']=='candidate_readmitted':
                    # Diagnostic only, no additional authority or replay. The
                    # durable terminal already exists; its exact phase names
                    # the immutable transaction path.
                    try:
                        from root_node_controls_v2 import readmit_refusal
                        directory_path=self.runtime.root/'transactions'/t['planSha256']
                        directory(directory_path,self.uid,0o700)
                        raw=canonical(readmit_refusal(exc))
                        exclusive(directory_path/'readmit-refusal.json',raw);sync(directory_path)
                        print('V2_READMISSION_REFUSAL',raw.decode('ascii'),flush=True)
                    except BaseException:pass
                self.progress(t)
                self.save_receipt('release/receipt',{'kind':'root-receipt','ticket':t['ticket'],'planSha256':t['planSha256'],
                  'state':state,'receiptSha256':sha(canonical(t))})
            raise
        return 'V2_RELEASE_EXECUTED_AWAITING_TERMINAL_CONSUME'

    def cycle(self):
        lock=self.runtime.root/'service.lock';fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            st=os.fstat(fd);require(stat.S_ISREG(st.st_mode) and st.st_uid==self.uid and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,'v2-service-lock')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            stop=threading.Event()
            # Long operations need fresh heartbeat; never advertise prepare
            # permission while a root cycle may be claiming/mutating.
            def beat():
                while not stop.wait(15):
                    try:
                        self.heartbeat()
                        with self._progress_lock:
                            for route,data in self._latest_progress.items():self.out.emit(route,data)
                    except Exception:pass
            thread=threading.Thread(target=beat,daemon=True);thread.start()
            try:return self.execute_once()
            finally:stop.set();thread.join(timeout=2)
        finally:os.close(fd)
