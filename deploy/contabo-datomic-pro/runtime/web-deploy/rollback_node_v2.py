"""Root-local, explicit code-only rollback preparation for a completed Node release.
Never restores a production database, starts a holder, or accepts a Site image ID.
The existing Lifecycle owns the signed owner ticket, phase lock and release execution.
"""
import os
from pathlib import Path
from plan_contract import canonical,decode,require,sha,matches,HEX64,TICKET
from lifecycle_v2 import CANDIDATE_FIELDS,PROTOCOL,covers,LocalProfile
from phase_journal import Journal,PHASES
from preparation_bridge import directory,read_exact
from candidate_builder import exclusive,sync
from candidate_pipeline_v2 import ACTIVE
from node_proofs_v2 import prove
from lifecycle_proofs_v2 import verify_records

NONE={'mode':'none','audience':None,'previewSha256':None}

class RetainedNodeRollback:
    def __init__(self,root,journal,profile,policy,fixture,observe,verify_native_restore,exact_pg,*,owner_uid=0):
        self.root=Path(root);self.j=journal;self.profile=profile;self.policy=policy
        self.fixture=fixture;self.observe=observe;self.native=verify_native_restore;self.pg=exact_pg;self.uid=owner_uid
        require(type(journal) is Journal and type(profile) is LocalProfile and
                profile.capabilities==frozenset({'node','rollback'}) and profile.sha256==policy.profile_sha,
                'rollback-local-profile')
        for d in ('plans','transactions','candidates','rollback-proofs'):directory(self.root/d,owner_uid,0o700)

    def _read(self,path,limit=65536):
        directory(path.parent,self.uid,0o700)
        return read_exact(path,self.uid,0o400,limit)

    def prior(self):
        """Called under the SAME release journal lock, never selects an arbitrary version."""
        j=self.j
        require(j.locked and not os.path.lexists(j.path/'active.json') and
                not os.path.lexists(j.path/ACTIVE),'rollback-busy')
        terms=[]
        for f in j.path.glob('candidate-ticket-*.json'):
            q=j._checked(f.name)
            require(matches(TICKET,q['ticket']) and f.name=='candidate-ticket-'+q['ticket']+'.json' and
                    os.path.lexists(j.path/('candidate-consumed-'+q['ticket']+'.json')),'rollback-orphan-candidate')
        for f in j.path.glob('*.json'):
            if not matches(TICKET,f.stem):continue
            claim=j._checked(f.name);t=j._checked(f.stem+'-complete.json')
            require(claim['ticket']==t['ticket']==f.stem and claim['planSha256']==t['planSha256'] and
                all(claim[k]==t[k] for k in ('sourceSha','version','claimedAt')) and
                t['phase']=='completed' and t['state']=='complete' and
                [r['phase'] for r in t['receipts']]==list(PHASES) and
                all(matches(HEX64,r['sha256']) for r in t['receipts']),'rollback-terminal')
            terms.append(t)
        require(terms,'rollback-no-prior-release')
        terms.sort(key=lambda t:t['claimedAt'])
        require(len(terms)==1 or terms[-1]['claimedAt']>terms[-2]['claimedAt'],'rollback-ambiguous-latest')
        t=terms[-1];ph=t['planSha256'];raw=self._read(self.root/'plans'/(ph+'.json'));p=decode(raw,32768)
        require(sha(raw)==ph and p['operation']=='publish' and p['changedRoles']==['node'] and
            p['schemaChange'] is False and p['candidate']['schemaSha256']==p['current']['schemaSha256'] and
            p['candidate']['images']['writer']==p['current']['images']['writer'] and
            (t['sourceSha'],t['version'])==(p['sourceSha'],p['version']),'rollback-prior-plan')
        completed_raw=self._read(self.root/'transactions'/ph/'completed.json',32768)
        c=decode(completed_raw,32768)
        require(sha(completed_raw)==t['receipts'][-1]['sha256'] and c['phase']=='completed' and
            c['planSha256']==ph and all(c['identity'][k]==p['candidate'][k] for k in CANDIDATE_FIELDS) and
            covers(c['checkpoint'],p['checkpoint']),'rollback-prior-completion')
        rows=[]
        for f in j.path.glob('candidate-consumed-*.json'):
            r=j._checked(f.name)
            if r['terminalSha256']==sha(canonical(t)) and f.name=='candidate-consumed-'+r['prepared']['prepareTicket']+'.json':rows.append(r)
        require(len(rows)==1,'rollback-prior-consumed')
        r=rows[0];s=r['prepared']
        require(r['state']=='consumed' and r['planSha256']==ph and s['stage']=='proved' and
            s['current']==p['current'] and s['candidate']==p['candidate'] and s['checkpoint']==p['checkpoint'] and
            s['proofsSha256']==sha(canonical(p['proofs'])) and
            j._checked('candidate-consumed-'+s['proofTicket']+'.json')==r,'rollback-consume-pin')
        braw=self._read(self.root/'candidates'/p['sourceSha']/'built-v2.json',32768);b=decode(braw,32768)
        require(sha(braw)==s['buildReceiptSha256'] and b['status']=='NODE_COPY_ONLY_BUILT_NO_RELEASE' and
            b['releaseAuthority'] is False and b['current']==p['current'] and b['candidate']==p['candidate'] and
            b['fixtureSha256']==self.policy.fixture_sha and b['profileSha256']==p['profileSha256'] and
            all(set(b[k])==set(self.policy.slots) and all(matches(HEX64,v) for v in b[k].values())
                for k in ('parentFileHashes','candidateFileHashes')),'rollback-build-pin')
        live=self.observe()
        require(live['identity']==c['identity'] and live['ready'] is True and live['sourceRetired'] is True and
                live['writerOpen'] is True and covers(live['checkpoint'],c['checkpoint']),'rollback-live-drift')
        target={k:p['current'][k] for k in CANDIDATE_FIELDS}
        inverse={**b,'status':'NODE_RETAINED_INVERSE_NO_RELEASE','current':live['identity'],'candidate':target,
                 'sourceSha':target['revision'],'profileSha256':self.profile.sha256,
                 'parentFileHashes':b['candidateFileHashes'],'candidateFileHashes':b['parentFileHashes']}
        return t,c,live,inverse

    def prepare(self,clock):
        """New offline inverse image tests and authenticated native restore proof.
        Failure leaves the exclusive attempt directory; no silent retry.
        """
        with self.j.lock():
            t,c,live,b=self.prior();digest=sha(canonical(t));d=self.root/'rollback-proofs'/digest
            require(not os.path.lexists(d),'rollback-proof-attempt-preserved')
            d.mkdir(mode=0o700);sync(d.parent)
            exclusive(d/'inverse.json',canonical(b))
            result=prove(d,b,self.policy,self.fixture,self.observe,self.native,self.pg,owner_uid=self.uid)
            _,_,after,_=self.prior()
            require(live['identity']==after['identity'] and covers(after['checkpoint'],result['checkpoint']),'rollback-post-proof-drift')
            now=clock()
            require(type(now) is int,'rollback-clock')
            pins=decode(self._read(d/'proofs'/'proof-pins-v2.json',32768))['pins']
            require(result['proofsSha256']==sha(canonical(pins)),'rollback-proof-pin')
            p={'protocol':PROTOCOL,'operation':'rollback','sourceSha':b['candidate']['revision'],
               'version':b['candidate']['version'],'current':live['identity'],'candidate':b['candidate'],
               'changedRoles':['node'],'schemaChange':False,'checkpoint':result['checkpoint'],'proofs':pins,
               'profileSha256':self.profile.sha256,'priorReleaseReceiptSha256':digest,
               'createdAt':now,'expiresAt':now+900,'announcement':NONE}
            self.verify_proofs(p)
            raw=canonical(p);exclusive(d/'plan.json',raw);sync(d);return raw

    def verify_prior(self,p):
        t,c,live,b=self.prior()
        return (p['operation']=='rollback' and p['priorReleaseReceiptSha256']==sha(canonical(t)) and
                p['current']==live['identity'] and p['candidate']==b['candidate'] and
                covers(p['checkpoint'],c['checkpoint']) and covers(live['checkpoint'],p['checkpoint']) and
                p['announcement']==NONE and p['changedRoles']==['node'] and p['schemaChange'] is False)

    def verify_proofs(self,p):
        require(self.verify_prior(p),'rollback-prior-proof')
        d=self.root/'rollback-proofs'/p['priorReleaseReceiptSha256']/'proofs'
        return verify_records(p,{k:self._read(d/(k+'-v2.json'),32768) for k,v in p['proofs'].items() if v is not None})
