"""Root-private durable operation, immutable signed rows, crash-safe publication."""
import fcntl, os, pathlib, stat, json, secrets
from contract import *

def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def private_dir(p):
    s=p.lstat();require(p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,'private-journal-directory')
def read(p):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<1048576,'private-journal-file')
        b=f.read(1048576);require(len(b)==s.st_size,'private-journal-read');v=json.loads(b);require(canonical(v)==b,'private-journal-canonical');return v
def put(p,v):
    require(not os.path.lexists(p),'journal-no-overwrite')
    tmp=p.parent/('.pending-'+secrets.token_hex(16))
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(canonical(v));f.flush();os.fsync(f.fileno())
    # Single authoritative lock and private directory guarantee target hasn't been created.
    require(not os.path.lexists(p),'journal-no-overwrite');os.rename(tmp,p);sync(p.parent)
class Journal:
    def __init__(self,parent,p,owner,owner_key,root_key,clock,lab_only=False):
        self.lab_only=lab_only;self.parent=pathlib.Path(parent);self.p=plan(p,lab_only);self.owner=owner;self.owner_key=owner_key;self.root_key=root_key;self.clock=clock;self.lock=None
    def __enter__(self):
        private_dir(self.parent);self.lock=os.open(self.parent/'deploy.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            s=os.fstat(self.lock);require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'host-deploy-lock')
            fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.dir=self.parent/('op-'+self.p['operationId'])
            # Prevent different tickets from racing/replacing a partially completed operation.
            for d in self.parent.iterdir():
                if d.name.startswith('op-') and d!=self.dir:
                    private_dir(d);last=self.load(d)
                    require(last and last[-1]['envelope']['payload']['phase']=='operation' and last[-1]['envelope']['payload']['event'] in ('ready','rolled-back'),'host-unresolved-operation')
            if not self.dir.exists():
                at=self.clock();approval(self.owner,self.p,self.owner_key,at,self.lab_only)
                stage=self.parent/('.pending-'+secrets.token_hex(16));stage.mkdir(mode=0o700)
                put(stage/'claim.json',{'plan':self.p,'approval':self.owner,'claimedAt':at})
                require(not os.path.lexists(self.dir),'claim-no-overwrite');os.rename(stage,self.dir);sync(self.parent)
            private_dir(self.dir);c=read(self.dir/'claim.json')
            require(c['plan']==self.p and c['approval']==self.owner,'claim-exact-plan')
            approval(self.owner,self.p,self.owner_key,c['claimedAt'],self.lab_only)
            self.claimed_at=c['claimedAt'];self.rows=self.load(self.dir)
            return self
        except BaseException:
            os.close(self.lock);self.lock=None;raise
    def __exit__(self,*_):os.close(self.lock);self.lock=None
    def load(self,d):
        c=read(d/'claim.json');p=plan(c['plan'],self.lab_only);approval(c['approval'],p,self.owner_key,c['claimedAt'],self.lab_only)
        require(d.name=='op-'+p['operationId'],'journal-operation-directory')
        paths=sorted(x for x in d.iterdir() if x.name.startswith('event-'))
        rows=[];previous=digest(p);lastat=c['claimedAt']
        for i,x in enumerate(paths,1):
            require(x.name==f'event-{i:08d}.json','journal-sequence')
            r=read(x);require(set(r)=={'envelope','evidence'},'event-row')
            e=event(r['envelope'],p,self.root_key.public_key(),i,previous,r['evidence'],self.lab_only)
            require(e['observedAt']>=lastat,'journal-time-regression');lastat=e['observedAt'];previous=digest(r['envelope'])
            rows.append(r)
        validate_history(rows,p,self.lab_only)
        return rows
    def append(self,phase,state,evidence):
        at=self.clock();previous=digest(self.rows[-1]['envelope']) if self.rows else digest(self.p)
        if not self.rows:at=self.claimed_at
        else:require(at>=self.rows[-1]['envelope']['payload']['observedAt'],'journal-time-regression')
        if phase=='operation':
            evidence={**evidence,'observedAt':at};receipt(evidence,self.p,state,at,self.lab_only)
        e={'protocol':domain(self.lab_only)+'-event','operationId':self.p['operationId'],'planSha256':digest(self.p),'sequence':len(self.rows)+1,'phase':phase,'event':state,'previousEventSha256':previous,'evidenceSha256':digest(evidence),'observedAt':at}
        r={'envelope':seal(e,self.root_key),'evidence':evidence}
        validate_history(self.rows+[r],self.p,self.lab_only);put(self.dir/f"event-{e['sequence']:08d}.json",r);self.rows.append(r);return r

def validate_history(rows,p,lab_only=False):
    index=0;pending=None;failed=False;rollback=None;terminal=False
    for r in rows:
        e=r['envelope']['payload'];phase=e['phase'];state=e['event']
        require(not terminal,'journal-after-terminal')
        if phase=='operation':
            require(pending is None,'terminal-pending')
            require((state=='ready' and index==len(PHASES) and not failed) or (state=='rolled-back' and rollback=='complete') or (state=='refused' and failed and rollback in (None,'refused')),'terminal-transition')
            receipt(r['evidence'],p,state,e['observedAt'],lab_only);terminal=True;continue
        if phase=='rollback':
            require(failed and pending is None,'rollback-after-failure')
            if state=='intent':require(rollback is None,'rollback-once');rollback='intent'
            else:require(rollback=='intent' and state in ('complete','refused'),'rollback-outcome');rollback=state
            continue
        require(not failed and index<len(PHASES) and phase==PHASES[index],'phase-order')
        if state=='intent':require(pending is None,'duplicate-intent');pending=phase
        else:
            require(pending==phase and state in ('complete','refused'),'phase-outcome');pending=None
            if state=='complete':index+=1
            else:failed=True
    return index,pending,failed,rollback,terminal
