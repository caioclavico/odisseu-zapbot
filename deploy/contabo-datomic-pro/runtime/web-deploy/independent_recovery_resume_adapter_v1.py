"""Fixed root adapter for approved V3 recovery transition completion.
No candidate publication. Config keys and code remain byte-identical.
"""
import os,pathlib,subprocess,re,types
from plan_contract import canonical,decode,require,sha,fields
from preparation_bridge import read_exact
from candidate_builder import exclusive,sync
from prior_restore_activation_v2 import manifest
from repeated_recovery_archive_v3 import parent_chain
from phase_journal import Journal
from prior_restore_host_v2 import module_from,require_idle
from entry_v2 import BASE as NORMAL,CODE as NORMAL_CODE,CONFIG as NORMAL_CONFIG,IN as NORMAL_IN,OUT as NORMAL_OUT
from independent_recovery_entry_v1 import BASE,CONFIG
TIMERS=('odisseu-release-v2-root.timer','odisseu-release-v2-transport.timer')
SERVICES=('odisseu-release-v2-root.service','odisseu-release-v2-transport.service')

def read(path,mode=0o400,limit=1024*1024):return read_exact(path,0,mode,limit)
def unit(name):
    require(name in TIMERS+SERVICES,'independent-resume-unit')
    b=subprocess.check_output(['/usr/bin/systemctl','show','--all',name,'-p','ActiveState','-p','SubState','-p','MainPID','-p','ExecStart','-p','User','-p','DropInPaths','-p','ExecStartPre','-p','ExecStartPost','-p','Unit'],stderr=subprocess.DEVNULL,timeout=20)
    return dict(x.split('=',1) for x in b.decode('ascii').splitlines())

class ResumeAdapter:
    def __init__(self,normal_site,normal_root):
        self.normal_site=normal_site;self.normal_root=normal_root
    def current(self,p,rr,cc):
        raw=read(NORMAL/'profile.json');profile=decode(raw);m=read(NORMAL_CODE/'manifest.json',0o444)
        require(sha(raw)==p['newProfileSha256'] and sha(m)==p['normalCodeManifestSha256'] and sha(read(NORMAL/'public-baseline.json'))==p['newBaselineSha256'] and profile['builderTreeSha']==p['newBuilderTreeSha'],'independent-resume-normal-pins')
        require(decode(read(NORMAL_CONFIG/'transport-profile.json',0o444))=={'protocol':'odisseu-contabo-service-v2','profileSha256':p['newProfileSha256'],'codeManifestSha256':p['normalCodeManifestSha256']},'independent-resume-normal-transport')
        manifest(m,NORMAL_CODE,0);from repeated_recovery_entry_v3 import key,pub
        bp,bpin=pub(key('baseline-signing.der'));g=parent_chain(NORMAL,NORMAL,self.normal_site,self.normal_root,installed_manifest=m,baseline_public=bp,baseline_pin=bpin)
        require(g['profileSha256']==p['newProfileSha256'] and g['rootReceiptSha256']==p['rootReceiptSha256'] and g['activationCompleteSha256']==p['activationCompleteSha256'] and g['current']==rr['current'],'independent-resume-normal-lineage')
        stage=NORMAL/('prior-recovery-stage-'+p['v3Ticket'])
        require(sha(read(stage/'root-receipt.json'))==p['rootReceiptSha256'] and sha(read(stage/'site-activation-ack.json'))==p['ackSha256'] and sha(read(stage/'activation.complete'))==p['activationCompleteSha256'],'independent-resume-normal-receipts')
        mod=module_from(NORMAL/'admitted_host_v2.py',profile['evidenceSha256'],'independent_resume_host')
        cfg=read(NORMAL/'host-profile.json');require(sha(cfg)==profile['hostProfileSha256'],'independent-resume-host-profile')
        host=mod.Host(NORMAL,profile,decode(cfg))
        l=host.heartbeat();require(l['identity']==g['current'] and l['ready'] is True and l['writerOpen'] is True and l['sourceRetired'] is True,'independent-resume-live')
        return host
    def verify_current(self,p,rr,cc):
        h=self.current(p,rr,cc);require(require_idle(h) is True,'independent-resume-normal-idle')
        for n,target in zip(TIMERS,SERVICES):
            t=unit(n);require(t['Unit']==target and t['DropInPaths']=='' and t['ActiveState']=='inactive','independent-resume-timer-target')
        for n in SERVICES:
            s=unit(n);role='root' if n==SERVICES[0] else 'transport'
            require(s['DropInPaths']==s['ExecStartPre']==s['ExecStartPost']=='' and s['ActiveState'] in ('inactive','failed') and s['MainPID']=='0' and s['ExecStart'].count('argv[]=')==1 and re.search(r'argv\[\]=/usr/bin/python3 -I -B /opt/odisseu-contabo-release-code-v2/entry_v2.py '+role+r' ;',s['ExecStart']) and (s['User'] in ('','root') if role=='root' else s['User']=='odisseu-release-v2-transport'),'independent-resume-unit-pin')
        with Journal(NORMAL/'journal').lock():
            require(not any(os.path.lexists(NORMAL/'journal'/n) for n in ('active.json','candidate-pipeline-active.json')) and not any(NORMAL_IN.iterdir()) and not any(NORMAL_OUT.iterdir()),'independent-resume-no-pending')
        old=decode(read(BASE/'enrollment.json'));pub=decode(read(CONFIG/'transport-profile.json',0o444))
        require(old['profileSha256']==pub['profileSha256']==p['oldProfileSha256'] and old['codeManifestSha256']==pub['codeManifestSha256']==p['codeManifestSha256'] and old['normalCodeManifestSha256']==p['normalCodeManifestSha256'],'independent-resume-old-profile')
        return True
    def repin_and_start(self,p,rr,cc):
        require(os.geteuid()==0 and self.verify_current(p,rr,cc),'independent-resume-guard')
        old=read(BASE/'enrollment.json');pub=read(CONFIG/'transport-profile.json',0o444)
        n=canonical({**decode(old),'profileSha256':p['newProfileSha256'],'parentRootReceiptSha256':p['rootReceiptSha256']})
        q=canonical({**decode(pub),'profileSha256':p['newProfileSha256'],'previousProfileSha256':p['oldProfileSha256']})
        folder=BASE/('resume-'+p['ticket']);require(not os.path.lexists(folder),'independent-resume-archive')
        folder.mkdir(mode=0o700);sync(BASE)
        for name,b in (('old-enrollment.json',old),('old-transport.json',pub),('new-enrollment.json',n),('new-transport.json',q)):
            exclusive(folder/name,b)
        from independent_epoch_journal_v1 import new_epoch
        new_epoch(BASE,p['newProfileSha256'],p['rootReceiptSha256'],p['codeManifestSha256'],p['oldProfileSha256'],p['activationCompleteSha256'])
        require(read(BASE/'enrollment.json')==old and read(CONFIG/'transport-profile.json',0o444)==pub,'independent-resume-config-drift')
        for dest,b,mode in ((BASE/'enrollment.json',n,0o400),(CONFIG/'transport-profile.json',q,0o444)):
            tmp=dest.with_name('.resume-'+p['ticket']+'-'+dest.name);exclusive(tmp,b,mode);os.replace(tmp,dest);sync(dest.parent);require(read(dest,mode)==b,'independent-resume-config-readback')
        self.current(p,rr,cc)
        # Only the two normal executor timer units, never the bot/controller.
        r=subprocess.run(['/usr/bin/systemctl','start',*TIMERS],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
        require(r.returncode==0,'independent-resume-timer-start')
    def verify_new(self,p,rr,cc):
        self.current(p,rr,cc)
        old=decode(read(BASE/'enrollment.json'));pub=decode(read(CONFIG/'transport-profile.json',0o444))
        from independent_epoch_journal_v1 import open_epoch
        open_epoch(BASE,p['newProfileSha256'],p['rootReceiptSha256'],p['codeManifestSha256'],previous=p['oldProfileSha256'],activation=p['activationCompleteSha256'])
        require(old['profileSha256']==pub['profileSha256']==p['newProfileSha256'] and old['parentRootReceiptSha256']==p['rootReceiptSha256'] and old['codeManifestSha256']==pub['codeManifestSha256']==p['codeManifestSha256'] and all(unit(n)['ActiveState']=='active' for n in TIMERS),'independent-resume-new-profile')
        return True
