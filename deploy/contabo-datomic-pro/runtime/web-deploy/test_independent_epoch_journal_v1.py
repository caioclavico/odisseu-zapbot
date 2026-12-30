"""Bounded per-profile journal, exact old resume only."""
import os,tempfile,pathlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R,NOW
from independent_epoch_journal_v1 import new_epoch,open_epoch,prior_for_resume
from independent_recovery_reconcile_v1 import RESUME_PROTOCOL
from plan_contract import sha,Refused
class IndependentEpoch(unittest.TestCase):
 def test_historical_journals_remain_and_current_does_not_scan(self):
    with tempfile.TemporaryDirectory() as t:
        base=pathlib.Path(t).resolve();uid=os.getuid();old=H('1');new=H('2');parent=H('3');root=H('4');manifest=H('5');complete=H('6');site=Ed25519PrivateKey.generate()
        j=new_epoch(base,old,parent,manifest,uid=uid)
        p={'protocol':RESUME_PROTOCOL,'action':'resume-executor','ticket':'1'*48,'v3Ticket':'2'*48,'restoreTicket':'3'*48,'reviewRequestSha256':H('7'),'rootReceiptSha256':root,'activationCompleteSha256':complete,'ackSha256':H('8'),'oldProfileSha256':old,'newProfileSha256':new,'codeManifestSha256':manifest,'normalCodeManifestSha256':H('9'),'newBaselineSha256':H('a'),'newBuilderTreeSha':R('a'),'approvedAt':NOW,'expiresAt':NOW+60,'releaseAuthority':False}
        raw=envelope(site,RESUME_PROTOCOL,p)
        with j.lock():
            # Old bounded history stays immutable; current does not traverse it.
            for n in range(140):j._write('diagnosis-'+sha(str(n).encode())[:48]+'-terminal.json',{'synthetic':n},True)
            j._write('resume-'+p['ticket']+'-intent.json',{'approval':p,'approvalSha256':sha(raw),'claimedAt':NOW,'releaseAuthority':False},True)
            j._write('resume-'+p['ticket']+'-terminal.json',{'approvalSha256':sha(raw),'releaseAuthority':False},True)
        e=new_epoch(base,new,root,manifest,old,complete,uid)
        cur=open_epoch(base,new,root,manifest,uid,old,complete);self.assertEqual(cur.path,e.path);self.assertFalse(list(cur.path.glob('diagnosis-*-terminal.json')))
        prior=prior_for_resume(base,new,old,manifest,root,parent,raw,verify(site),uid);self.assertEqual(prior.path,j.path);self.assertEqual(len(list(prior.path.glob('diagnosis-*-terminal.json'))),140)
        with self.assertRaises(Refused):prior_for_resume(base,new,old,manifest,root,parent,envelope(site,RESUME_PROTOCOL,{**p,'expiresAt':NOW+61}),verify(site),uid)
        with self.assertRaises(Refused):prior_for_resume(base,new,old,manifest,H('0'),parent,raw,verify(site),uid)
        with self.assertRaises(Refused):new_epoch(base,new,root,manifest,old,complete,uid)
