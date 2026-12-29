"""Local admission: verify plan, proof files, exact local CI receipt and Site ticket.

No network or installation. Root enrollment and actual probes are separately
reviewed/installed. A valid transport file alone does not authorize execution.
"""
import os,pathlib,stat,subprocess,time
from plan_contract import (Live, HEX64, canonical, decode, fields, matches, require, sha,
                           validate_plan, verify_admission, pinned_ed25519_verifier)
from sealed_executor import SealedLocal
from coordinator import Coordinator
from phase_journal import Journal
CONFIG_FIELDS=frozenset(('planSha256','phaseManifestSha256','liveProbeSha256','masterReceiptSha256','siteSPKI','siteKeySha256'))
PROOF_FIELDS=('candidateProofSha256','checkpointSha256','backupReceiptSha256','rollbackReceiptSha256')
LIVE_FIELDS=frozenset(('enrollment','topology','claim','node_image','writer_image','source_physically_retired','ready','checkpoint_sha'))
class RootAdmission:
 def __init__(self,root,verifier_factory=pinned_ed25519_verifier,owner_uid=0):
  self.sealed=SealedLocal(pathlib.Path(root),owner_uid);self.root=self.sealed.root;self.verifier_factory=verifier_factory
 def config(self):
  c=decode(self.sealed.read(self.root/'admission.json'))
  require(fields(c,CONFIG_FIELDS) and all(matches(HEX64,c[k]) for k in CONFIG_FIELDS if k!='siteSPKI'),'root-config')
  return c
 def live(self,c,runner=subprocess.run):
  raw=self.sealed.read(self.root/'live-probe.py',1024*1024);require(sha(raw)==c['liveProbeSha256'],'live-probe-pin')
  p=runner(['/usr/bin/python3','-I','-B','-'],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'},cwd=str(self.root),timeout=45,check=False)
  require(p.returncode==0,'live-probe-failed');result=decode(p.stdout,8192)
  require(fields(result,LIVE_FIELDS),'live-probe-shape')
  return Live(**result)
 def proof(self,kind,digest):
  if kind not in PROOF_FIELDS:return False
  raw=self.sealed.read(self.root/'proofs'/(kind+'.json'),1024*1024)
  return sha(raw)==digest
 def master(self,c,source,version):
  raw=self.sealed.read(self.root/'master-ci.json')
  if sha(raw)!=c['masterReceiptSha256']:return False
  p=decode(raw)
  return fields(p,{'sourceSha','version','status','workflows'}) and p['sourceSha']==source and p['version']==version and p['status']=='CI_VERIFIED' and isinstance(p['workflows'],list) and len(p['workflows'])>=1 and all(type(i) is int and i>0 for i in p['workflows']) and len(set(p['workflows']))==len(p['workflows'])
 def readiness(self,now,runner=subprocess.run):
  # Verify under the same lock used by the executor. No readiness if the
  # journal is busy or failed; previous tickets remain permanently claimed.
  j=Journal(self.root/'journal',owner_uid=self.sealed.owner_uid)
  with j.lock():
   require(not os.path.lexists(j.path/'active.json'),'unresolved-release')
   c=self.config();raw=self.sealed.read(self.root/'plan.json')
   require(sha(raw)==c['planSha256'],'plan-pin')
   live=self.live(c,runner);p=validate_plan(raw,now,live)
   require(p['announcement']['mode']=='none' and self.master(c,p['sourceSha'],p['version']) is True,'candidate-not-verified')
   require(all(self.proof(k,p[k]) for k in PROOF_FIELDS),'proof-refused')
   return {'kind':'root-readiness','plan':raw.decode('ascii'),'planSha256':c['planSha256']}
 def publish(self,envelope,clock=lambda:int(time.time()),runner=subprocess.run,on_progress=None):
  c=self.config();j=Journal(self.root/'journal',owner_uid=self.sealed.owner_uid)
  def admission():
   require(self.config()==c,'enrollment-changed')
   return verify_admission(self.sealed.read(self.root/'plan.json'), envelope,
     now=clock(),live=self.live(c,runner),expected_plan_sha=c['planSha256'],
     verify_site_signature=self.verifier_factory(c['siteSPKI'],c['siteKeySha256']),
     verify_local_proof=self.proof,master_verified=lambda s,v:self.master(c,s,v),
     announce_runtime_verified=False)
  return Coordinator(j,self.sealed.adapters(c['phaseManifestSha256'],runner),on_progress).publish(admission,clock)
