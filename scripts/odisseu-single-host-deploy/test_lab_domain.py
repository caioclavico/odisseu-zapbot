import unittest,tempfile,pathlib,time
from contract import *
from journal import Journal
from orchestrator import validate_evidence

class LabDomain(unittest.TestCase):
    def setup_plan(self,proto):
        at=int(time.time())
        p={'protocol':proto,'operationId':'1'*64,'hostEnrollmentSha256':'2'*64,'priorSourceSha':'3'*40,'priorImageDigest':'sha256:'+'4'*64,'candidateSourceSha':'5'*40,'artifactSha256':'6'*64,'candidateImageDigest':'sha256:'+'7'*64,'schemaPolicySha256':'8'*64,'createdAt':at,'expiresAt':at+300}
        k=Ed25519PrivateKey.generate()
        o=seal({'protocol':proto+'-owner','action':'deploy-reviewed-artifact','planSha256':digest(p),'operationId':p['operationId'],'approvedAt':at,'expiresAt':at+300},k)
        return p,o,k,at
    def test_domain_isolation(self):
        p,o,k,at=self.setup_plan(LAB_PROTOCOL)
        with self.assertRaises(ValueError):plan(p)
        with self.assertRaises(ValueError):approval(o,p,k.public_key(),at)
        self.assertEqual(approval(o,p,k.public_key(),at,True),o['payload'])
        p,o,k,at=self.setup_plan(PROTOCOL)
        with self.assertRaises(ValueError):approval(o,p,k.public_key(),at,True)
    def test_lab_ready_must_not_claim_whatsapp(self):
        p,o,k,at=self.setup_plan(LAB_PROTOCOL)
        e={'activeSourceSha':p['candidateSourceSha'],'activeImageDigest':p['candidateImageDigest'],'writerExclusive':True,'whatsappReady':False,'httpOnlyReady':True,'readinessMode':'http-only','databaseReady':True,'nodeReady':True,'storageIdentitySha256':'9'*64}
        self.assertEqual(validate_evidence('verify-ready',e,p,{},True),e)
        with self.assertRaises(ValueError):validate_evidence('verify-ready',{**e,'whatsappReady':True},p,{},True)
        with self.assertRaises(ValueError):validate_evidence('verify-ready',e,p,{})
    def test_receipt_domains_and_false_wa(self):
        p,o,k,at=self.setup_plan(LAB_PROTOCOL)
        r={'protocol':LAB_PROTOCOL+'-receipt','operationId':p['operationId'],'planSha256':digest(p),'outcome':'ready','activeSourceSha':p['candidateSourceSha'],'activeImageDigest':p['candidateImageDigest'],'storageIdentitySha256':'9'*64,'checkpointSha256':'a'*64,'backupSha256':'b'*64,'writerExclusive':True,'whatsappReady':False,'httpOnlyReady':True,'readinessMode':'http-only','observedAt':at}
        self.assertEqual(receipt(r,p,'ready',at,True),r)
        with self.assertRaises(ValueError):receipt(r,p,'ready',at)
        with self.assertRaises(ValueError):receipt({**r,'whatsappReady':True},p,'ready',at,True)
