import copy
import os
import pathlib
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from baseline_rotation_v2 import *
from baseline_rotation_v2 import _signed
from test_node_successor_v2 import files,pack,zipped,FIXTURE
from node_successor_v2 import NodePolicy,REQUIRED
from test_lifecycle_v2 import live,candidate,plan,H,R,NOW
from plan_contract import Refused

class BaselineRotationTest(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        path=pathlib.Path(d.name).resolve();self.j=Journal(path,os.getuid())
        relay=path/'relay';relay.mkdir(mode=0o700);self.relay=Journal(relay,os.getuid())
        self.key=Ed25519PrivateKey.generate()
        public=self.key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
        self.pub=base64.b64encode(public).decode();self.pin=sha(public)
        self.policy=NodePolicy(H('7'),REQUIRED.copy(),sha(FIXTURE))
        self.old=files('0.24.4');self.new=files('0.24.5')
        self.before=live();self.after={**live('v0.24.5','d','d',basis=15),'node':H('c')}
        self.plan=plan(self.before,candidate(self.after))
        self.data={'protocol':ENROLLMENT,'repository':REPO,'repositoryId':REPO_ID,
            'previousSourceSha':R('a'),'previousVersion':'v0.24.4','profileSha256':self.policy.profile_sha,
            'fixtureSha256':self.policy.fixture_sha,'slots':dict(self.policy.slots),
            'baselineFileHashes':{k:sha(v) for k,v in self.old.items()}}
        self.previous=canonical(_signed(ENROLLMENT,self.data,self.key.sign,self.pub,self.pin))
        self.artifact=zipped(pack(self.policy,self.old,self.new))
        self.built={'sourceSha':R('d'),'artifactSha256':sha(self.artifact),'profileSha256':H('7'),
            'current':self.plan['current'],'provenanceSha256':H('2'),'releaseAuthority':False,
            'candidate':self.plan['candidate'],'parentFileHashes':self.data['baselineFileHashes'],
            'candidateFileHashes':{k:sha(v) for k,v in self.new.items()},
            'fixtureSha256':self.policy.fixture_sha,'status':'NODE_COPY_ONLY_BUILT_NO_RELEASE'}
        self.built_raw=canonical(self.built)
        self.terminal={'ticket':'c'*48,'planSha256':sha(canonical(self.plan)),
            'sourceSha':R('d'),'version':'v0.24.5','announcement':'none','claimedAt':NOW,
            'phase':'completed','state':'complete','receipts':[{'phase':p,'sha256':H('5')} for p in PHASES]}
        self.prepared={'stage':'proved','prepareTicket':'a'*48,'proofTicket':'b'*48,
            'current':self.plan['current'],'candidate':self.plan['candidate'],
            'profileSha256':H('7'),'sourceSha':R('d'),'version':'v0.24.5',
            'checkpoint':self.plan['checkpoint'],'proofsSha256':sha(canonical(self.plan['proofs'])),
            'buildReceiptSha256':sha(self.built_raw),'artifactSha256':sha(self.artifact)}
        self.consume={'prepared':self.prepared,'planSha256':self.terminal['planSha256'],
            'terminalSha256':sha(canonical(self.terminal)),'state':'consumed'}
        with self.j.lock() as j:
            j._write(self.terminal['ticket']+'-complete.json',self.terminal,exclusive=True)
            for t in ('a','b'):j._write('candidate-consumed-'+t*48+'.json',self.consume,exclusive=True)
        self.current=self.previous;self.writes=0;self.generation=True
    def mint(self,**changes):
        args=dict(prepare_ticket='a'*48,plan=self.plan,terminal=self.terminal,
            consume_sha=sha(canonical(self.consume)),previous_envelope=self.previous,
            artifact=self.artifact,built_raw=self.built_raw,policy=self.policy,
            observe=lambda:copy.deepcopy(self.after),
            read_slot=lambda node,slot,p:self.new[slot],public_key=self.pub,public_pin=self.pin,sign=self.key.sign)
        return mint_rotation(self.j,**{**args,**changes})
    def read(self):return self.current
    def write(self,v):self.writes+=1;self.current=v
    def rotate(self,raw,**kwargs):
        return rotate_variable(self.relay,raw,self.pub,self.pin,lambda _:self.generation,
            kwargs.get('read',self.read),kwargs.get('write',self.write))
    def test_mint_success_exact_signed_public_baseline_and_rotation(self):
        raw=self.mint();p,nxt=verify_rotation(raw,self.previous,self.pub,self.pin)
        d,policy=verify_enrollment(nxt,self.pub,self.pin)
        self.assertEqual(policy,self.policy)
        self.assertEqual(d['previousSourceSha'],R('d'));self.assertEqual(d['previousVersion'],'v0.24.5')
        self.assertEqual(d['baselineFileHashes'],self.built['candidateFileHashes'])
        self.assertEqual(p['releaseReceiptSha256'],sha(canonical(self.terminal)))
        self.assertEqual(p['consumeReceiptSha256'],sha(canonical(self.consume)))
        self.assertEqual(p['releaseTicket'],self.terminal['ticket'])
        self.assertNotIn('releaseTicket',d)
        self.assertEqual(self.rotate(raw)['state'],'applied')
        self.assertEqual(self.current,nxt);self.assertEqual(self.writes,1)
        self.rotate(raw);self.assertEqual(self.writes,1)
    def test_refuse_missing_consumed_both_markers_or_bad_terminal(self):
        (self.j.path/('candidate-consumed-'+'b'*48+'.json')).unlink()
        with self.assertRaises((Refused,FileNotFoundError)):self.mint()
        self.assertEqual(self.writes,0)
    def test_refuse_rollback_stale_live_or_artifact_or_build(self):
        for change in ({'plan':{**self.plan,'operation':'rollback'}},
          {'consume_sha':H('0')},{'artifact':b'bad'},{'built_raw':b'bad'},
          {'read_slot':lambda *a:b'not candidate bytes'},{'terminal':{**self.terminal,'phase':'preflight'}}):
            with self.assertRaises(Refused):self.mint(**change)
        self.after['ready']=False
        with self.assertRaises(Refused):self.mint()
    def test_refuse_signed_policy_change_and_version_regression(self):
        raw=self.mint();e=decode(raw,MAX_ROTATION);p=decode(e['payload'].encode());d=dict(self.data)
        for changes in ({'previousVersion':'v0.24.3','previousSourceSha':R('d')},
          {'fixtureSha256':H('9'),'previousVersion':'v0.24.5','previousSourceSha':R('d')}):
            old=canonical(_signed(ENROLLMENT,{**d,**changes},self.key.sign,self.pub,self.pin))
            q={**p,'nextEnvelopeSha256':sha(old),'sourceSha':R('d'),
                'version':changes['previousVersion']}
            bad=canonical({**_signed(PROTOCOL,q,self.key.sign,self.pub,self.pin),'nextEnvelope':old.decode()})
            with self.assertRaises(Refused):verify_rotation(bad,self.previous,self.pub,self.pin)
    def test_refuse_wrong_current_or_stale_generation(self):
        raw=self.mint();self.generation=False
        with self.assertRaises(Refused):self.rotate(raw)
        self.generation=True;self.current=b'stale'
        with self.assertRaises(Refused):self.rotate(raw)
        self.assertEqual(self.writes,0)
    def test_ambiguous_patch_refused_no_retry_when_prior_remains(self):
        raw=self.mint()
        def fail(_):self.writes+=1;raise IOError('ambiguous')
        with self.assertRaises(IOError):self.rotate(raw,write=fail)
        self.assertEqual(self.current,self.previous)
        with self.assertRaises(Refused):self.rotate(raw)
        self.assertEqual(self.writes,1)
    def test_ambiguous_patch_reconciles_when_exact_new_present_no_retry(self):
        raw=self.mint()
        def fail(v):self.write(v);raise IOError('ambiguous')
        with self.assertRaises(IOError):self.rotate(raw,write=fail)
        self.assertEqual(self.rotate(raw)['state'],'applied')
        self.assertEqual(self.writes,1)
    def test_no_preexisting_intent_cannot_claim_already_changed_var(self):
        raw=self.mint();_,self.current=verify_rotation(raw,self.previous,self.pub,self.pin)
        with self.assertRaises(Refused):self.rotate(raw)
        self.assertEqual(self.writes,0)
    def test_prewrite_mutation_refused(self):
        raw=self.mint();reads=[self.previous,b'changed']
        with self.assertRaises(Refused):self.rotate(raw,read=lambda:reads.pop(0))
        self.assertEqual(self.writes,0)
    def test_writer_uses_only_fixed_repo_variable_and_no_redirect_defaults(self):
        from unittest.mock import patch,MagicMock
        read,write=github_variable_writer('test-separate-token-only-for-mock')
        # Factory creation itself performs no network. Mock opener verifies requests.
        response=MagicMock();response.status=200
        response.read.side_effect=[canonical({'id':REPO_ID,'full_name':REPO}),
            canonical({'name':VARIABLE,'value':self.previous.decode()})]
        response.__enter__.return_value=response
        with patch('urllib.request.OpenerDirector.open',return_value=response) as op:
            self.assertEqual(read(),self.previous)
            self.assertEqual([call.args[0].full_url for call in op.call_args_list],[
                'https://api.github.com'+BASE,'https://api.github.com'+VARIABLE_PATH])
        response.status=200;response.read.side_effect=None
        first=MagicMock();first.status=200;first.read.return_value=canonical({'id':REPO_ID,'full_name':REPO});first.__enter__.return_value=first
        second=MagicMock();second.status=204;second.read.return_value=b'';second.__enter__.return_value=second
        with patch('urllib.request.OpenerDirector.open',side_effect=[first,second]) as op:
            write(self.previous)
            self.assertEqual(op.call_args_list[1].args[0].method,'PATCH')
            self.assertEqual(op.call_args_list[1].args[0].full_url,'https://api.github.com'+VARIABLE_PATH)

if __name__=='__main__':unittest.main()
