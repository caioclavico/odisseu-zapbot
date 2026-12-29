import os
from pathlib import Path
import tempfile
import unittest
from native_checkpoint_v2 import *
from plan_contract import Refused

H='a'*64
IDS={'pokemon':'fixture-core-01','platform':'fixture-platform-02'}
MIN={'pokemon':3,'platform':5}
NONCE='c'*64

def lines():
    return [f'NATIVE_CHECKPOINT_DB {k} {native_id_sha(IDS[k])} {MIN[k]} 1 {H} 2 {H} 3 {H}'.encode() for k in DBS]
def build_log(rows=None):
    return b'\n'.join(b'#9 2.1 '+x for x in (*(rows or lines()),MARKER))+b'\n'
def source(rows=None):
    return b'\n'.join((b'NATIVE_CHECKPOINT_NONCE '+NONCE.encode(),*(rows or lines()),b'EXACT_NATIVE_SOURCE_CHECKPOINT_NO_RELEASE'))+b'\n'

class FakeDocker:
    def inspect(self,kind,ref):return {'Id':ref,'Os':'linux','Architecture':'amd64'}
    def tag(self,*args):pass
class FakeRunner:
    docker=FakeDocker()
    def __init__(self,log):self.log=log
    def run(self,context,key,log,timeout):
        assert key.stat().st_size==64
        assert (context/'Dockerfile').exists()
        assert (context/'backup.enc').exists()
        return self.log

class Tests(unittest.TestCase):
    def test_exact_native_checkpoint(self):
        cp,detail=source_observation(source(),NONCE,IDS,minimum_basis=MIN)
        self.assertEqual(cp,observation_checkpoint(parse_build_observation(build_log())))
        self.assertFalse(detail['releaseAuthority'])
        self.assertFalse(any(id in str(detail) for id in IDS.values()))
    def test_each_native_field_binds(self):
        original=observation_checkpoint(parse_rows(lines()))
        for field in (2,3,4,5,6,7,8,9):
            row=lines()[0].split()
            row[field]=(b'2' if field==4 else b'3' if field==6 else b'4' if field in (3,8) else b'd'*64)
            changed=b' '.join(row)
            # Expect distinct commitment, not source-copy.
            self.assertNotEqual(original,observation_checkpoint(parse_rows([changed,lines()[1]])))
    def test_refuses_nonce_identity_shape_and_replay(self):
        for raw,nonce,ids,minimum in [(source(),'e'*64,IDS,MIN),(source(),NONCE,{**IDS,'pokemon':'other'},MIN),(source(),NONCE,IDS,{**MIN,'pokemon':4}),(source()+b'garbage\n',NONCE,IDS,MIN)]:
            with self.assertRaises(Refused):source_observation(raw,nonce,ids,minimum_basis=minimum)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()
            result=persist_source_observation(root,source(),NONCE,IDS,minimum_basis=MIN,owner_uid=os.getuid())
            self.assertEqual(result['nativeIds'],IDS)
            with self.assertRaises(FileExistsError):persist_source_observation(root,source(),NONCE,IDS,minimum_basis=MIN,owner_uid=os.getuid())
    def test_build_log_refuses_ambiguous_or_invalid(self):
        for raw in (build_log()+build_log(),build_log([lines()[0]]),build_log([lines()[0],lines()[0]]),build_log().replace(b'#9 2.1 '+MARKER,b'#10 2.1 '+MARKER),build_log().replace(b' 3 '+H.encode(),b' 0 '+H.encode())):
            with self.assertRaises(Refused):parse_build_observation(raw)
    def test_dockerfile_isolated_fixed_role(self):
        snapshot={'rows':41,'rowSha256':H,'dumpSha256':H}
        s=clone_dockerfile('odisseu-proof-pg:base-'+H[:16],'odisseu-proof-native:base-'+H[:16],snapshot,H,{k:H for k in CODE_SLOTS}).decode()
        for required in ('RUN --network=none','type=tmpfs,target=/proof','listen_addresses=127.0.0.1','REVOKE ALL ON DATABASE','GRANT SELECT ON public.datomic_kvs','default_transaction_read_only=on','gosu 10001:10001','test "$after" = "$actual"'):
            self.assertIn(required,s)
        self.assertNotIn('CREATE ROLE datomic_proof_observer SUPERUSER',s)
    def test_callback_exact_and_wrong_history(self):
        code={k:(Path(__file__).parent/k).read_bytes() for k in CODE_SLOTS}
        policy=NativePolicy('sha256:'+H,'sha256:'+'b'*64,{k:sha(v) for k,v in code.items()})
        cp=observation_checkpoint(parse_rows(lines()))
        restored={'status':'ISOLATED_KVS_RESTORE_PARITY_PASS','releaseAuthority':False,'image':policy.pg_image}
        for accepted in (True,False):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();raw=root/'snapshot.dump'
                raw.write_bytes(b'PGDMP'+b'a'*256);raw.chmod(0o600)
                snapshot={'rows':42,'rowSha256':H,'dumpBytes':raw.stat().st_size,'dumpSha256':file_sha(raw),'relationBytes':1024}
                rows=lines()
                if not accepted:rows[0]=rows[0][:-64]+b'e'*64
                args=dict(policy=policy,code=code,owner_uid=os.getuid(),runner=FakeRunner(build_log(rows)),budget=lambda _:None)
                if accepted:
                    r=verify_native_restore(root,raw,snapshot,restored,cp,**args)
                    self.assertEqual(r['checkpoint'],cp)
                    self.assertEqual(r['nativeReceiptSha256'],file_sha(root/'native-clone-v2'/'native-receipt.json'))
                else:
                    with self.assertRaises(Refused):verify_native_restore(root,raw,snapshot,restored,cp,**args)
                    self.assertFalse((root/'native-clone-v2'/'native-receipt.json').exists())
                self.assertTrue((root/'native-clone-v2'/'intent.json').exists())
                self.assertTrue(raw.exists())
                self.assertFalse((root/'native-clone-v2'/'transport.key').exists())
                with self.assertRaises(Refused):verify_native_restore(root,raw,snapshot,restored,cp,**args)

if __name__=='__main__':unittest.main()
