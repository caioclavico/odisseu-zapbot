import unittest
from plan_contract import Refused
from install_prepared_v2 import legacy_idle,OLD_TIMERS,OLD_SERVICES

PIN='a'*64
DEAD={'ActiveState':'inactive','SubState':'dead','MainPID':'0','Result':'success','ExecMainStatus':'0'}
FAILED={'ActiveState':'failed','SubState':'failed','MainPID':'0','Result':'exit-code','ExecMainStatus':'2'}
def lineage(pin):
    assert pin==PIN
    return {'version':'v0.24.5'},None,{'terminalReceiptSha256':PIN,'status':'LOCAL_OWNER_AUTHORIZED_CANONICAL_RELEASE_COMPLETED'}

class LegacyIdleTest(unittest.TestCase):
    def setUp(self):
        self.units={n:DEAD.copy() for n in (*OLD_SERVICES,*OLD_TIMERS)}
        self.units[OLD_SERVICES[0]]=FAILED.copy()
    def check(self,verify=lineage):
        return legacy_idle(PIN,show=self.units.__getitem__,verify=verify)
    def test_exact_failed_root_and_inactive_transport_timers(self):
        self.assertTrue(self.check())
    def test_inactive_root_normal_terminal(self):
        self.units[OLD_SERVICES[0]]=DEAD.copy()
        self.assertTrue(self.check(lambda p:({'version':'v0.24.4'},None,None)))
    def test_failed_root_requires_exact_canonical_terminal(self):
        for v in (
            lambda p:({'version':'v0.24.4'},None,None),
            lambda p:({'version':'v0.24.5'},None,{'terminalReceiptSha256':'b'*64,'status':'LOCAL_OWNER_AUTHORIZED_CANONICAL_RELEASE_COMPLETED'}),
        ):
            with self.assertRaises(Refused):self.check(v)
    def test_failed_root_rejects_other_error_or_live_pid(self):
        for key,value in (('MainPID','42'),('ExecMainStatus','1'),('Result','signal'),('SubState','dead')):
            self.units[OLD_SERVICES[0]]={**FAILED,key:value}
            with self.assertRaises(Refused):self.check()
    def test_transport_and_timers_must_be_idle(self):
        for unit in (OLD_SERVICES[1],*OLD_TIMERS):
            previous=self.units[unit]
            self.units[unit]={**previous,'ActiveState':'active'}
            with self.assertRaises(Refused):self.check()
            self.units[unit]=previous
        self.units[OLD_SERVICES[1]]={**DEAD,'MainPID':'1'}
        with self.assertRaises(Refused):self.check()
    def test_unresolved_lineage_cannot_be_ignored(self):
        def unresolved(p):raise Refused('enroll-legacy-unresolved')
        with self.assertRaisesRegex(Refused,'enroll-legacy-unresolved'):self.check(unresolved)

if __name__=='__main__':unittest.main()
