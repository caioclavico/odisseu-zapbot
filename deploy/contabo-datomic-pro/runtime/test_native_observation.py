import unittest
from native_observation import parse_response
class NativeObservationTests(unittest.TestCase):
    def setUp(self):
        self.pins={"pokemon-db-id":"odisseu-rehearsal-core-original","platform-db-id":"odisseu-rehearsal-platform-original"}
        self.nonce="a"*64
    def raw(self, nonce=None, p=100, q=200, **overrides):
        v=dict(self.pins, **overrides)
        return (f"nonce={nonce or self.nonce}\npokemon-db-id={v['pokemon-db-id']}\npokemon-db-basis={p}\nplatform-db-id={v['platform-db-id']}\nplatform-db-basis={q}\n").encode()
    def test_fresh_exact_ids(self):
        self.assertEqual(parse_response(self.raw(),self.nonce,self.pins)["pokemon-db-basis"],100)
    def test_no_wrong_nonce_identity_duplicate_or_regression(self):
        prior=parse_response(self.raw(),self.nonce,self.pins)
        for raw in (self.raw(nonce="b"*64),self.raw(p=99),self.raw(q="01"),
                    self.raw(**{"pokemon-db-id":"odisseu-rehearsal-core-different"}),
                    self.raw()+b"pokemon-db-basis=101\n"):
            with self.assertRaises(ValueError): parse_response(raw,self.nonce,self.pins,prior)
if __name__=="__main__": unittest.main()
