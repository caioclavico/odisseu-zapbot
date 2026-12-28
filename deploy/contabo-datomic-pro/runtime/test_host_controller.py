"""Disposable tests; no cloud calls, no database or root claim writes."""
import copy
import unittest
from unittest.mock import patch
from host_controller import validate_cutover_records
from source_status import SourceStatus

class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.pins={"source-fence-sha256":"a"*64,"import-proof-sha256":"b"*64,
                   "pokemon-db-id":"core-id","platform-db-id":"platform-id"}
        self.source={"status":"SOURCE_TERMINATED_AFTER_FINAL_EXPORT","instanceId":"123",
                     "instanceName":"source-vm","zone":"us-central1-a","sourceCutoffs":{"core":100,"platform":200},
                     "exportReceiptSha256":"c"*64,"archiveSha256":"d"*64}
        self.target={"status":"FINAL_CUTOVER_PARITY_AND_SCHEMA_VERIFIED_NO_RELEASE",
                     "sourceFenceSha256":"a"*64,"exportReceiptSha256":"c"*64,"archiveSha256":"d"*64,
                     "sourceCutoffs":{"core":100,"platform":200},"nativeParityReceiptSha256":"e"*64,
                     "migrationReceiptSha256":"f"*64,"releaseAuthority":False,
                     "banks":{"core":{"id":"core-id","basis":1000,"stateHistorySha256":"1"*64},
                              "platform":{"id":"platform-id","basis":2000,"stateHistorySha256":"2"*64}}}
        self.state={"instance_id":"123","name":"source-vm","zone":"us-central1-a","status":"TERMINATED"}
    def validate(self):
        return validate_cutover_records(self.source,self.target,self.pins,self.state)
    def test_linked_records(self):
        self.assertEqual(self.validate()["status"],"SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY")
    def test_nonterminated_source(self):
        for state in ("RUNNING","STOPPING","SUSPENDED"):
            self.state["status"]=state
            with self.assertRaises(ValueError): self.validate()
    def test_wrong_identity_or_lineage(self):
        for key,value in (("instance_id","124"),("name","wrong"),("zone","us-central1-b")):
            original=self.state[key];self.state[key]=value
            with self.assertRaises(ValueError): self.validate()
            self.state[key]=original
        for key,value in (("sourceFenceSha256","9"*64),("archiveSha256","9"*64),("sourceCutoffs",{"core":101,"platform":200}),("releaseAuthority",True)):
            original=self.target[key];self.target[key]=value
            with self.assertRaises(ValueError): self.validate()
            self.target[key]=original
    def test_wrong_db_id_basis_and_hash(self):
        for k,v in (("id","other"),("basis",False),("stateHistorySha256","invalid")):
            target=copy.deepcopy(self.target)
            self.target["banks"]["core"][k]=v
            with self.assertRaises(ValueError): self.validate()
            self.target=target

class SourceStatusTests(unittest.TestCase):
    def setUp(self):
        self.client=SourceStatus.__new__(SourceStatus)
        self.client.project="project-abc";self.client.zone="us-central1-a"
        self.client.instance="source-vm";self.client.instance_id="123"
        self.client.path="/compute/v1/projects/project-abc/zones/us-central1-a/instances/source-vm"
        self.client.compute_ctx=None
        self.client._token=lambda:"disposable-test-token"
        self.raw={"id":"123","name":"source-vm","status":"TERMINATED",
                  "zone":"https://www.googleapis.com/compute/v1/projects/project-abc/zones/us-central1-a"}
    def test_live_read_only_exact_identity(self):
        with patch("source_status._json_request",return_value=self.raw) as request:
            self.assertEqual(self.client.require_terminated()["status"],"TERMINATED")
            self.assertEqual(request.call_args.args[:3],("compute.googleapis.com","GET",self.client.path+"?fields=id,name,status,zone"))
            self.raw["status"]="RUNNING"
            with self.assertRaises(ValueError): self.client.require_terminated()
            self.raw["status"]="TERMINATED";self.raw["id"]="124"
            with self.assertRaises(ValueError): self.client.require_terminated()
    def test_list_permission_denied(self):
        with patch("source_status._json_request",side_effect=ValueError("source_status_http_403")):
            self.assertTrue(self.client.require_no_project_list())
        with patch("source_status._json_request",return_value={}):
            with self.assertRaises(ValueError): self.client.require_no_project_list()

if __name__=="__main__": unittest.main()
