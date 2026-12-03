"""Private broker tests: cryptographic records, durable ledger, no secrets."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import private_witness_once as broker
import split_witness_once as splitrun
import test_verify_split_scope_evidence as fixture

class SplitWitnessBrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="haia-split-broker-")
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        self.mockroot=patch.object(broker,"ROOT",self.root);self.mockroot.start()
        self.auth=fixture.SplitEvidenceTests();self.auth.setUp()
        b,s,c=self.auth.payloads()
        for name,txt in {
            "oauth-client-id":"dummy-viewer-client-1234567",
            "oauth-client-secret":"dummy-client-secret-123456789",
            "binding-public-hex":self.auth.binding_pub,
            "supervisor-evidence-public-hex":self.auth.supervisor_pub,
            "approved-cross-scope-binding.json":b,
            "approved-staging-session.json":s,
            "approved-staging-cleanup.json":c,
            "approved-expected-evidence.json":json.dumps(self.auth.expected)
        }.items():
            p=self.root/name;p.write_text(txt);p.chmod(0o600)
        self.calls=[]
    def tearDown(self):
        self.mockroot.stop();self.temp.cleanup()
    def acquire(self,path,client,secret):
        self.calls.append("refresh")
        self.assertEqual(path,str(self.root/"viewer-token.json"))
        return "synthetic-reader-token-with-no-secrets"
    def identity(self,token):
        self.assertEqual(token,"synthetic-reader-token-with-no-secrets")
        self.calls.append("identity")
    def transport(self,payload):
        q=payload["query"]
        self.assertNotIn("deploymentLogs",q)
        self.calls.append("scope" if "externalWorkspaces" in q else "deployment")
        if "externalWorkspaces" in q:
            return {"data":{"externalWorkspaces":[{
                "id":"w","projects":[{"id":self.auth.bridge["previewProjectId"]}]}]}}
        if "deployments(" in q:
            return {"data":{"deployments":{"edges":[{
                "node":{"id":self.auth.bridge["previewDeploymentId"],
                        "status":"SUCCESS"}}]}}}
        raise AssertionError("unexpected query")
    def execute_broker(self):
        return splitrun.execute(acquire=self.acquire,identity=self.identity,
                                transport=self.transport)
    def test_full_broker_consumes_once_only_after_metadata_and_all_signatures(self):
        r=self.execute_broker()
        self.assertEqual(self.calls,["refresh","identity","scope","deployment"])
        self.assertTrue(r["independentStagingCleanupVerified"])
        self.assertFalse(r["verifiedRuntimeIsolation"])
        self.assertFalse(r["releaseAllowed"])
        markers=list(self.root.glob("supervisor-cleanup-used-*"))
        self.assertEqual(len(markers),1)
        with self.assertRaises(Exception):self.execute_broker()
        self.assertEqual(self.calls,["refresh","identity","scope","deployment",
                                     "refresh","identity","scope","deployment"])
    def test_invalid_signature_refused_before_oauth_or_ledger(self):
        p=self.root/"approved-staging-session.json"
        row=json.loads(p.read_text());row["exitCode"]=17
        p.write_text(json.dumps(row,sort_keys=True,separators=(",",":")));p.chmod(0o600)
        with self.assertRaises(splitrun.SplitWitnessBlocked):self.execute_broker()
        self.assertEqual(self.calls,[])
        self.assertEqual(list(self.root.glob("supervisor-cleanup-used-*")),[])
    def test_forbidden_viewer_scope_refuses_without_consuming_ledger(self):
        def reject(_payload):
            return {"errors":[{"extensions":{"code":"FORBIDDEN"},
                               "message":"not permitted"}]}
        with self.assertRaises(Exception):
            splitrun.execute(acquire=self.acquire,identity=self.identity,
                             transport=reject)
        self.assertEqual(list(self.root.glob("supervisor-cleanup-used-*")),[])
    def test_unprotected_root_never_rotates_tokens(self):
        self.root.chmod(0o755)
        with self.assertRaises(Exception):self.execute_broker()
        self.assertEqual(self.calls,[])

if __name__=="__main__":
    unittest.main()
