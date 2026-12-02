"""No-network tests for persistent private Witness authentication/admission."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import private_witness_once as broker


class PrivateWitnessBrokerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="haia-private-witness-")
        self.root = Path(self.tmp.name)
        self.root.chmod(0o700)
        self.files = {
            "oauth-client-id": "viewer-client-123456",
            "oauth-client-secret": "not-a-real-client-secret-12345",
            "signer-seed-hex": "a"*64,
            "signer-public-hex": "b"*64,
            "grant-public-hex": "c"*64,
            "approved-deployment-id": "8637213d-219c-49be-8ad8-2b284cff3c7f",
            "approved-grant.json": json.dumps({
                "project_id":broker.PROJECT,
                "environment_id":broker.ENVIRONMENT,
                "grant_id":"f"*32,
            }),
        }
        for key,value in self.files.items():
            file=self.root/key
            file.write_text(value, encoding="utf-8")
            file.chmod(0o600)
        self.calls=[]
        self.root_patch=patch.object(broker, "ROOT", self.root)
        self.root_patch.start()
        self.env_patch=patch.dict(os.environ, {}, clear=True)
        self.env_patch.start()
    def tearDown(self):
        self.env_patch.stop();self.root_patch.stop();self.tmp.cleanup()
    def acquire(self,store,client,secret):
        self.assertEqual(store, str(self.root/"viewer-token.json"))
        self.assertEqual(client, self.files["oauth-client-id"])
        self.assertEqual(secret, self.files["oauth-client-secret"])
        self.calls.append("refresh");return "token-"+"t"*30
    def identity(self,t):
        self.assertTrue(t.startswith("token-"));self.calls.append("identity")
    def scope(self,t,project,environment,operator,**kwargs):
        self.assertEqual(project,broker.PROJECT);self.assertEqual(environment,broker.ENVIRONMENT)
        self.assertEqual(operator,broker.OPERATOR)
        self.assertTrue(kwargs["access_only"]);self.assertEqual(kwargs["deployment"],self.files["approved-deployment-id"])
        self.calls.append("scope")
        return "ACCESS_ONLY_LOGS_READABLE_NO_EXECUTION_ATTESTATION"
    def process(self,grant,deployment,seed,public,authority,token,project,environment,operator):
        self.assertEqual(grant["project_id"],broker.PROJECT)
        self.assertEqual(seed,self.files["signer-seed-hex"])
        self.calls.append("verified_process");return True
    def call(self,**overrides):
        kwargs=dict(acquire=self.acquire,identity=self.identity,
                    scope=self.scope,processor=self.process)
        kwargs.update(overrides)
        return broker.execute(**kwargs)
    def test_broker_requires_refresh_identity_scope_and_independent_process(self):
        result=self.call()
        self.assertEqual(self.calls,["refresh","identity","scope","verified_process"])
        self.assertTrue(result["signed_result_delivered"])
        self.assertFalse(result["release_allowed"])
    def test_grant_replay_is_denied_before_rotating_oauth_or_resigning(self):
        self.assertTrue(self.call()["signed_result_delivered"])
        self.calls.clear()
        with self.assertRaisesRegex(broker.WitnessBlocked,"PRIVATE_WITNESS_GRANT_ALREADY_USED"):
            self.call()
        self.assertEqual(self.calls,[])
        marker=self.root/("consumed-grant-"+"f"*32)
        self.assertTrue(marker.is_file())
        self.assertEqual(marker.stat().st_mode & 0o077,0)

    def test_no_authentication_or_logs_denies_signing(self):
        for name,bad in [("acquire",lambda *_: (_ for _ in ()).throw(RuntimeError("refresh failed"))),
                         ("identity",lambda *_: (_ for _ in ()).throw(RuntimeError("401"))),
                         ("scope",lambda *args,**kwargs:"ACCESS_ONLY_LOGS_DENIED_NO_EXECUTION_ATTESTATION")]:
            with self.subTest(name=name),self.assertRaises(Exception):
                self.call(**{name:bad})
            self.assertNotIn("verified_process",self.calls)
            self.calls.clear()
    def test_invalid_permissions_never_read_secret(self):
        p=self.root/"signer-seed-hex"
        p.chmod(0o644)
        with self.assertRaises(broker.WitnessBlocked):self.call()
        self.assertEqual(self.calls,[])
    def test_symlink_and_expanded_project_scope_blocked(self):
        p=self.root/"approved-grant.json"
        p.unlink()
        target=self.root/"untrusted.json"
        target.write_text(self.files["approved-grant.json"])
        p.symlink_to(target)
        with self.assertRaises(broker.WitnessBlocked):self.call()
        p.unlink();p.write_text(json.dumps({"project_id":"other","environment_id":broker.ENVIRONMENT}));p.chmod(0o600)
        with self.assertRaises(broker.WitnessBlocked):self.call()
        self.assertEqual(self.calls,[])
    def test_never_run_on_ci_railway_or_root(self):
        for name in ("GITHUB_ACTIONS","RAILWAY_PROJECT_ID","CI"):
            with self.subTest(name=name),patch.dict(os.environ,{name:"true"}):
                with self.assertRaises(broker.WitnessBlocked):self.call()
        with patch.object(broker.os,"geteuid",return_value=0):
            with self.assertRaises(broker.WitnessBlocked):self.call()
        self.assertEqual(self.calls,[])
    def test_refuse_unreviewed_deployment_and_unknown_key(self):
        (self.root/"approved-deployment-id").write_text("not-a-uuid")
        with self.assertRaises(broker.WitnessBlocked):self.call()
        self.assertEqual(self.calls,[])
    def test_root_not_private_denied(self):
        self.root.chmod(0o755)
        with self.assertRaises(broker.WitnessBlocked):self.call()
        self.assertEqual(self.calls,[])


if __name__=="__main__":
    unittest.main()
