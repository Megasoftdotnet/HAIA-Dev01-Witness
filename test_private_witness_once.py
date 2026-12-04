"""No-network tests for persistent private Witness authentication/admission."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
import private_witness_once as broker
import witness


class PrivateWitnessBrokerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="haia-private-witness-")
        self.root = Path(self.tmp.name)
        self.root.chmod(0o700)
        signer = Ed25519PrivateKey.generate()
        grant_key = Ed25519PrivateKey.generate()
        seed = signer.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
        signer_public = signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        grant_public = grant_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        now = int(time.time())
        grant = {
            "schema":"haia.dev01.deferred-budget-grant.v1",
            "project_id":broker.PROJECT, "environment_id":broker.ENVIRONMENT,
            "grant_id":"f"*32, "budget_id":"a"*32,
            "owner_sha256":"b"*64,
            "source_sha256":witness.SOURCE, "candidate_sha256":witness.CANDIDATE,
            "isolation_report_sha256":"d"*64,
            "isolation_checks_passed":22, "isolation_checks_total":22,
            "total_budget_cents":25, "max_budget_cents":25,
            "max_seconds":300, "issued_at":now-10, "expires_at":now+180
        }
        grant["signature"] = grant_key.sign(
            b"HAIA-DEV01-DEFERRED-BUDGET-GRANT-V1\x00"
            + witness.canonical(grant)
        ).hex()
        self.files = {
            "oauth-client-id":"viewer-client-123456",
            "oauth-client-secret":"not-a-real-client-secret-12345",
            "signer-seed-hex":seed,
            "signer-public-hex":signer_public,
            "grant-public-hex":grant_public,
            "approved-deployment-id":"8637213d-219c-49be-8ad8-2b284cff3c7f",
            "approved-grant.json":json.dumps(grant)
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
    def test_native_config_is_explicit_and_disallows_secret(self):
        marker=self.root/"oauth-client-kind"
        marker.write_text("native");marker.chmod(0o600)
        with self.assertRaisesRegex(broker.WitnessBlocked,"AMBIGUOUS_OAUTH_CLIENT_CONFIG"):
            broker.oauth_config()
        (self.root/"oauth-client-secret").unlink()
        self.assertEqual(broker.oauth_config(),(self.files["oauth-client-id"],None))
        marker.write_text("unknown")
        with self.assertRaisesRegex(broker.WitnessBlocked,"OAUTH_CLIENT_KIND_INVALID"):
            broker.oauth_config()

    def test_tampered_signed_grant_does_not_consume_or_touch_oauth(self):
        p=self.root/"approved-grant.json"
        row=json.loads(p.read_text())
        row["owner_sha256"]="0"*64
        p.write_text(json.dumps(row));p.chmod(0o600)
        with self.assertRaisesRegex(broker.WitnessBlocked,"SIGNED_GRANT_INVALID"):
            self.call()
        self.assertEqual(self.calls,[])
        self.assertFalse((self.root/("consumed-grant-"+"f"*32)).exists())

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
            self.assertFalse((self.root/("consumed-grant-"+"f"*32)).exists())
            self.calls.clear()
    def test_witness_can_retry_only_after_read_only_oauth_scope_repair(self):
        def denied(*_args,**_kw):
            return "ACCESS_ONLY_LOGS_DENIED_NO_EXECUTION_ATTESTATION"
        with self.assertRaisesRegex(broker.WitnessBlocked,"READ_ONLY_EVIDENCE_UNAVAILABLE"):
            self.call(scope=denied)
        self.assertFalse((self.root/("consumed-grant-"+"f"*32)).exists())
        self.calls.clear()
        self.assertTrue(self.call()["signed_result_delivered"])
        self.assertTrue((self.root/("consumed-grant-"+"f"*32)).exists())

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
