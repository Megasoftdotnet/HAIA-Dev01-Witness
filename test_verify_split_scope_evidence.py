"""No-live-provider cryptographic interoperability tests; no secrets persisted."""
import json
import tempfile
from pathlib import Path
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import verify_split_scope_evidence as split

class SplitEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.binding_key=Ed25519PrivateKey.generate()
        self.supervisor_key=Ed25519PrivateKey.generate()
        pub=lambda key:key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
        self.binding_pub=pub(self.binding_key)
        self.supervisor_pub=pub(self.supervisor_key)
        self.deadline=1700000300000
        self.bridge=dict(schema=split.BRIDGE_SCHEMA,
            previewProjectId=split.PREVIEW_PROJECT,
            previewEnvironmentId=split.PREVIEW_ENV,
            previewDeploymentId="12345678-1234-1234-1234-123456789012",
            stagingProjectId=split.STAGING_PROJECT,stagingEnvironmentId=split.STAGING_ENV,
            approvalId="a"*32,ownerSha256="b"*64,
            previewJobId="c"*24,supervisorJobId="d"*32,attemptId="e"*32,
            sourceSha256="f"*64,candidateSha256="1"*64,fixtureSha256="2"*64,
            issuedAtMs=self.deadline-300000,deadlineAtMs=self.deadline,
            expiresAtMs=self.deadline-240000,releaseAllowed=False)
        self.session=dict(schema=split.SESSION_SCHEMA,
            projectId=split.STAGING_PROJECT,environmentId=split.STAGING_ENV,
            approvalId=self.bridge["approvalId"],ownerSha256=self.bridge["ownerSha256"],
            previewJobId=self.bridge["previewJobId"],
            supervisorJobId=self.bridge["supervisorJobId"],
            attemptId=self.bridge["attemptId"],fixtureSha256=self.bridge["fixtureSha256"],
            sandboxId="sandbox-ABC",sessionName="dev01-"+self.bridge["attemptId"],
            commandSha256="3"*64,stdoutSha256="4"*64,stderrSha256="5"*64,
            exitCode=0,observedAtMs=self.deadline-270000,
            providerReadVia="Sandbox.connect+sessions+reattach",
            sessionOutputTruncated=False,checks22Attested=False,releaseAllowed=False)
        self.cleanup=dict(schema="haia.dev01.supervisor-cleanup-attestation.v1",
            projectId=split.STAGING_PROJECT,environmentId=split.STAGING_ENV,
            approvalId=self.bridge["approvalId"],ownerSha256=self.bridge["ownerSha256"],
            jobId=self.bridge["supervisorJobId"],attemptId=self.bridge["attemptId"],
            fixtureSha256=self.bridge["fixtureSha256"],sandboxId=self.session["sandboxId"],
            deadlineAtMs=self.deadline,observedAtMs=self.deadline-35000,
            cleanupStatus="CLEANUP_VERIFIED",providerAbsenceVerified=True,
            diagnostics22Attested=False,releaseAllowed=False)
        self.expected={k:self.bridge[k] for k in (
            "approvalId","ownerSha256","previewJobId","supervisorJobId",
            "attemptId","sourceSha256","candidateSha256","fixtureSha256",
            "previewDeploymentId","deadlineAtMs")}
        self.expected["commandSha256"]=self.session["commandSha256"]
    def sign(self,row,key,domain):
        raw=split.canonical(row)
        return split.canonical({**row,"signature":key.sign(domain+raw).hex()}).decode()
    def payloads(self):
        return (self.sign(self.bridge,self.binding_key,split.BRIDGE_DOMAIN),
                self.sign(self.session,self.supervisor_key,split.SESSION_DOMAIN),
                self.sign(self.cleanup,self.supervisor_key,
                          b"HAIA-DEV01-SUPERVISOR-CLEANUP-ATTESTATION-V1\x00"))
    def verify(self,items=None,expected=None,ledger_root=None):
        p=self.payloads() if items is None else items
        return split.verify_join(*p,binding_public=self.binding_pub,
            supervisor_public=self.supervisor_pub,
            expected=self.expected if expected is None else expected,
            ledger_root=ledger_root)
    def test_full_cryptographic_join_proves_session_and_cleanup_but_not_isolation(self):
        result=self.verify()
        self.assertTrue(result["bindingSignatureVerified"])
        self.assertTrue(result["stagingSessionObserved"])
        self.assertTrue(result["stagingCleanupVerified"])
        for flag in ("previewExecutionVerified","isolationChecks22Verified","releaseAllowed"):
            self.assertFalse(result[flag])
        self.assertFalse(result["previewDeploymentLogsRead"])
    def test_no_guessing_or_truncating_preview_and_supervisor_job_ids(self):
        p=self.payloads()
        for changed in (
            {**self.expected,"previewJobId":"d"*24},
            {**self.expected,"supervisorJobId":"c"*32},
            {**self.expected,"attemptId":"9"*32},
            {**self.expected,"previewDeploymentId":"ffffffff-ffff-ffff-ffff-ffffffffffff"},
        ):
            with self.assertRaises(split.SplitEvidenceDenied):
                self.verify(p,changed)
    def test_tamper_fake_key_fake_22_mismatched_sandbox_or_order_denied(self):
        p=self.payloads()
        variants=[
          (self.sign({**self.bridge,"previewJobId":"0"*24},
                      self.binding_key,split.BRIDGE_DOMAIN),p[1],p[2]),
          (p[0],self.sign({**self.session,"checks22Attested":True},
                        self.supervisor_key,split.SESSION_DOMAIN),p[2]),
          (p[0],p[1],self.sign({**self.cleanup,"sandboxId":"different"},
                               self.supervisor_key,
                               b"HAIA-DEV01-SUPERVISOR-CLEANUP-ATTESTATION-V1\x00")),
          (p[0],p[1],self.sign({**self.cleanup,"observedAtMs":self.deadline-290000},
                               self.supervisor_key,
                               b"HAIA-DEV01-SUPERVISOR-CLEANUP-ATTESTATION-V1\x00")),
          (p[0],p[1].replace('"exitCode":0','"exitCode":3'),p[2]),
          (p[0],p[1].replace('{"','{"approvalId":"x","',1),p[2]),
        ]
        for variant in variants:
            with self.subTest(variant=variant[1][:50]),self.assertRaises(split.SplitEvidenceDenied):
                self.verify(variant)
        with self.assertRaises(split.SplitEvidenceDenied):
            split.verify_join(*p,binding_public=self.supervisor_pub,
                supervisor_public=self.supervisor_pub,expected=self.expected)
    def test_durable_ledger_claim_only_after_all_signed_evidence_passes(self):
        with tempfile.TemporaryDirectory(prefix="haia-split-proof-") as tmp:
            root=Path(tmp);root.chmod(0o700)
            p=self.payloads()
            bad=list(p);bad[1]=bad[1].replace('"exitCode":0','"exitCode":7')
            with self.assertRaises(split.SplitEvidenceDenied):
                self.verify(bad,ledger_root=root)
            self.assertEqual(list(root.iterdir()),[])
            self.verify(p,ledger_root=root)
            self.assertEqual(len(list(root.iterdir())),1)
            with self.assertRaisesRegex(split.SplitEvidenceDenied,"SIGNED_STAGING_CLEANUP_INVALID"):
                self.verify(p,ledger_root=root)


    def test_viewer_metadata_plus_signed_staging_proof_without_deployment_logs(self):
        calls=[]
        def reader(request):
            query=request["query"]
            calls.append(query)
            self.assertNotIn("deploymentLogs",query)
            if "externalWorkspaces" in query:
                return {"data":{"externalWorkspaces":[
                    {"id":"w","projects":[{"id":split.PREVIEW_PROJECT}]}]}}
            if "deployments(" in query:
                return {"data":{"deployments":{"edges":[{"node":{
                    "id":self.bridge["previewDeploymentId"],"status":"SUCCESS"}}]}}}
            self.fail("unapproved API query")
        params=dict(
            token="synthetic-readonly-viewer-token-1234",
            operator_id="d031860b-3210-400b-bafa-4e985151d091",
            binding_public=self.binding_pub,supervisor_public=self.supervisor_pub,
            expected=self.expected,viewer_transport=reader,
            identity_check=lambda _:True)
        result=split.verify_join_with_preview_metadata(*self.payloads(),**params)
        self.assertTrue(result["previewDeploymentMetadataVerified"])
        self.assertFalse(result["previewExecutionVerified"])
        self.assertFalse(result["releaseAllowed"])
        self.assertEqual(len(calls),2)
        with tempfile.TemporaryDirectory(prefix="haia-no-logs-") as temp:
            root=Path(temp);root.chmod(0o700)
            def forbidden(_):
                return {"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}
            with self.assertRaises(split.SplitEvidenceDenied):
                split.verify_join_with_preview_metadata(*self.payloads(),
                    **{**params,"viewer_transport":forbidden,"ledger_root":root})
            self.assertEqual(list(root.iterdir()),[])

if __name__=="__main__":
    unittest.main()
