"""Offline cryptographic verifier tests; no real Railway evidence is asserted."""
import json
import unittest
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import verify_supervisor_cleanup as proof

class SupervisorEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        self.deadline = 1700000300000
        self.row = dict(
            schema="haia.dev01.supervisor-cleanup-attestation.v1",
            projectId=proof.PROJECT, environmentId=proof.ENVIRONMENT,
            approvalId="a"*32, ownerSha256="b"*64,
            jobId="c"*32, attemptId="d"*32, fixtureSha256="e"*64,
            sandboxId="sandboxA_1", deadlineAtMs=self.deadline,
            observedAtMs=self.deadline - 35000,
            cleanupStatus="CLEANUP_VERIFIED",
            providerAbsenceVerified=True, diagnostics22Attested=False,
            releaseAllowed=False,
        )
        self.expected = {k:self.row[k] for k in (
            "approvalId","ownerSha256","jobId","attemptId","fixtureSha256",
            "sandboxId","deadlineAtMs"
        )}
    def signed(self, row=None):
        row = self.row if row is None else row
        payload = proof.DOMAIN + json.dumps(row,sort_keys=True,separators=(",",":"),
                   ensure_ascii=True,allow_nan=False).encode("ascii")
        return json.dumps({**row,"signature":self.key.sign(payload).hex()})
    def test_independent_signature_proves_cleanup_only(self):
        out = proof.verify(self.signed(), self.public, self.expected)
        self.assertTrue(out["cleanupVerified"])
        self.assertTrue(out["supervisorProviderCleanupSignatureValid"])
        self.assertFalse(out["executionVerified"])
        self.assertFalse(out["isolationChecks22Verified"])
        self.assertFalse(out["releaseAllowed"])
    def test_tampering_wrong_owner_or_wrong_key_refused(self):
        r = json.loads(self.signed()); r["sandboxId"]="attacker"
        with self.assertRaises(proof.CleanupReceiptRejected):
            proof.verify(json.dumps(r), self.public, self.expected)
        with self.assertRaises(proof.CleanupReceiptRejected):
            proof.verify(self.signed(), "0"*64, self.expected)
        with self.assertRaises(proof.CleanupReceiptRejected):
            proof.verify(self.signed(), self.public,
                         {**self.expected,"ownerSha256":"0"*64})
    def test_signed_wrong_scope_and_fake_22_claim_refused(self):
        for bad in [
            {"projectId":"792b404f-2b20-4fce-86b4-033dc1a60bf3"},
            {"environmentId":"cbec7be6-4f9e-4f4d-89ea-9a19883be7b8"},
            {"diagnostics22Attested":True},{"providerAbsenceVerified":False},
            {"releaseAllowed":True},{"cleanupStatus":"CREATE_OUTCOME_UNKNOWN"},
            {"observedAtMs":self.deadline+1},{"sandboxId":"wrong id"},
        ]:
            with self.subTest(bad=bad),self.assertRaises(proof.CleanupReceiptRejected):
                proof.verify(self.signed({**self.row,**bad}), self.public, self.expected)
    def test_persistent_claim_is_one_use_and_signature_precedes_journaling(self):
        with tempfile.TemporaryDirectory(prefix="haia-cleanup-ledger-") as tmp:
            root=Path(tmp);root.chmod(0o700)
            bad=json.loads(self.signed());bad["ownerSha256"]="0"*64
            with self.assertRaises(proof.CleanupReceiptRejected):
                proof.verify_and_claim_once(json.dumps(bad),self.public,self.expected,root)
            self.assertEqual(list(root.iterdir()),[])
            out=proof.verify_and_claim_once(self.signed(),self.public,self.expected,root)
            self.assertTrue(out["cleanupVerified"])
            markers=list(root.iterdir())
            self.assertEqual(len(markers),1)
            self.assertEqual(markers[0].stat().st_mode & 0o077,0)
            with self.assertRaisesRegex(proof.CleanupReceiptRejected,"REPLAY"):
                proof.verify_and_claim_once(self.signed(),self.public,self.expected,root)
            root.chmod(0o755)
            with self.assertRaisesRegex(proof.CleanupReceiptRejected,"UNSAFE"):
                proof.verify_and_claim_once(self.signed(),self.public,self.expected,root)
    def test_duplicate_fields_missing_expected_or_unknown_claim_refused(self):
        signed=self.signed()
        with self.assertRaises(proof.CleanupReceiptRejected):
            proof.verify(signed.replace('"sandboxId":','"sandboxId":"bad","sandboxId":',1),
                        self.public,self.expected)
        with self.assertRaises(proof.CleanupReceiptRejected):
            proof.verify(signed,self.public,{"sandboxId":"sandboxA_1"})
        with self.assertRaises(proof.CleanupReceiptRejected):
            proof.verify(self.signed({**self.row,"extra":True}),self.public,self.expected)

if __name__=="__main__":
    unittest.main()
