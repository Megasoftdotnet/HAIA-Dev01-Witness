"""Independent offline tests. No Railway credentials, API writes or paid Sandbox."""
import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption

import witness


class PublicWitnessTests(unittest.TestCase):
    def setUp(self):
        self.now = 1700000000
        self.grant_key = Ed25519PrivateKey.generate()
        self.signer = Ed25519PrivateKey.generate()
        self.grant_public = self.grant_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        self.signer_public = self.signer.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        self.seed = self.signer.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
        self.project = "12345678-1234-1234-1234-123456789012"
        self.environment = "12345678-1234-1234-1234-123456789013"
        self.operator = "12345678-1234-1234-1234-123456789014"
        self.deployment = "12345678-1234-1234-1234-123456789015"
        self.sandbox = "12345678-1234-1234-1234-123456789016"
        g = dict(schema="haia.dev01.deferred-budget-grant.v1",
                 grant_id="a" * 32, budget_id="b" * 32,
                 project_id=self.project, environment_id=self.environment,
                 owner_sha256="c" * 64, source_sha256=witness.SOURCE,
                 candidate_sha256=witness.CANDIDATE, isolation_report_sha256="d" * 64,
                 isolation_checks_passed=22, isolation_checks_total=22,
                 total_budget_cents=25, max_budget_cents=25, max_seconds=300,
                 issued_at=self.now - 100, expires_at=self.now + 600,
                 signature="0" * 128)
        g["signature"] = self.grant_key.sign(
            b"HAIA-DEV01-DEFERRED-BUDGET-GRANT-V1\x00" +
            witness.canonical({k: g[k] for k in witness.GRANT_FIELDS - {"signature"}})
        ).hex()
        self.grant = g
        stamp = datetime.fromtimestamp(self.now - 20, timezone.utc).isoformat()
        self.stamp = stamp
        phase = lambda digest, code, cases: dict(
            archiveSha256=digest, exitCode=code, casesReported=cases, outputSha256="e" * 64)
        self.event = dict(
            event=witness.EVENT, approvalId=g["grant_id"],
            binding=dict(job_id="f" * 24, attempt_id="1" * 32,
                         source_sha256=witness.SOURCE,
                         candidate_sha256=witness.CANDIDATE),
            state=dict(schema="haia.dev01.security-lifecycle.v1",
                       approvalId=g["grant_id"], phase="CLEANUP_VERIFIED_DIAGNOSTICS_PASSED",
                       destroyAcknowledged=True, absenceVerified=True,
                       customerSourceExecuted=False, releaseAllowed=False,
                       sandboxId=self.sandbox),
            diagnosticReport=dict(schema="haia.dev01.security-diagnostics.v1",
                                  allChecksPassed=True, releaseAllowed=False,
                                  checks={
                                      name: dict(
                                          status="PASS",
                                          code="TIMEOUT_AND_CONTAINER_STOP_VERIFIED"
                                               if name == "wall_timeout" else "OK",
                                          exitCode=None if name == "isolated_vm"
                                          else 124 if name == "wall_timeout" else 0)
                                      for name in witness.CHECKS}),
            cycle=dict(schema="haia.dev01.synthetic-offline-cycle.v1",
                       status="SYNTHETIC_RED_GREEN_REPORTED", redGreen=True,
                       rechecked=True, releaseAllowed=False,
                       before=phase(witness.SOURCE, 1, 1),
                       after=phase(witness.CANDIDATE, 0, 3),
                       recheck=phase(witness.CANDIDATE, 0, 3)),
            syntheticRedGreenReported=True, releaseAllowed=False)
        self.cleanup = dict(sandboxId=self.sandbox, inventoryComplete=True,
                            absenceVerified=True, listStatus=None,
                            detailStatus="DESTROYED")

    def test_preview_reader_cannot_attest_staging_sandbox_cleanup(self):
        """Prevent Preview OAuth inventory from asserting Staging VM absence."""
        class NoNetwork:
            def __call__(self, *args, **kwargs):
                raise AssertionError("no Preview Sandbox API query is allowed")
        reader = witness.RailwayViewer(
            "viewer-test-" + "x" * 30,
            "792b404f-2b20-4fce-86b4-033dc1a60bf3",
            "cbec7be6-4f9e-4f4d-89ea-9a19883be7b8",
            "d031860b-3210-400b-bafa-4e985151d091",
            request=NoNetwork())
        with self.assertRaisesRegex(ValueError,
                "STAGING_SUPERVISOR_SIGNED_CLEANUP_REQUIRED"):
            reader.cleanup(self.sandbox)

    def test_public_fixture_hashes(self):
        old, fixed = witness.reviewed_fixture()
        self.assertEqual(witness.digest(old), witness.SOURCE)
        self.assertEqual(witness.digest(fixed), witness.CANDIDATE)

    def test_public_oracle_red_green_recheck(self):
        self.assertTrue(witness.independent_oracle())

    def test_grant_is_signed_by_independent_authority(self):
        self.assertEqual(
            witness.verify_grant(self.grant, self.grant_public, self.project,
                                 self.environment, self.now), self.grant)
        with self.assertRaisesRegex(ValueError, "GRANT_SIGNATURE_INVALID"):
            witness.verify_grant({**self.grant, "signature": "0" * 128},
                                 self.grant_public, self.project, self.environment, self.now)
        with self.assertRaisesRegex(ValueError, "GRANT_SCOPE_INVALID"):
            witness.verify_grant({**self.grant, "max_budget_cents": 26},
                                 self.grant_public, self.project, self.environment, self.now)

    def test_duplicate_json_is_refused(self):
        with self.assertRaisesRegex(ValueError, "DUPLICATE_JSON_FIELD"):
            json.loads('{"grant_id":"one","grant_id":"two"}', object_pairs_hook=witness.unique)

    def test_signed_receipt_bound_to_reviewed_fixture(self):
        result = witness.verify_runtime(self.stamp, self.event, self.cleanup,
                                        self.grant, self.deployment, self.now)
        signed = witness.signed_receipt(result, self.signer)
        unsigned = {k: signed[k] for k in witness.RECEIPT_FIELDS - {"signature"}}
        Ed25519PublicKey.from_public_bytes(self.signer_public).verify(
            bytes.fromhex(signed["signature"]),
            b"HAIA-DEV01-INDEPENDENT-RESULT-V1\x00" + witness.canonical(unsigned))
        self.assertTrue(signed["cleanup_confirmed"])
        self.assertEqual(signed["job_id"], "f" * 24)

    def test_rejects_unverified_cleanup(self):
        with self.assertRaisesRegex(ValueError, "EVIDENCE_CLEANUP_UNCONFIRMED"):
            witness.verify_runtime(self.stamp, self.event,
                                   {**self.cleanup, "detailStatus": "RUNNING"},
                                   self.grant, self.deployment, self.now)

    def test_rejects_worker_self_report_without_exact_grant(self):
        event = {**self.event, "approvalId": "0" * 32}
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BINDING_INVALID"):
            witness.verify_runtime(self.stamp, event, self.cleanup,
                                   self.grant, self.deployment, self.now)

    def test_rejects_missing_security_check(self):
        import copy
        event = copy.deepcopy(self.event)
        event["diagnosticReport"]["checks"].pop("memory")
        with self.assertRaisesRegex(ValueError, "EVIDENCE_CHECKS_INCOMPLETE"):
            witness.verify_runtime(self.stamp, event, self.cleanup,
                                   self.grant, self.deployment, self.now)

    def test_complete_mock_flow_sends_once(self):
        testcase = self
        sent = []

        class OfflineProvider:
            def runtime(self, deployment, grant_id):
                testcase.assertEqual((deployment, grant_id),
                                     (testcase.deployment, testcase.grant["grant_id"]))
                return testcase.stamp, testcase.event

            def cleanup(self, sandbox):
                testcase.assertEqual(sandbox, testcase.sandbox)
                return testcase.cleanup

        def deliver(host, path, body, headers, limit):
            testcase.assertEqual((host, path),
                                 (witness.BACKEND, "/api/v1/dev01/witness/python/result"))
            receipt = json.loads(body["signed_evidence_json"])
            testcase.assertEqual(receipt["approval_id"], testcase.grant["grant_id"])
            sent.append(receipt)
            return {"schema": "haia.dev01.independent-evidence-ack.v1", "accepted": True}

        self.assertTrue(witness.process(
            self.grant, self.deployment, self.seed, self.signer_public.hex(),
            self.grant_public.hex(), "mock-not-used-readonly-token",
            self.project, self.environment, self.operator,
            now=self.now, provider=OfflineProvider(), send=deliver))
        self.assertEqual(len(sent), 1)

    def test_bad_grant_makes_no_provider_calls(self):
        with patch.object(witness, "independent_oracle") as oracle:
            with self.assertRaisesRegex(ValueError, "GRANT_SIGNATURE_INVALID"):
                witness.process(
                    {**self.grant, "signature": "0" * 128},
                    self.deployment, self.seed, self.signer_public.hex(),
                    self.grant_public.hex(), "", self.project,
                    self.environment, self.operator, now=self.now)
            oracle.assert_not_called()


if __name__ == "__main__":
    unittest.main()
