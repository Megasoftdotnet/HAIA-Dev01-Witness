"""Real Ed25519 signatures + protected POSIX file I/O, no Railway calls."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import private_witness_once as broker
import import_signed_staging_evidence as importer
import test_verify_split_scope_evidence as real_signatures
import verify_split_scope_evidence as verify
import split_witness_once as witness


class SignedEvidenceImporterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="witness-import-real-files-")
        self.root = Path(self.tmp.name) / "vault"
        self.inbox = Path(self.tmp.name) / "incoming"
        for path in (self.root, self.inbox):
            path.mkdir(mode=0o700)
        self.fixture = real_signatures.SplitEvidenceTests()
        self.fixture.setUp()
        self.proofs = self.fixture.payloads()
        files = {
            "binding-public-hex": self.fixture.binding_pub,
            "supervisor-evidence-public-hex": self.fixture.supervisor_pub,
            "approved-expected-evidence.json": verify.canonical(self.fixture.expected).decode(),
        }
        for (from_name, _), raw in zip(importer.SOURCE, self.proofs):
            files[from_name] = raw
        for name, content in files.items():
            dest = self.inbox if name in {x[0] for x in importer.SOURCE} else self.root
            p = dest / name
            p.write_text(content)
            p.chmod(0o600)
        self.root_patch = patch.object(broker, "ROOT", self.root)
        self.root_patch.start()
        # The CI runner is explicitly not an independent host, but the test
        # uses the actual cryptographic verifier and atomic fsync POSIX writes.
        def simulated_host():
            if self.root.stat().st_mode & 0o077:
                raise broker.WitnessBlocked("PRIVATE_WITNESS_STORE_UNSAFE")
        self.host_patch = patch.object(broker, "checked_root", side_effect=simulated_host)
        self.host_patch.start()

    def tearDown(self):
        self.host_patch.stop()
        self.root_patch.stop()
        self.tmp.cleanup()

    def test_real_signatures_persist_exact_bytes_no_release_and_replay_refused(self):
        result = importer.import_once(self.inbox)
        self.assertEqual(result["status"], "SIGNED_STAGING_EVIDENCE_IMPORTED")
        self.assertFalse(result["releaseAllowed"])
        self.assertFalse(result["isolationChecks22Verified"])
        for (_, dst), source in zip(importer.SOURCE, self.proofs):
            path = self.root / dst
            self.assertEqual(path.read_text(), source)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(importer.ImportBlocked, "EVIDENCE_ALREADY_IMPORTED"):
            importer.import_once(self.inbox)

    def test_real_signed_cleanup_verifies_once_without_viewer_or_logs(self):
        importer.import_once(self.inbox)
        # This path must not attempt OAuth refresh, deploymentLogs or launch a
        # Sandbox; verify_join independently checks real Ed25519 signatures.
        result = witness.execute_signed_cleanup_only()
        self.assertTrue(result["signedStagingCleanupVerified"])
        self.assertFalse(result["previewExecutionVerified"])
        self.assertFalse(result["isolationChecks22Verified"])
        self.assertFalse(result["releaseAllowed"])
        receipts = list(self.root.glob("supervisor-cleanup-used-*"))
        self.assertEqual(len(receipts), 1)
        with self.assertRaises(witness.SplitWitnessBlocked):
            witness.execute_signed_cleanup_only()

    def test_altered_signature_fails_before_any_write(self):
        source = self.inbox / importer.SOURCE[1][0]
        value = json.loads(source.read_text())
        value["exitCode"] = 17
        source.write_text(verify.canonical(value).decode())
        with self.assertRaises(verify.SplitEvidenceDenied):
            importer.import_once(self.inbox)
        for _, name in importer.SOURCE:
            self.assertFalse((self.root / name).exists())

    def test_symlink_and_world_readable_inbox_refused(self):
        path = self.inbox / importer.SOURCE[0][0]
        target = self.inbox / "outside.json"
        target.write_text(self.proofs[0])
        target.chmod(0o600)
        path.unlink()
        path.symlink_to(target)
        with self.assertRaises(importer.ImportBlocked):
            importer.import_once(self.inbox)
        path.unlink()
        path.write_text(self.proofs[0])
        path.chmod(0o600)
        self.inbox.chmod(0o755)
        with self.assertRaisesRegex(importer.ImportBlocked, "EVIDENCE_DIRECTORY_UNSAFE"):
            importer.import_once(self.inbox)

    def test_untrusted_expected_binding_cannot_be_derived_from_signed_inputs(self):
        expected = dict(self.fixture.expected)
        expected["attemptId"] = "f" * 32
        p = self.root / "approved-expected-evidence.json"
        p.write_text(verify.canonical(expected).decode())
        p.chmod(0o600)
        with self.assertRaisesRegex(verify.SplitEvidenceDenied, "CROSS_SCOPE_BINDING_MISMATCH"):
            importer.import_once(self.inbox)
        self.assertFalse((self.root / "approved-staging-cleanup.json").exists())


if __name__ == "__main__":
    unittest.main()
