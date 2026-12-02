"""Offline-only signer provisioning tests: ephemeral test keys, no real secrets."""
import os
import pathlib
import stat
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import private_witness_once as broker
import provision_private_witness_keys as keys


@unittest.skipIf(os.geteuid()==0,"root is expressly forbidden from provision")
class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="haia-witness-keytest-")
        self.root=pathlib.Path(self.temp.name)
        self.root.chmod(0o700)
        self.p=patch.object(broker,"ROOT",self.root)
        self.p.start()
        self.e=patch.dict(os.environ,{"HAIA_PRIVATE_WITNESS_KEY_PROVISION":"YES_ON_DEDICATED_WITNESS_HOST"},
                          clear=True)
        self.e.start()
    def tearDown(self):
        self.e.stop();self.p.stop();self.temp.cleanup()
    def test_generates_valid_protected_unique_ed25519_pair(self):
        self.assertEqual(keys.provision(),"PRIVATE_SIGNER_PROVISIONED_NO_RELEASE")
        seedfile=self.root/"signer-seed-hex"
        pubfile=self.root/"signer-public-hex"
        self.assertEqual(stat.S_IMODE(seedfile.stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE(pubfile.stat().st_mode),0o600)
        seed=bytes.fromhex(seedfile.read_text())
        actual=Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.assertEqual(actual.hex(),pubfile.read_text())
        self.assertRaisesRegex(broker.WitnessBlocked,"PRIVATE_SIGNER_ALREADY_EXISTS",keys.provision)
    def test_no_unapproved_provision(self):
        os.environ.pop("HAIA_PRIVATE_WITNESS_KEY_PROVISION")
        self.assertRaisesRegex(broker.WitnessBlocked,"PRIVATE_KEY_PROVISION_NOT_APPROVED",keys.provision)
        self.assertFalse((self.root/"signer-seed-hex").exists())
    def test_existing_symlink_does_not_write_outside_store(self):
        outside=self.root/"outside.txt"
        outside.write_text("DO_NOT_CHANGE")
        (self.root/"signer-seed-hex").symlink_to(outside)
        self.assertRaisesRegex(broker.WitnessBlocked,"PRIVATE_SIGNER_ALREADY_EXISTS",keys.provision)
        self.assertEqual(outside.read_text(),"DO_NOT_CHANGE")
    def test_public_storage_dir_denied(self):
        self.root.chmod(0o755)
        self.assertRaisesRegex(broker.WitnessBlocked,"PRIVATE_WITNESS_STORE_UNSAFE",keys.provision)


if __name__=="__main__":unittest.main()
