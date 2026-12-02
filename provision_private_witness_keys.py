"""Offline private Witness Ed25519 key provisioning, never run by CI.

Only on a separately administered host. The signing seed is never sent to
GitHub, Preview, Worker, the guest, stdout, or this conversation.
"""
from __future__ import annotations
import os
from pathlib import Path
import stat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
import private_witness_once as broker
from private_witness_once import WitnessBlocked


def provision():
    broker.checked_root()
    if os.environ.get("HAIA_PRIVATE_WITNESS_KEY_PROVISION") != "YES_ON_DEDICATED_WITNESS_HOST":
        raise WitnessBlocked("PRIVATE_KEY_PROVISION_NOT_APPROVED")
    root=broker.ROOT
    seed_path, public_path = root / "signer-seed-hex", root / "signer-public-hex"
    # Never overwrite or rotate automatically. Refuse partial state.
    if seed_path.exists() or public_path.exists() or seed_path.is_symlink() or public_path.is_symlink():
        raise WitnessBlocked("PRIVATE_SIGNER_ALREADY_EXISTS")
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    created=[]
    try:
        for path, value in ((seed_path,seed),(public_path,public)):
            fd=os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
            created.append(path)
            with os.fdopen(fd,"wb") as out:
                out.write(value.encode("ascii"))
                out.flush()
                os.fsync(out.fileno())
            st=path.lstat()
            if (not stat.S_ISREG(st.st_mode) or st.st_mode&0o077
                    or st.st_uid!=os.geteuid() or st.st_nlink!=1):
                raise WitnessBlocked("PRIVATE_SIGNER_FILE_UNSAFE")
        dfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    except Exception:
        # Fail closed and clean only new files from this attempt.
        for path in created:
            try: path.unlink()
            except OSError: pass
        raise
    return "PRIVATE_SIGNER_PROVISIONED_NO_RELEASE"


def main():
    try:
        print(provision())
        return 0
    except Exception:
        print("PRIVATE_SIGNER_NOT_PROVISIONED")
        return 2


if __name__=="__main__":
    raise SystemExit(main())
