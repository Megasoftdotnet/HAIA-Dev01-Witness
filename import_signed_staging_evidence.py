"""Import a signed, bounded Staging proof triplet into the separate Witness vault.

This is an OFFLINE handoff: no token, Railway API, ZIP, sandbox or background
worker. The inbox is a distinct 0700 directory populated over an authorized
SSH/SFTP connection to the independent Linux Witness host. Trust anchors and
the expected Owner binding MUST exist beforehand on that host; this program
never derives them from the imported evidence. This does not attest 22 checks.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
from pathlib import Path

import private_witness_once as broker
import verify_split_scope_evidence as verify

INBOX = Path("/var/lib/haia-private-witness-inbox")
SOURCE = (
    ("cross-scope-binding.json", "approved-cross-scope-binding.json"),
    ("staging-session.json", "approved-staging-session.json"),
    ("staging-cleanup.json", "approved-staging-cleanup.json"),
)
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC


class ImportBlocked(ValueError):
    pass


def _locked_dir(path: Path):
    try:
        dfd = os.open(path, FLAGS | os.O_DIRECTORY)
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ImportBlocked("EVIDENCE_DIRECTORY_UNSAFE")
        return dfd
    except OSError:
        raise ImportBlocked("EVIDENCE_DIRECTORY_UNAVAILABLE") from None


def _read_file(dfd, name, maximum=8192):
    try:
        fd = os.open(name, FLAGS, dir_fd=dfd)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or st.st_mode & 0o077 or st.st_nlink != 1
                    or st.st_size < 1 or st.st_size > maximum):
                raise ImportBlocked("EVIDENCE_FILE_UNSAFE")
            with os.fdopen(fd, "rb", closefd=False) as file:
                raw = file.read(maximum + 1)
            if not 1 <= len(raw) <= maximum:
                raise ImportBlocked("EVIDENCE_FILE_UNSAFE")
            return raw.decode("utf-8")
        finally:
            os.close(fd)
    except (OSError, UnicodeError):
        raise ImportBlocked("EVIDENCE_FILE_UNAVAILABLE") from None


def _write_new(dfd, name, raw):
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    except FileExistsError:
        raise ImportBlocked("EVIDENCE_ALREADY_IMPORTED") from None
    except OSError:
        raise ImportBlocked("EVIDENCE_IMPORT_UNAVAILABLE") from None
    try:
        with os.fdopen(fd, "wb", closefd=False) as file:
            file.write(raw)
            file.flush()
            os.fsync(fd)
    except OSError:
        # Leave partial entry in place: fail closed and require manual review.
        raise ImportBlocked("EVIDENCE_IMPORT_UNCERTAIN") from None
    finally:
        os.close(fd)


def import_once(inbox=INBOX):
    broker.checked_root()  # rejects Railway, Actions, WSL, containers, Worker UID
    if not isinstance(inbox, Path) or not inbox.is_absolute() or inbox == broker.ROOT:
        raise ImportBlocked("INBOX_PATH_INVALID")
    if broker.ROOT.is_symlink() or inbox.is_symlink():
        raise ImportBlocked("EVIDENCE_DIRECTORY_UNSAFE")
    dst = _locked_dir(broker.ROOT)
    try:
        src = _locked_dir(inbox)
        try:
            # Pin trust roots to the separately provisioned Witness vault,
            # not to an incoming payload or an Operator-provided header.
            binding_key = _read_file(dst, "binding-public-hex", 128).strip()
            supervisor_key = _read_file(dst, "supervisor-evidence-public-hex", 128).strip()
            expected_raw = _read_file(dst, "approved-expected-evidence.json")
            try:
                expected = json.loads(expected_raw, object_pairs_hook=verify.unique)
                if expected_raw.encode("utf-8") != verify.canonical(expected):
                    raise ImportBlocked("TRUSTED_EXPECTED_BINDING_INVALID")
            except (ValueError, UnicodeError, TypeError):
                raise ImportBlocked("TRUSTED_EXPECTED_BINDING_INVALID") from None
            evidence = [_read_file(src, name) for name, _ in SOURCE]
            result = verify.verify_join(*evidence, binding_public=binding_key,
                                        supervisor_public=supervisor_key,
                                        expected=expected, ledger_root=None)
            if (result["releaseAllowed"] is not False
                    or result["isolationChecks22Verified"] is not False):
                raise ImportBlocked("EVIDENCE_SCOPE_INVALID")
            # Never overwrite an earlier import; partially imported receipt sets
            # require manual reconciliation rather than retry/automatic rotation.
            for _, name in SOURCE:
                try:
                    os.stat(name, dir_fd=dst, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise ImportBlocked("EVIDENCE_ALREADY_IMPORTED")
            for (src_name, target), raw in zip(SOURCE, evidence):
                _write_new(dst, target, raw.encode("utf-8"))
            os.fsync(dst)
            return {"status": "SIGNED_STAGING_EVIDENCE_IMPORTED",
                    "providerSessionObserved": True,
                    "cleanupReceiptSignatureValid": True,
                    "previewExecutionVerified": False,
                    "isolationChecks22Verified": False,
                    "releaseAllowed": False}
        finally:
            os.close(src)
    finally:
        os.close(dst)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Signed Staging proof handoff, no execution")
    parser.add_argument("--import-once", action="store_true", required=True)
    parser.parse_args(argv)
    try:
        print(json.dumps(import_once(), sort_keys=True))
        return 0
    except Exception:
        # Do not disclose filesystem state, credentials, evidence or keys.
        print("SIGNED_STAGING_EVIDENCE_IMPORT_REFUSED")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
