"""Read-only readiness of a HOME LAB Witness. No Railway credentials required.

Checks the ACTUAL running host and mounted encrypted-vault mapping; not an
ephemeral CI mock. It never prints file contents, keys, tokens, usernames,
addresses, or guest data. A VMware guest is functional testing ONLY, never a
cryptographically independent execution attestor.
"""
from __future__ import annotations

import os
import socket
import ssl
import stat
from pathlib import Path

import private_witness_once as broker

ROOT = Path("/var/lib/haia-private-witness")
INBOX = Path("/var/lib/haia-private-witness-inbox")
MAPPER = Path("/dev/mapper/haia-witness-vault")
BINDING = ("binding-public-hex", "supervisor-evidence-public-hex",
           "approved-expected-evidence.json")
RECEIPTS = ("approved-cross-scope-binding.json",
            "approved-staging-session.json", "approved-staging-cleanup.json")


def protected_directory(path):
    try:
        st = path.lstat()
        return (stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                and stat.S_IMODE(st.st_mode) == 0o700)
    except OSError:
        return False


def protected_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            return (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
                    and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600
                    and 0 < st.st_size <= 8192)
        finally:
            os.close(fd)
    except OSError:
        return False


def encrypted_mapping_is_mounted():
    # Compare kernel device numbers, not a caller-supplied path or ls output.
    # A dm mapper isn't cryptographic proof of LUKS itself; that must also be
    # verified separately by the host owner via cryptsetup isLuks.
    try:
        if ROOT.is_symlink() or not os.path.ismount(ROOT):
            return False
        src = MAPPER.stat()
        if not stat.S_ISBLK(src.st_mode) or ROOT.stat().st_dev != src.st_rdev:
            return False
        with open("/proc/self/mountinfo", encoding="utf8") as stream:
            entries = stream.read().splitlines()
        # No need to reveal mount details or host device identifiers.
        mount = [s for s in entries if s.split(" - ")[0].split(" ")[4] == str(ROOT)]
        if len(mount) != 1:
            return False
        opts = set(mount[0].split(" - ")[0].split(" ")[5].split(","))
        return {"nodev", "nosuid", "noexec"}.issubset(opts)
    except (OSError, IndexError, ValueError):
        return False


def railway_tls_reachable():
    # This proves only outgoing TLS networking, not OAuth, project permissions
    # or any ability to read Staging Supervisor's private volume.
    try:
        with socket.create_connection(("backboard.railway.com", 443), timeout=6) as sock:
            with ssl.create_default_context().wrap_socket(
                sock, server_hostname="backboard.railway.com"
            ) as tls:
                return tls.version() is not None
    except (OSError, ssl.SSLError, TimeoutError):
        return False


def status():
    try:
        broker.checked_root()
        host_ok = True
    except Exception:
        host_ok = False
    vault_ok = protected_directory(ROOT) and encrypted_mapping_is_mounted()
    inbox_ok = protected_directory(INBOX)
    roots_ok = vault_ok and all(protected_file(ROOT / name) for name in BINDING)
    records_ok = vault_ok and all(protected_file(ROOT / name) for name in RECEIPTS)
    # Fail closed: do NOT infer genuine Supervisor identity from a file
    # merely because it is present or has a valid Ed25519 format.
    return {
        "HOST_GATE": "PASS_LOCAL_ONLY" if host_ok else "DENIED",
        "ENCRYPTED_VAULT_MAPPING": "PRESENT" if vault_ok else "NOT_VERIFIED",
        "PRIVATE_INBOX": "PROTECTED" if inbox_ok else "NOT_VERIFIED",
        "OWNER_APPROVED_PUBLIC_TRUST_ROOTS": "FILES_PRESENT_NOT_AUTHENTICATED"
            if roots_ok else "MISSING",
        "SIGNED_PROVIDER_EVIDENCE": "FILES_PRESENT_UNVERIFIED"
            if records_ok else "NOT_RECEIVED",
        "RAILWAY_OUTBOUND_TLS": "REACHABLE" if railway_tls_reachable() else "OFFLINE",
        "VMWARE_HOME_WITNESS": "TEST_ONLY_NOT_INDEPENDENT_ATTESTATION",
        "SUPERVISOR_PROVIDER_DELETION": "NOT_PROVEN_BY_THIS_CHECK",
        "REAL_22_CHECKS": "NOT_PROVEN_BY_THIS_CHECK",
        "SANDBOX_PAID_EXECUTION_READY": False,
        "releaseAllowed": False,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(status(), sort_keys=True, indent=2))
