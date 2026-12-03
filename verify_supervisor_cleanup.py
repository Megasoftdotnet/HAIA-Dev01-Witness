"""Independent public-only verifier for signed Supervisor *cleanup* evidence.

No Railway OAuth deploymentLogs permission required. The receipt must be
generated on a distinct protected Supervisor host AFTER independent provider
Sandbox.list/connect verification and durable journal commit. This verifier
NEVER claims 22 security checks, VM guest provenance, successful tests or release.
A matching public key MUST come from an independently approved trust store,
never from the untrusted receipt or a Worker-provided parameter.
"""
from __future__ import annotations
import json
import re
import hashlib
import os
import stat
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROJECT = "2ae0b71a-3c47-4658-a744-94744b8689bb"
ENVIRONMENT = "d87c9cf0-6ae2-4176-909f-c7cf95c09c64"
DOMAIN = b"HAIA-DEV01-SUPERVISOR-CLEANUP-ATTESTATION-V1\x00"
FIELDS = frozenset(("schema projectId environmentId approvalId ownerSha256 "
    "jobId attemptId fixtureSha256 sandboxId deadlineAtMs observedAtMs "
    "cleanupStatus providerAbsenceVerified diagnostics22Attested "
    "releaseAllowed signature").split())
HEX32 = re.compile(r"[a-f0-9]{32}\Z")
HEX64 = re.compile(r"[a-f0-9]{64}\Z")
HEX128 = re.compile(r"[a-f0-9]{128}\Z")
SANDBOX_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")


class CleanupReceiptRejected(ValueError):
    pass


def no_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise CleanupReceiptRejected("DUPLICATE_CLEANUP_RECEIPT_FIELD")
        out[k] = v
    return out


def verify(raw, public_key_hex, expected):
    """Check exact trusted binding; success is CLEANUP-ONLY, not execution proof.

    expected is a separately trusted lease/Owner job binding:
    approvalId, ownerSha256, jobId, attemptId, fixtureSha256,
    sandboxId, deadlineAtMs. Any field from the receipt must NOT be used
    to populate the expected mapping or public key.
    """
    if type(raw) is not str or not 0 < len(raw.encode("utf-8")) <= 4096:
        raise CleanupReceiptRejected("CLEANUP_RECEIPT_INVALID")
    if type(public_key_hex) is not str or not HEX64.fullmatch(public_key_hex):
        raise CleanupReceiptRejected("TRUSTED_SUPERVISOR_PUBLIC_KEY_REQUIRED")
    if type(expected) is not dict or set(expected) != {
        "approvalId", "ownerSha256", "jobId", "attemptId", "fixtureSha256",
        "sandboxId", "deadlineAtMs",
    }:
        raise CleanupReceiptRejected("TRUSTED_CLEANUP_BINDING_REQUIRED")
    try:
        row = json.loads(raw, object_pairs_hook=no_duplicate_keys)
    except (ValueError, UnicodeError, TypeError) as exc:
        raise CleanupReceiptRejected("CLEANUP_RECEIPT_INVALID") from None
    if type(row) is not dict or set(row) != FIELDS or row.get("schema") != \
            "haia.dev01.supervisor-cleanup-attestation.v1":
        raise CleanupReceiptRejected("CLEANUP_RECEIPT_SCHEMA_INVALID")
    if row.get("projectId") != PROJECT or row.get("environmentId") != ENVIRONMENT:
        raise CleanupReceiptRejected("CLEANUP_RECEIPT_STAGING_SCOPE_INVALID")
    for field in ("approvalId","jobId","attemptId"):
        if type(row.get(field)) is not str or not HEX32.fullmatch(row[field]):
            raise CleanupReceiptRejected("CLEANUP_RECEIPT_BINDING_INVALID")
    for field in ("ownerSha256","fixtureSha256"):
        if type(row.get(field)) is not str or not HEX64.fullmatch(row[field]):
            raise CleanupReceiptRejected("CLEANUP_RECEIPT_BINDING_INVALID")
    if (type(row.get("sandboxId")) is not str or not SANDBOX_ID.fullmatch(row["sandboxId"])
        or type(row.get("deadlineAtMs")) is not int
        or type(row.get("observedAtMs")) is not int
        or row["observedAtMs"] > row["deadlineAtMs"]
        or row["observedAtMs"] < row["deadlineAtMs"] - 300000
        or row.get("cleanupStatus") != "CLEANUP_VERIFIED"
        or row.get("providerAbsenceVerified") is not True
        or row.get("diagnostics22Attested") is not False
        or row.get("releaseAllowed") is not False
        or type(row.get("signature")) is not str
        or not HEX128.fullmatch(row["signature"])):
        raise CleanupReceiptRejected("CLEANUP_RECEIPT_CLAIM_INVALID")
    if any(type(row[k]) is not type(expected[k]) or row[k] != expected[k]
           for k in expected):
        raise CleanupReceiptRejected("CLEANUP_RECEIPT_BINDING_INVALID")
    payload = DOMAIN + json.dumps(
        {k: row[k] for k in FIELDS - {"signature"}},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(row["signature"]), payload)
    except (InvalidSignature, ValueError):
        raise CleanupReceiptRejected("CLEANUP_RECEIPT_SIGNATURE_INVALID") from None
    return {
        "schema": "haia.dev01.cleanup-verifier-result.v1",
        "supervisorProviderCleanupSignatureValid": True,
        "cleanupVerified": True,
        "sandboxId": row["sandboxId"],
        "executionVerified": False,
        "isolationChecks22Verified": False,
        "releaseAllowed": False,
    }


def verify_and_claim_once(raw, public_key_hex, expected, protected_root):
    """Durably consume one verified cleanup receipt under an independent UID.

    The parent directory is a preprovisioned persistent protected mount owned by
    this Witness. Never run this on ephemeral CI or an untrusted Worker mount.
    """
    verified = verify(raw, public_key_hex, expected)
    if not isinstance(protected_root, Path) or not protected_root.is_absolute():
        raise CleanupReceiptRejected("DURABLE_WITNESS_ROOT_REQUIRED")
    try:
        mode = os.lstat(protected_root)
        if (not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.geteuid()
            or mode.st_mode & 0o077):
            raise CleanupReceiptRejected("WITNESS_RECEIPT_LEDGER_UNSAFE")
    except OSError:
        raise CleanupReceiptRejected("WITNESS_RECEIPT_LEDGER_UNAVAILABLE") from None
    name = "supervisor-cleanup-used-" + expected["approvalId"] + "-" + expected["sandboxId"]
    path = protected_root / name
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except FileExistsError:
        raise CleanupReceiptRejected("SUPERVISOR_CLEANUP_RECEIPT_REPLAY") from None
    except OSError:
        raise CleanupReceiptRejected("WITNESS_RECEIPT_LEDGER_UNAVAILABLE") from None
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(hashlib.sha256(raw.encode("utf-8")).hexdigest().encode("ascii") + b"\n")
            out.flush()
            os.fsync(out.fileno())
        handle = os.open(protected_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try: os.fsync(handle)
        finally: os.close(handle)
    except OSError:
        # Do not remove a possibly consumed marker following an uncertain error.
        raise CleanupReceiptRejected("WITNESS_RECEIPT_LEDGER_UNAVAILABLE") from None
    return verified
