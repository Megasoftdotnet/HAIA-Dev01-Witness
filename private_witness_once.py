"""Trusted persistent-host Railway OAuth broker -> independent PUBLIC fixture Witness.

This file NEVER runs customer ZIPs, is NEVER invoked from GitHub Actions or
Railway, and cannot authorize release or spending. It operates only on a
separately administered witness host with a private 0700 credential directory.
Secrets are read from disk, never command-line args, logs or repository files.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import signal
import stat
import time

import oauth_refresh_store
import verify_railway_viewer
import witness

ROOT = Path("/var/lib/haia-private-witness")
PROJECT = "792b404f-2b20-4fce-86b4-033dc1a60bf3"
ENVIRONMENT = "cbec7be6-4f9e-4f4d-89ea-9a19883be7b8"
OPERATOR = "d031860b-3210-400b-bafa-4e985151d091"
HEX64 = re.compile(r"[a-f0-9]{64}\Z")
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")


class WitnessBlocked(ValueError):
    pass


def protected_bytes(path, *, maximum=8192):
    """O_NOFOLLOW+fstat: reject symlink replacement between check and open."""
    if not isinstance(path, Path) or path.parent != ROOT or path.name not in {
        "oauth-client-id", "oauth-client-secret", "oauth-client-kind", "signer-seed-hex",
        "signer-public-hex", "grant-public-hex", "approved-grant.json",
        "approved-deployment-id",
        "binding-public-hex", "supervisor-evidence-public-hex",
        "approved-cross-scope-binding.json", "approved-staging-session.json",
        "approved-staging-cleanup.json", "approved-expected-evidence.json"
    }:
        raise WitnessBlocked("WITNESS_CONFIG_PATH_REJECTED")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or st.st_nlink != 1 or st.st_mode & 0o077 or st.st_size > maximum):
                raise WitnessBlocked("WITNESS_SECRET_PERMISSIONS_INVALID")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                value = stream.read(maximum + 1)
            if not value or len(value) > maximum:
                raise WitnessBlocked("WITNESS_CONFIG_INVALID")
            return value
        finally:
            os.close(fd)
    except OSError:
        raise WitnessBlocked("WITNESS_CONFIG_NOT_PROVISIONED") from None


def checked_root():
    if os.geteuid() == 0 or any(os.environ.get(name) for name in (
        "GITHUB_ACTIONS", "CI", "RAILWAY_PROJECT_ID", "RAILWAY_SERVICE_ID",
        "GITHUB_WORKSPACE", "WSL_INTEROP"
    )):
        raise WitnessBlocked("PRIVATE_WITNESS_HOST_REQUIRED")
    # Signing cannot share the untrusted-code Worker host, container or WSL.
    if (Path("/opt/haia-worker").exists()
            or Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()
            or any(os.environ.get(name) for name in (
                "WSL_DISTRO_NAME", "HAIA_DEV01_PYTHON_WORKER_SECRET",
                "HAIA_DEV01_PINNED_PYTHON_IMAGE"))):
        raise WitnessBlocked("WITNESS_AND_WORKER_MUST_BE_SEPARATE")
    try:
        st = ROOT.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
                or st.st_mode & 0o077):
            raise WitnessBlocked("PRIVATE_WITNESS_STORE_UNSAFE")
    except OSError:
        raise WitnessBlocked("PRIVATE_WITNESS_STORE_UNAVAILABLE") from None


def _utf8_file(name):
    try:
        return protected_bytes(ROOT / name).decode("utf-8").strip()
    except UnicodeError:
        raise WitnessBlocked("WITNESS_CONFIG_INVALID") from None


def oauth_config():
    client_id = _utf8_file("oauth-client-id")
    try:
        (ROOT / "oauth-client-kind").lstat()
    except FileNotFoundError:
        # Existing confidential-client stores retain their original contract.
        return client_id, _utf8_file("oauth-client-secret")
    except OSError:
        raise WitnessBlocked("OAUTH_CLIENT_KIND_INVALID") from None
    if _utf8_file("oauth-client-kind") != "native":
        raise WitnessBlocked("OAUTH_CLIENT_KIND_INVALID")
    try:
        (ROOT / "oauth-client-secret").lstat()
    except FileNotFoundError:
        return client_id, None
    raise WitnessBlocked("AMBIGUOUS_OAUTH_CLIENT_CONFIG")


def reject_reused_grant(grant_id):
    """Read-only guard before OAuth; atomic O_EXCL claim remains authoritative."""
    if type(grant_id) is not str or not re.fullmatch(r"[a-f0-9]{32}", grant_id):
        raise WitnessBlocked("PRIVATE_GRANT_ID_INVALID")
    try:
        (ROOT / ("consumed-grant-" + grant_id)).lstat()
    except FileNotFoundError:
        return
    except OSError:
        raise WitnessBlocked("PRIVATE_WITNESS_LEDGER_UNAVAILABLE") from None
    raise WitnessBlocked("PRIVATE_WITNESS_GRANT_ALREADY_USED")


def claim_exact_once(grant_id):
    # Durable, crash-safe consume-before-network. Unknown delivery is NOT a retry.
    if type(grant_id) is not str or not re.fullmatch(r"[a-f0-9]{32}",grant_id):
        raise WitnessBlocked("PRIVATE_GRANT_ID_INVALID")
    path=ROOT / ("consumed-grant-" + grant_id)
    try:
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    except FileExistsError:
        raise WitnessBlocked("PRIVATE_WITNESS_GRANT_ALREADY_USED") from None
    except OSError:
        raise WitnessBlocked("PRIVATE_WITNESS_LEDGER_UNAVAILABLE") from None
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(b"ONE_SHOT_CONSUMED\\n")
            out.flush()
            os.fsync(out.fileno())
        dfd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    except OSError:
        # Do not erase an uncertain consume marker; refusal remains permanent.
        raise WitnessBlocked("PRIVATE_WITNESS_LEDGER_UNAVAILABLE") from None


def execute(*, acquire=oauth_refresh_store.access_token,
            scope=verify_railway_viewer.run, identity=verify_railway_viewer.verify_oauth_identity,
            processor=witness.process, grant_verifier=witness.verify_grant):
    checked_root()
    client_id, client_secret = oauth_config()
    signer_seed, signer_public = _utf8_file("signer-seed-hex"), _utf8_file("signer-public-hex")
    grant_public, deployment = _utf8_file("grant-public-hex"), _utf8_file("approved-deployment-id")
    if (any(not HEX64.fullmatch(s) for s in (signer_seed, signer_public, grant_public))
            or signer_seed == grant_public or signer_public == grant_public
            or not UUID.fullmatch(deployment)):
        raise WitnessBlocked("WITNESS_SIGNER_OR_DEPLOYMENT_INVALID")
    try:
        grant = json.loads(protected_bytes(ROOT / "approved-grant.json"),
                           object_pairs_hook=witness.unique)
    except (ValueError, UnicodeError):
        raise WitnessBlocked("SIGNED_GRANT_INVALID") from None
    if (type(grant) is not dict or grant.get("project_id") != PROJECT
            or grant.get("environment_id") != ENVIRONMENT):
        raise WitnessBlocked("SIGNED_GRANT_SCOPE_INVALID")
    # Authenticate the exact PUBLIC synthetic grant BEFORE irreversible
    # consumed-grant journaling or any OAuth/network access.
    try:
        grant_verifier(grant, bytes.fromhex(grant_public), PROJECT,
                       ENVIRONMENT, int(time.time()))
    except (TypeError, ValueError):
        raise WitnessBlocked("SIGNED_GRANT_INVALID") from None
    # Avoid burning the one-shot grant when OAuth lacks Viewer scope or
    # deployment logs are forbidden. Replays still fail BEFORE credential use.
    reject_reused_grant(grant.get("grant_id"))
    token = acquire(str(ROOT / "viewer-token.json"), client_id, client_secret)
    # Scope check must be from the current rotated credential, NOT a saved label.
    identity(token)
    outcome = scope(token, PROJECT, ENVIRONMENT, OPERATOR,
                    deployment=deployment, access_only=True)
    if outcome != "ACCESS_ONLY_LOGS_READABLE_NO_EXECUTION_ATTESTATION":
        raise WitnessBlocked("READ_ONLY_EVIDENCE_UNAVAILABLE")
    # The durable O_EXCL ledger starts immediately before any signing/delivery.
    # Two concurrent requests cannot both pass this final atomic claim.
    claim_exact_once(grant.get("grant_id"))
    # Only the independently reviewed witness implementation may sign, and
    # ONLY after verifying the exact sandbox lifecycle and pinned logs.
    if processor(grant, deployment, signer_seed, signer_public, grant_public,
                 token, PROJECT, ENVIRONMENT, OPERATOR) is not True:
        raise WitnessBlocked("PRIVATE_WITNESS_NOT_CONFIRMED")
    return {"schema": "haia.dev01.private-witness-once.v1",
            "signed_result_delivered": True, "release_allowed": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Trusted-host Witness, no customer ZIP execution")
    parser.add_argument("--run-once", action="store_true", required=True)
    parser.parse_args(argv)
    try:
        result = execute()
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception:
        # Never log token, identity, grant content, HTTP body, private key or paths.
        print("PRIVATE_WITNESS_NOT_CONFIRMED")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
