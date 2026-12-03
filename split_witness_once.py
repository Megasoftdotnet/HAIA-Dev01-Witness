"""Private read-only split-scope Witness proof, NO successful-job signing.

A dedicated protected non-root host checks:
  1. Real Viewer OAuth identity and exact Preview DEPLOYMENT METADATA only.
  2. Independently signed 24-hex Preview / 32-hex Staging job mapping.
  3. Supervisor's provider-replayed Sandbox session observation.
  4. Supervisor's provider-verified signed deletion receipt.
  5. Protected fsynced one-use ledger.
A denial keeps all release permissions false. No Railway deploymentLogs
permission, private HAIA source, paid Sandbox create or deploy command is used.
"""
from __future__ import annotations
import argparse
import json
import re
import sys
import private_witness_once as broker
import oauth_refresh_store
import verify_railway_viewer
import verify_split_scope_evidence as split

PREVIEW_OPERATOR="d031860b-3210-400b-bafa-4e985151d091"
HEX64=re.compile(r"[a-f0-9]{64}\Z")


class SplitWitnessBlocked(ValueError): pass


def _protected(name):
    return broker.protected_bytes(broker.ROOT/name).decode("utf-8").strip()


def execute(*,acquire=oauth_refresh_store.access_token,
            identity=verify_railway_viewer.verify_oauth_identity,
            transport=None):
    broker.checked_root()
    client_id=_protected("oauth-client-id")
    client_secret=_protected("oauth-client-secret")
    authority_pub=_protected("binding-public-hex")
    supervisor_pub=_protected("supervisor-evidence-public-hex")
    if (not HEX64.fullmatch(authority_pub)
        or not HEX64.fullmatch(supervisor_pub)
        or authority_pub==supervisor_pub):
        raise SplitWitnessBlocked("SPLIT_WITNESS_TRUST_ROOT_INVALID")
    bridge=_protected("approved-cross-scope-binding.json")
    session=_protected("approved-staging-session.json")
    cleanup=_protected("approved-staging-cleanup.json")
    try:
        expected=json.loads(_protected("approved-expected-evidence.json"),
                            object_pairs_hook=split.unique)
        # No OAuth refresh for forged/ambiguous evidence; do not consume ledger.
        split.verify_join(bridge,session,cleanup,binding_public=authority_pub,
                          supervisor_public=supervisor_pub,expected=expected)
    except (ValueError,TypeError,UnicodeError,KeyError):
        raise SplitWitnessBlocked("SPLIT_WITNESS_EVIDENCE_INVALID") from None
    token=acquire(str(broker.ROOT/"viewer-token.json"),client_id,client_secret)
    # Credential and data are verified only from the signed, restricted sources;
    # a denial of Preview deployment metadata never consumes a grant.
    receipt=split.verify_join_with_preview_metadata(
        bridge,session,cleanup,token=token,operator_id=PREVIEW_OPERATOR,
        binding_public=authority_pub,supervisor_public=supervisor_pub,
        expected=expected,ledger_root=broker.ROOT,
        viewer_transport=transport,identity_check=identity)
    if receipt.get("releaseAllowed") is not False or (
        receipt.get("isolationChecks22Verified") is not False):
        raise SplitWitnessBlocked("SPLIT_WITNESS_RESULT_INVALID")
    return dict(schema="haia.dev01.private-split-witness.v1",
        previewDeploymentMetadataVerified=True,
        independentStagingSessionObserved=True,
        independentStagingCleanupVerified=True,
        verifiedRuntimeIsolation=False,releaseAllowed=False)



def execute_signed_cleanup_only():
    """Independently verify Staging session and deletion with NO Railway OAuth.

    This intentionally does NOT verify Preview deployment metadata, guest
    execution origin, host-level 22 isolation checks or readiness for release.
    It is useful if deploymentLogs is FORBIDDEN or Viewer credentials are not
    provisioned. Signed receipts MUST first be imported by the protected
    offline handoff; there is no network fetch from untrusted Operator.
    """
    broker.checked_root()
    authority_pub=_protected("binding-public-hex")
    supervisor_pub=_protected("supervisor-evidence-public-hex")
    if (not HEX64.fullmatch(authority_pub)
        or not HEX64.fullmatch(supervisor_pub)
        or authority_pub==supervisor_pub):
        raise SplitWitnessBlocked("SPLIT_WITNESS_TRUST_ROOT_INVALID")
    bridge=_protected("approved-cross-scope-binding.json")
    session=_protected("approved-staging-session.json")
    cleanup=_protected("approved-staging-cleanup.json")
    try:
        expected_raw=_protected("approved-expected-evidence.json")
        expected=json.loads(expected_raw,object_pairs_hook=split.unique)
        if expected_raw.encode("utf-8")!=split.canonical(expected):
            raise ValueError("OWNER_RECORD_NONCANONICAL")
        proof=split.verify_join(bridge,session,cleanup,
            binding_public=authority_pub,supervisor_public=supervisor_pub,
            expected=expected,ledger_root=broker.ROOT)
    except (ValueError,TypeError,UnicodeError,KeyError):
        raise SplitWitnessBlocked("SPLIT_WITNESS_SIGNED_PROOF_INVALID") from None
    if (proof.get("stagingCleanupVerified") is not True
        or proof.get("stagingSessionObserved") is not True
        or proof.get("releaseAllowed") is not False
        or proof.get("isolationChecks22Verified") is not False):
        raise SplitWitnessBlocked("SPLIT_WITNESS_SIGNED_PROOF_INVALID")
    return dict(schema="haia.dev01.signed-staging-cleanup-only.v1",
        signedStagingSessionVerified=True,
        signedStagingCleanupVerified=True,
        previewDeploymentMetadataVerified=False,
        previewExecutionVerified=False,
        isolationChecks22Verified=False,releaseAllowed=False)

def main(argv=None):
    parser=argparse.ArgumentParser(description="Private cleanup/session proof only")
    options=parser.add_mutually_exclusive_group(required=True)
    options.add_argument("--verify-split-only",action="store_true")
    options.add_argument("--verify-signed-only",action="store_true")
    args=parser.parse_args(argv)
    try:
        out=execute_signed_cleanup_only() if args.verify_signed_only else execute()
        print(json.dumps(out,sort_keys=True))
        return 0
    except Exception:
        # Never reveal OAuth bearer, refresh token, grant, key, or file contents.
        print("SPLIT_WITNESS_NOT_CONFIRMED")
        return 2


if __name__=="__main__":
    sys.exit(main())
