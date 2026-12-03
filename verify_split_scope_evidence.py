"""Fail-closed Preview→Staging evidence join WITHOUT Railway deploymentLogs.

The verifier trusts only (1) an independently approved signed cross-scope
binding, (2) a separately signed Staging provider-session observation issued
by the independently administered Supervisor from a Railway SDK REATTACH,
(3) its independently signed provider cleanup proof. The three records must
match one trusted owner/job/attempt/deployment/fixture authorization.

This can verify a signed *observation* of a Railway Sandbox session after a
real run. It does NOT prove a full host-level 22/22 isolation attestation, and
it cannot turn an Operator/guest self-report into vendor-signed evidence.
Nothing in this module authorizes paid execution, release or deployment.
"""
from __future__ import annotations
import json
import re
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import verify_supervisor_cleanup as cleanup
import verify_railway_viewer as viewer

PREVIEW_PROJECT="792b404f-2b20-4fce-86b4-033dc1a60bf3"
PREVIEW_ENV="cbec7be6-4f9e-4f4d-89ea-9a19883be7b8"
STAGING_PROJECT=cleanup.PROJECT
STAGING_ENV=cleanup.ENVIRONMENT
BRIDGE_DOMAIN=b"HAIA-DEV01-CROSS-SCOPE-JOB-BINDING-V1\x00"
SESSION_DOMAIN=b"HAIA-DEV01-STAGING-SESSION-OBSERVATION-V1\x00"
BRIDGE_SCHEMA="haia.dev01.cross-scope-job-binding.v1"
SESSION_SCHEMA="haia.dev01.staging-session-observation.v1"
HEX24=re.compile(r"[a-f0-9]{24}\Z")
HEX32=re.compile(r"[a-f0-9]{32}\Z")
HEX64=re.compile(r"[a-f0-9]{64}\Z")
HEX128=re.compile(r"[a-f0-9]{128}\Z")
UUID=re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
ID=re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
BRIDGE_KEYS=frozenset(("schema previewProjectId previewEnvironmentId previewDeploymentId "
    "stagingProjectId stagingEnvironmentId approvalId ownerSha256 previewJobId "
    "supervisorJobId attemptId sourceSha256 candidateSha256 fixtureSha256 "
    "issuedAtMs deadlineAtMs expiresAtMs releaseAllowed signature").split())
SESSION_KEYS=frozenset(("schema projectId environmentId approvalId ownerSha256 "
    "previewJobId supervisorJobId attemptId fixtureSha256 sandboxId sessionName "
    "commandSha256 stdoutSha256 stderrSha256 exitCode observedAtMs "
    "providerReadVia sessionOutputTruncated checks22Attested releaseAllowed "
    "signature").split())


class SplitEvidenceDenied(ValueError): pass


def canonical(r):
    return json.dumps(r,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def unique(pairs):
    d={}
    for k,v in pairs:
        if k in d:raise SplitEvidenceDenied("DUPLICATE_EVIDENCE_FIELD")
        d[k]=v
    return d


def parsed(raw,keys):
    try:
        if type(raw) is not str or not 0<len(raw.encode("utf-8"))<=8192:
            raise SplitEvidenceDenied("EVIDENCE_SIZE_INVALID")
        obj=json.loads(raw,object_pairs_hook=unique)
        if type(obj) is not dict or set(obj)!=keys or raw.encode("utf-8")!=canonical(obj):
            raise SplitEvidenceDenied("EVIDENCE_CANONICAL_FIELDS_INVALID")
        return obj
    except (ValueError,TypeError,UnicodeError,OverflowError):
        raise SplitEvidenceDenied("EVIDENCE_FORMAT_INVALID") from None


def signed(row,domain,public_hex):
    if type(public_hex) is not str or not HEX64.fullmatch(public_hex) or (
        type(row.get("signature")) is not str or not HEX128.fullmatch(row["signature"])):
        raise SplitEvidenceDenied("EVIDENCE_TRUST_ANCHOR_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            bytes.fromhex(row["signature"]),
            domain+canonical({k:v for k,v in row.items() if k!="signature"}))
    except (InvalidSignature,ValueError,TypeError):
        raise SplitEvidenceDenied("EVIDENCE_SIGNATURE_INVALID") from None


def verify_join(binding_json,session_json,cleanup_json,*,binding_public,
                supervisor_public,expected,ledger_root=None):
    """Expected comes from a separately verified Owner authorization ledger.

    Never populate expected or public keys from the untrusted three receipts.
    With ledger_root=None no claim is consumed (read-only validation).
    """
    required=frozenset(("approvalId ownerSha256 previewJobId supervisorJobId "
          "attemptId sourceSha256 candidateSha256 fixtureSha256 "
          "previewDeploymentId deadlineAtMs commandSha256").split())
    if type(expected) is not dict or set(expected)!=required:
        raise SplitEvidenceDenied("TRUSTED_OWNER_BINDING_REQUIRED")
    if type(binding_public) is not str or type(supervisor_public) is not str or (
        binding_public==supervisor_public):
        raise SplitEvidenceDenied("EVIDENCE_SIGNER_NOT_INDEPENDENT")
    b=parsed(binding_json,BRIDGE_KEYS)
    if (b["schema"]!=BRIDGE_SCHEMA or b["previewProjectId"]!=PREVIEW_PROJECT
        or b["previewEnvironmentId"]!=PREVIEW_ENV
        or b["stagingProjectId"]!=STAGING_PROJECT
        or b["stagingEnvironmentId"]!=STAGING_ENV
        or type(b["previewDeploymentId"]) is not str
        or not UUID.fullmatch(b["previewDeploymentId"])
        or type(b["previewJobId"]) is not str or not HEX24.fullmatch(b["previewJobId"])
        or not all(type(b[k]) is str and HEX32.fullmatch(b[k])
                   for k in ("supervisorJobId","attemptId","approvalId"))
        or not all(type(b[k]) is str and HEX64.fullmatch(b[k])
                   for k in ("ownerSha256","sourceSha256","candidateSha256","fixtureSha256"))
        or b["sourceSha256"]==b["candidateSha256"]
        or any(type(b[k]) is not int for k in ("issuedAtMs","deadlineAtMs","expiresAtMs"))
        or b["deadlineAtMs"]-b["issuedAtMs"]!=300000
        or not b["issuedAtMs"]<b["expiresAtMs"]<=b["deadlineAtMs"]
        or b["releaseAllowed"] is not False):
        raise SplitEvidenceDenied("CROSS_SCOPE_BINDING_INVALID")
    if any(type(b[k]) is not type(expected[k]) or b[k]!=expected[k]
           for k in expected if k!="commandSha256"):
        raise SplitEvidenceDenied("CROSS_SCOPE_BINDING_MISMATCH")
    signed(b,BRIDGE_DOMAIN,binding_public)
    s=parsed(session_json,SESSION_KEYS)
    if (s["schema"]!=SESSION_SCHEMA or s["projectId"]!=STAGING_PROJECT
        or s["environmentId"]!=STAGING_ENV
        or any(s[k]!=b[("supervisorJobId" if k=="supervisorJobId" else k)]
               for k in ("approvalId","ownerSha256","previewJobId",
                         "supervisorJobId","attemptId","fixtureSha256"))
        or type(s["sandboxId"]) is not str or not ID.fullmatch(s["sandboxId"])
        or type(s["sessionName"]) is not str
        or not ID.fullmatch(s["sessionName"])
        or type(s["commandSha256"]) is not str
        or s["commandSha256"]!=expected["commandSha256"]
        or not all(type(s[k]) is str and HEX64.fullmatch(s[k])
                   for k in ("stdoutSha256","stderrSha256"))
        or type(s["exitCode"]) is not int or not 0<=s["exitCode"]<=255
        or type(s["observedAtMs"]) is not int
        or not b["issuedAtMs"]<=s["observedAtMs"]<=b["deadlineAtMs"]
        or s["providerReadVia"]!="Sandbox.connect+sessions+reattach"
        or s["sessionOutputTruncated"] is not False
        or s["checks22Attested"] is not False or s["releaseAllowed"] is not False):
        raise SplitEvidenceDenied("SESSION_PROVIDER_OBSERVATION_INVALID")
    signed(s,SESSION_DOMAIN,supervisor_public)
    c=parsed(cleanup_json,cleanup.FIELDS)
    if not (type(c["observedAtMs"]) is int
            and s["observedAtMs"]<=c["observedAtMs"]<=b["deadlineAtMs"]):
        raise SplitEvidenceDenied("SPLIT_EVIDENCE_EVENT_ORDER_INVALID")
    expected_cleanup={key:cval for key,cval in (
        ("approvalId",b["approvalId"]),("ownerSha256",b["ownerSha256"]),
        ("jobId",b["supervisorJobId"]),("attemptId",b["attemptId"]),
        ("fixtureSha256",b["fixtureSha256"]),("sandboxId",s["sandboxId"]),
        ("deadlineAtMs",b["deadlineAtMs"]))}
    try:
        if ledger_root is None:cleanup.verify(cleanup_json,supervisor_public,expected_cleanup)
        else:cleanup.verify_and_claim_once(cleanup_json,supervisor_public,
                                              expected_cleanup,ledger_root)
    except cleanup.CleanupReceiptRejected:
        raise SplitEvidenceDenied("SIGNED_STAGING_CLEANUP_INVALID") from None
    return dict(schema="haia.dev01.split-scope-evidence.v1",
        bindingSignatureVerified=True,previewDeploymentPinned=True,
        stagingSessionObserved=True,stagingCleanupVerified=True,
        previewDeploymentLogsRead=False,previewExecutionVerified=False,
        isolationChecks22Verified=False,releaseAllowed=False)


def verify_join_with_preview_metadata(binding_json,session_json,cleanup_json,*,
                                      token,operator_id,binding_public,
                                      supervisor_public,expected,
                                      ledger_root=None,viewer_transport=None,
                                      identity_check=None):
    """Read Railway's exact Preview *deployment metadata*, then join Staging proofs.

    Works without deploymentLogs; existing OAuth project:viewer consent stays
    limited to ONE Preview project. A forged job receipt or bare status string
    cannot replace the separately approved signer roots and persistent ledger.
    """
    if type(expected) is not dict or "previewDeploymentId" not in expected:
        raise SplitEvidenceDenied("TRUSTED_PREVIEW_DEPLOYMENT_REQUIRED")
    try:
        if identity_check is None:viewer.verify_oauth_identity(token)
        else:identity_check(token)
        status=viewer.verify_pinned_preview_deployment(
            token,PREVIEW_PROJECT,PREVIEW_ENV,operator_id,
            expected["previewDeploymentId"],transport=viewer_transport)
        if status!="PREVIEW_DEPLOYMENT_METADATA_ONLY_NO_EXECUTION_ATTESTATION":
            raise ValueError("INVALID_VIEWER_STATUS")
    except (viewer.ProbeFailure,ValueError,TypeError):
        raise SplitEvidenceDenied("PREVIEW_DEPLOYMENT_METADATA_UNAVAILABLE") from None
    evidence=verify_join(binding_json,session_json,cleanup_json,
        binding_public=binding_public,supervisor_public=supervisor_public,
        expected=expected,ledger_root=ledger_root)
    return {**evidence,"previewDeploymentMetadataVerified":True,
            "previewDeploymentLogsRead":False,
            "previewExecutionVerified":False,"isolationChecks22Verified":False,
            "releaseAllowed":False}
