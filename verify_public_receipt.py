"""Validate a fixed public run receipt in a DIFFERENT Github-hosted job.

This verifies exact public manifest values, scope, run binding and no release.
Sigstore attests provenance of the checked bytes; it cannot prove that a
compromised Docker host or malicious producer honestly measured isolation.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
from witness import SOURCE,CANDIDATE,CHECKS

KEYS=frozenset(("schema","githubRunId","checks","source_sha256","candidate_sha256",
               "beforeExit","afterExit","recheckExit","realDockerRun",
               "independentWitnessSigned","realCustomerZip","releaseAllowed",
               "githubCommitSha","repository","runner"))
REPOSITORY="Megasoftdotnet/HAIA-Dev01-Witness"
class EvidenceRejected(ValueError):pass
def validate(data,repo,run_id,commit):
 if (type(data) is not dict or set(data)!=KEYS or
     data["schema"]!="haia.dev01.public-synthetic-observations.v1" or
     data["githubRunId"]!=run_id or data["githubCommitSha"]!=commit or
     data["repository"]!=REPOSITORY or repo!=REPOSITORY or
     data["runner"]!="github-hosted" or data["source_sha256"]!=SOURCE or
     data["candidate_sha256"]!=CANDIDATE or
     type(data["beforeExit"]) is not int or data["beforeExit"]!=3 or
     type(data["afterExit"]) is not int or data["afterExit"]!=0 or
     type(data["recheckExit"]) is not int or data["recheckExit"]!=0 or
     data["realDockerRun"] is not True or
     data["independentWitnessSigned"] is not False or
     data["realCustomerZip"] is not False or data["releaseAllowed"] is not False):
     raise EvidenceRejected("FIXED_PUBLIC_RECEIPT_INVALID")
 checks=data["checks"]
 if type(checks) is not dict or set(checks)!=set(CHECKS) or len(checks)!=22:
     raise EvidenceRejected("ISOLATION_CHECKS_INCOMPLETE")
 for row in checks.values():
     if type(row) is not dict or row!={"status":"PASS"}:
         raise EvidenceRejected("ISOLATION_CHECK_NOT_PASS")
 return True

def main():
 if (os.getenv("GITHUB_EVENT_NAME")!="push" or
     os.getenv("GITHUB_REF")!="refs/heads/main" or
     os.getenv("RUNNER_ENVIRONMENT")!="github-hosted" or
     os.getenv("GITHUB_REPOSITORY")!=REPOSITORY):
     raise EvidenceRejected("TRUSTED_MAIN_ONLY")
 text=os.environ.get("RECEIPT_B64","")
 if len(text)>8192:raise EvidenceRejected("RECEIPT_TOO_LARGE")
 try:
     raw=base64.b64decode(text,validate=True)
     if len(raw)>6144:raise EvidenceRejected("RECEIPT_TOO_LARGE")
     data=json.loads(raw)
 except (ValueError,UnicodeError):
     raise EvidenceRejected("RECEIPT_INVALID") from None
 validate(data,os.environ["GITHUB_REPOSITORY"],os.environ["GITHUB_RUN_ID"],
          os.environ["GITHUB_SHA"])
 # Serialize precisely the material provided by the separate runner.
 path=Path("public-receipt.json")
 path.write_bytes(raw)
 print("HAIA_PUBLIC_WITNESS_SEPARATE_JOB_VERIFIED=22")
 print("HAIA_PUBLIC_WITNESS_RECEIPT_SHA256="+hashlib.sha256(raw.strip()).hexdigest())
 print("HAIA_PUBLIC_WITNESS_RELEASE_ALLOWED=false")
if __name__=="__main__":
 try:main()
 except (EvidenceRejected,KeyError) as e:
     print("HAIA_PUBLIC_WITNESS_NOT_ATTESTED "+str(e),file=sys.stderr)
     sys.exit(2)
