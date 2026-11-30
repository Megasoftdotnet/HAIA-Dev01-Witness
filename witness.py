"""HAIA Developer 01: standalone, public-fixture-only independent witness.

This is newly written code: it imports NO HAIA source. A separate manually
approved grant and Viewer-only Railway evidence are mandatory. No customer
ZIP, paid Worker activation, or private HAIA source is handled here.
"""
import hashlib
import http.client
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime
from io import BytesIO
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SOURCE = "70d0c9f0624569537606a649b0369318625cb94f2a074d67e977db572c267a31"
CANDIDATE = "bf5d1329c85697437a3ba36ba85c42cd9c859fbcd2f14b4fbbdbd76014199c69"
EVENT = "HAIA_APPROVED_SYNTHETIC_RUNTIME_EVIDENCE"
CHECKS = set(("docker_daemon isolated_vm guest_exit uid network_interfaces public_tcp "
              "private_dns private_tcp capabilities no_new_privileges seccomp root_readonly "
              "host_canary docker_socket secret_env memory cpu pids tmpfs privileged_policy "
              "wall_timeout cleanup").split())
GRANT_FIELDS = set(("schema grant_id budget_id project_id environment_id owner_sha256 "
                    "source_sha256 candidate_sha256 isolation_report_sha256 "
                    "isolation_checks_passed isolation_checks_total total_budget_cents "
                    "max_budget_cents max_seconds issued_at expires_at signature").split())
RECEIPT_FIELDS = set(("schema job_id attempt_id source_sha256 candidate_sha256 "
                      "isolation_verified cleanup_confirmed tests_unchanged reanalysis_passed "
                      "isolation_report_sha256 before_exit_code after_exit_code recheck_exit_code "
                      "before_cases after_cases recheck_cases approval_id owner_sha256 project_id "
                      "environment_id admission_isolation_report_sha256 issued_at signature").split())
HEX = re.compile("[a-f0-9]+\\Z")
UUID = re.compile("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\\Z")
BACKEND = "haia-pr250-account-preview-preview.up.railway.app"
RAILWAY = "backboard.railway.com"


def require(value, code):
    if not value:
        raise ValueError(code)


def ishex(value, length):
    return type(value) is str and len(value) == length and bool(HEX.fullmatch(value))


def unique(pairs):
    result = {}
    for key, val in pairs:
        require(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = val
    return result


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(value).hexdigest()


def reviewed_fixture():
    """Deterministic public calculator archive; never accepts external code."""
    before = b"def add(a, b)\n    return a + b\n\ndef subtract(a, b):\n    return a - b\n"
    after = before.replace(b"def add(a, b)\n", b"def add(a, b):\n")
    tests = (b"import unittest\nfrom src.calc import add, subtract\n"
             b"class CalcTests(unittest.TestCase):\n"
             b"    def test_add(self): self.assertEqual(add(2, 3), 5)\n"
             b"    def test_negative(self): self.assertEqual(add(-2, 3), 1)\n"
             b"    def test_subtract_regression(self): self.assertEqual(subtract(7, 4), 3)\n")

    def archive(source):
        data = BytesIO()
        with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for name, raw in sorted({"src/calc.py": source, "tests/test_calc.py": tests}.items()):
                info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (stat.S_IFREG | 0o600) << 16
                z.writestr(info, raw)
        return data.getvalue()

    old, new = archive(before), archive(after)
    require(digest(old) == SOURCE and digest(new) == CANDIDATE,
            "PUBLIC_FIXTURE_HASH_MISMATCH")
    return old, new


def independent_oracle():
    """Execute ONLY the pinned public fixture in a clean, credential-free child."""
    old, new = reviewed_fixture()
    runner = ("import os,sys,unittest\nsys.path.insert(0,os.getcwd())\n"
              "with open(os.devnull,'w') as sink:\n"
              "    suite=unittest.defaultTestLoader.discover('tests',pattern='test_*.py')\n"
              "    result=unittest.TextTestRunner(stream=sink).run(suite)\n"
              "print(f'{result.testsRun}:{len(result.errors)}:{len(result.failures)}')\n"
              "sys.exit(0 if result.wasSuccessful() else 1)\n")

    def execute(raw):
        with tempfile.TemporaryDirectory(prefix="witness-public-") as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            with zipfile.ZipFile(BytesIO(raw)) as z:
                require(set(z.namelist()) == {"src/calc.py", "tests/test_calc.py"},
                        "ORACLE_FILES_CHANGED")
                for name in z.namelist():
                    path = root / name
                    path.parent.mkdir(mode=0o700, exist_ok=True)
                    path.write_bytes(z.read(name))
                    path.chmod(0o600)
            try:
                p = subprocess.run([sys.executable, "-I", "-B", "-c", runner],
                                   cwd=root, env={"PYTHONHASHSEED": "0"},
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   timeout=8, check=False)
            except subprocess.TimeoutExpired:
                raise ValueError("ORACLE_TIMEOUT") from None
            require(len(p.stdout) < 128, "ORACLE_OUTPUT_INVALID")
            return p.returncode, p.stdout.decode("ascii").strip()

    require(execute(old) == (1, "1:1:0") and execute(new) == (0, "3:0:0")
            and execute(new) == (0, "3:0:0"), "ORACLE_RED_GREEN_FAILED")
    return True


def verify_grant(grant, public, project, environment, now):
    require(type(grant) is dict and set(grant) == GRANT_FIELDS, "GRANT_FIELDS_INVALID")
    require(grant["schema"] == "haia.dev01.deferred-budget-grant.v1"
            and grant["project_id"] == project and grant["environment_id"] == environment
            and all(ishex(grant[k], 32) for k in ("grant_id", "budget_id"))
            and all(ishex(grant[k], 64) for k in ("owner_sha256", "source_sha256",
                                                 "candidate_sha256", "isolation_report_sha256"))
            and grant["source_sha256"] == SOURCE and grant["candidate_sha256"] == CANDIDATE
            and all(type(grant[k]) is int for k in ("isolation_checks_passed",
                "isolation_checks_total", "total_budget_cents", "max_budget_cents",
                "max_seconds", "issued_at", "expires_at"))
            and grant["isolation_checks_passed"] == grant["isolation_checks_total"] == 22
            and 0 < grant["max_budget_cents"] <= min(25, grant["total_budget_cents"])
            and 0 < grant["total_budget_cents"] <= 100 and grant["max_seconds"] == 300
            and grant["issued_at"] <= now < grant["expires_at"]
            and 60 < grant["expires_at"] - now <= 86400
            and ishex(grant["signature"], 128), "GRANT_SCOPE_INVALID")
    payload = b"HAIA-DEV01-DEFERRED-BUDGET-GRANT-V1\x00" + canonical({
        k: grant[k] for k in GRANT_FIELDS - {"signature"}})
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(grant["signature"]), payload)
    except (InvalidSignature, ValueError):
        raise ValueError("GRANT_SIGNATURE_INVALID") from None
    return grant


def post_https(host, path, payload, headers=None, limit=1_000_000):
    require(host in (BACKEND, RAILWAY), "ORIGIN_NOT_ALLOWED")
    tls = ssl.create_default_context()
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(host, 443, timeout=10, context=tls)
    try:
        conn.request("POST", path, body=canonical(payload), headers={
            "Content-Type": "application/json", "Accept": "application/json",
            "Cache-Control": "no-store", **(headers or {})})
        response = conn.getresponse()
        data = response.read(limit + 1)
        require(response.status == 200 and len(data) <= limit, "NETWORK_UNCONFIRMED")
        reply = json.loads(data, object_pairs_hook=unique)
        require(type(reply) is dict, "NETWORK_REPLY_INVALID")
        return reply
    finally:
        conn.close()


class RailwayViewer:
    def __init__(self, token, project, environment, operator, request=post_https):
        require(type(token) is str and re.fullmatch(r"[A-Za-z0-9_.~+/-]{24,512}", token)
                and all(type(v) is str and UUID.fullmatch(v)
                        for v in (project, environment, operator)),
                "VIEWER_CONFIGURATION_INVALID")
        self.token = token
        self.project, self.environment, self.operator = project, environment, operator
        self.request = request

    def query(self, query, variables):
        data = self.request(RAILWAY, "/graphql/v2",
                            {"query": query, "variables": variables},
                            {"Authorization": "Bearer " + self.token})
        require(not data.get("errors") and type(data.get("data")) is dict,
                "VIEWER_QUERY_REJECTED")
        return data["data"]

    def runtime(self, deployment, grant_id):
        require(bool(UUID.fullmatch(deployment)) and ishex(grant_id, 32),
                "EVIDENCE_BINDING_INVALID")
        deployments = self.query(
            "query($input: DeploymentListInput!) { deployments(input:$input,first:50) { edges { node { id status } } } }",
            {"input": {"projectId": self.project, "serviceId": self.operator,
                       "environmentId": self.environment}})["deployments"]["edges"]
        require(type(deployments) is list and len(deployments) <= 50 and any(
            item["node"]["id"] == deployment and item["node"]["status"] in ("SUCCESS", "SLEEPING")
            for item in deployments), "EVIDENCE_DEPLOYMENT_NOT_PINNED")
        logs = self.query(
            "query($id:String!,$filter:String) { deploymentLogs(deploymentId:$id,filter:$filter,limit:100) { timestamp message attributes { key value } } }",
            {"id": deployment, "filter": "@event:" + EVENT})["deploymentLogs"]
        require(type(logs) is list and len(logs) < 100, "EVIDENCE_LOG_WINDOW_INCOMPLETE")
        matches = []
        for log in logs:
            fields = {}
            for item in log["attributes"]:
                require(item["key"] not in fields, "EVIDENCE_DUPLICATE_FIELD")
                fields[item["key"]] = json.loads(item["value"], object_pairs_hook=unique)
            if fields.get("event") == EVENT and fields.get("approvalId") == grant_id:
                matches.append((log["timestamp"], fields))
        require(len(matches) == 1, "EVIDENCE_MISSING_OR_DUPLICATED")
        return matches[0]

    def cleanup(self, sandbox):
        require(bool(UUID.fullmatch(sandbox)), "SANDBOX_ID_INVALID")
        states, cursor, cursors = {}, None, set()
        for _ in range(20):
            page = self.query(
                "query($e:String!,$after:String) { sandboxes(environmentId:$e,first:50,after:$after) { edges { node { id status environmentId } } pageInfo { hasNextPage endCursor } } }",
                {"e": self.environment, "after": cursor})["sandboxes"]
            entries = page["edges"]
            require(type(entries) is list and len(entries) <= 50, "SANDBOX_INVENTORY_INVALID")
            for entry in entries:
                row = entry["node"]
                require(row["environmentId"] == self.environment
                        and UUID.fullmatch(row["id"]) and row["id"] not in states
                        and row["status"] in ("CREATING", "RUNNING", "DESTROYING", "DESTROYED", "FAILED"),
                        "SANDBOX_INVENTORY_INVALID")
                states[row["id"]] = row["status"]
            more = page["pageInfo"]["hasNextPage"]
            require(type(more) is bool, "SANDBOX_INVENTORY_INVALID")
            if not more:
                break
            cursor = page["pageInfo"]["endCursor"]
            require(bool(entries) and type(cursor) is str and 0 < len(cursor) <= 4096
                    and cursor not in cursors, "SANDBOX_PAGINATION_INVALID")
            cursors.add(cursor)
        else:
            raise ValueError("SANDBOX_INVENTORY_INCOMPLETE")
        row = self.query(
            "query($e:String!,$id:String!) { sandbox(environmentId:$e,id:$id) { id status environmentId } }",
            {"e": self.environment, "id": sandbox})["sandbox"]
        require(row is None or (row["id"] == sandbox
                and row["environmentId"] == self.environment and row["status"] == "DESTROYED"),
                "SANDBOX_CLEANUP_UNCONFIRMED")
        require(states.get(sandbox) in (None, "DESTROYED"), "SANDBOX_CLEANUP_UNCONFIRMED")
        return {"sandboxId": sandbox, "inventoryComplete": True, "absenceVerified": True,
                "listStatus": states.get(sandbox),
                "detailStatus": None if row is None else row["status"]}


def verify_runtime(stamp, event, cleanup, grant, deployment, now):
    timestamp = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    require(timestamp.tzinfo is not None and grant["issued_at"] <= timestamp.timestamp() <= now + 5
            and now - timestamp.timestamp() <= 300, "EVIDENCE_STALE")
    binding = event["binding"]
    require(set(binding) == {"job_id", "attempt_id", "source_sha256", "candidate_sha256"}
            and ishex(binding["job_id"], 24) and ishex(binding["attempt_id"], 32)
            and binding["source_sha256"] == SOURCE and binding["candidate_sha256"] == CANDIDATE
            and event["event"] == EVENT and event["approvalId"] == grant["grant_id"]
            and event["syntheticRedGreenReported"] is True and event["releaseAllowed"] is False,
            "EVIDENCE_BINDING_INVALID")
    state = event["state"]
    require(state["schema"] == "haia.dev01.security-lifecycle.v1"
            and state["approvalId"] == grant["grant_id"]
            and state["phase"] == "CLEANUP_VERIFIED_DIAGNOSTICS_PASSED"
            and state["destroyAcknowledged"] is True and state["absenceVerified"] is True
            and state["customerSourceExecuted"] is False and state["releaseAllowed"] is False,
            "EVIDENCE_LIFECYCLE_INVALID")
    report = event["diagnosticReport"]
    require(report["schema"] == "haia.dev01.security-diagnostics.v1"
            and report["allChecksPassed"] is True and report["releaseAllowed"] is False
            and set(report["checks"]) == CHECKS, "EVIDENCE_CHECKS_INCOMPLETE")
    for name, check in report["checks"].items():
        require(check["status"] == "PASS"
                and check["code"] == ("TIMEOUT_AND_CONTAINER_STOP_VERIFIED"
                                    if name == "wall_timeout" else "OK")
                and (check["exitCode"] is None if name == "isolated_vm"
                     else type(check["exitCode"]) is int
                     and check["exitCode"] == (124 if name == "wall_timeout" else 0)),
                "EVIDENCE_CHECKS_FAILED")
    cycle = event["cycle"]
    require(cycle["schema"] == "haia.dev01.synthetic-offline-cycle.v1"
            and cycle["status"] == "SYNTHETIC_RED_GREEN_REPORTED"
            and cycle["redGreen"] is True and cycle["rechecked"] is True
            and cycle["releaseAllowed"] is False, "EVIDENCE_CYCLE_INVALID")
    for phase, source_hash, exit_code, cases in (
            ("before", SOURCE, 1, 1), ("after", CANDIDATE, 0, 3),
            ("recheck", CANDIDATE, 0, 3)):
        row = cycle[phase]
        require(row["archiveSha256"] == source_hash
                and type(row["exitCode"]) is int and row["exitCode"] == exit_code
                and type(row["casesReported"]) is int and row["casesReported"] == cases
                and ishex(row["outputSha256"], 64), "EVIDENCE_RECHECK_INVALID")
    require(cleanup["sandboxId"] == state["sandboxId"]
            and cleanup["inventoryComplete"] is True and cleanup["absenceVerified"] is True
            and cleanup["listStatus"] in (None, "DESTROYED")
            and cleanup["detailStatus"] in (None, "DESTROYED"),
            "EVIDENCE_CLEANUP_UNCONFIRMED")
    result = {
        "schema": "haia.dev01.verified-result.v1", **binding,
        "isolation_verified": True, "cleanup_confirmed": True,
        "tests_unchanged": True, "reanalysis_passed": True,
        "isolation_report_sha256": digest(canonical({
            "deployment": deployment, "timestamp": stamp,
            "event": event, "cleanup": cleanup})),
        "before_exit_code": 1, "after_exit_code": 0, "recheck_exit_code": 0,
        "before_cases": 1, "after_cases": 3, "recheck_cases": 3,
        "approval_id": grant["grant_id"], "owner_sha256": grant["owner_sha256"],
        "project_id": grant["project_id"], "environment_id": grant["environment_id"],
        "admission_isolation_report_sha256": grant["isolation_report_sha256"],
        "issued_at": now, "signature": "0" * 128}
    require(set(result) == RECEIPT_FIELDS, "RECEIPT_INVALID")
    return result


def signed_receipt(receipt, signer):
    require(set(receipt) == RECEIPT_FIELDS, "RECEIPT_INVALID")
    payload = b"HAIA-DEV01-INDEPENDENT-RESULT-V1\x00" + canonical(
        {k: receipt[k] for k in RECEIPT_FIELDS - {"signature"}})
    return {**receipt, "signature": signer.sign(payload).hex()}


def process(grant, deployment, seed, signer_public, grant_public, viewer_token,
            project, environment, operator, *, now=None, provider=None, send=post_https):
    """At most one delivery attempt; Backend ledger must block cross-run replay."""
    now = int(time.time()) if now is None else int(now)
    require(ishex(seed, 64) and ishex(signer_public, 64)
            and ishex(grant_public, 64) and signer_public != grant_public,
            "SIGNER_CONFIGURATION_INVALID")
    require(bool(UUID.fullmatch(deployment)), "DEPLOYMENT_ID_INVALID")
    signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
    actual = signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    require(actual == signer_public, "SIGNER_KEY_MISMATCH")
    verify_grant(grant, bytes.fromhex(grant_public), project, environment, now)
    require(independent_oracle(), "INDEPENDENT_ORACLE_FAILED")
    reader = provider if provider is not None else RailwayViewer(
        viewer_token, project, environment, operator)
    stamp, event = reader.runtime(deployment, grant["grant_id"])
    cleanup = reader.cleanup(event["state"]["sandboxId"])
    row = signed_receipt(verify_runtime(stamp, event, cleanup, grant, deployment, now), signer)
    ack = send(BACKEND, "/api/v1/dev01/witness/python/result",
               {"signed_evidence_json": canonical(row).decode("ascii")}, {}, 4096)
    require(ack == {"schema": "haia.dev01.independent-evidence-ack.v1", "accepted": True},
            "DELIVERY_ACK_UNCONFIRMED")
    return True


def main():
    try:
        require(os.getenv("GITHUB_REPOSITORY") == "Megasoftdotnet/HAIA-Dev01-Witness"
                and os.getenv("GITHUB_REF") == "refs/heads/main"
                and os.getenv("GITHUB_EVENT_NAME") == "workflow_dispatch"
                and os.getenv("WITNESS_MANUALLY_APPROVED") == "YES_OWNER_MANUAL_ONLY",
                "PROTECTED_APPROVAL_REQUIRED")
        raw = os.environ.get("PUBLIC_SIGNED_GRANT_JSON", "")
        require(0 < len(raw.encode("utf-8")) <= 4096, "GRANT_INPUT_INVALID")
        grant = json.loads(raw, object_pairs_hook=unique)
        require(type(grant) is dict and grant.get("grant_id") == os.environ.get("EXPECTED_GRANT_ID"),
                "GRANT_DISPATCH_ID_MISMATCH")
        process(grant, os.environ["PINNED_DEPLOYMENT_ID"],
                os.environ["WITNESS_SIGNER_SEED_HEX"], os.environ["WITNESS_SIGNER_PUBLIC_HEX"],
                os.environ["GRANT_AUTHORITY_PUBLIC_HEX"], os.environ["RAILWAY_READONLY_VIEWER_TOKEN"],
                os.environ["PREVIEW_PROJECT_ID"], os.environ["PREVIEW_ENVIRONMENT_ID"],
                os.environ["PREVIEW_OPERATOR_ID"])
        print("WITNESS_DELIVERY_ACCEPTED")
        return 0
    except (ValueError, OSError, TypeError, KeyError, IndexError, UnicodeError,
            json.JSONDecodeError):
        print("WITNESS_NOT_CONFIRMED")
        return 2


if __name__ == "__main__":
    sys.exit(main())
