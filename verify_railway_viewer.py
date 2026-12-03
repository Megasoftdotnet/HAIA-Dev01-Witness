"""Read-only OAuth Railway Viewer diagnostic for an Owner-triggered GitHub Action.

Invokes only GraphQL query operations. No mutation, deployment, sandbox
creation or credential disclosure. Read access alone is NOT evidence of
read-only permission: confirm project:viewer in Railway OAuth consent.
"""
import http.client
import json
import os
import re
import ssl
import sys
import oauth_refresh_store

API = "backboard.railway.com"
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
MAX_BYTES = 32768

# Diagnostic labels are local constants. Never print remote response bodies,
# OAuth headers, GraphQL error messages, exception text, or token values.
class ProbeFailure(ValueError):
    def __init__(self, reason, stage="preflight"):
        super().__init__("VIEWER_PROBE_NOT_VERIFIED")
        self.reason = reason
        self.stage = stage



def ensure(condition):
    if not condition:
        raise ValueError("VIEWER_PROBE_NOT_VERIFIED")



def safe_graphql_reason(rows):
    """Return a fixed local category; never log untrusted provider text/codes."""
    if not isinstance(rows, list):
        return "graphql_rejected"
    for row in rows[:5]:
        if type(row) is not dict:
            continue
        code = row.get("extensions", {}).get("code", "") if type(row.get("extensions")) is dict else ""
        msg = str(row.get("message", ""))[:1200]
        if code in ("UNAUTHORIZED", "UNAUTHENTICATED", "AUTHENTICATION_ERROR") or re.search(
                r"unauthenticated|access token expired|invalid (?:bearer )?token|token expired", msg, re.I):
            return "oauth_unauthorized_or_expired"
        if code in ("FORBIDDEN", "PERMISSION_DENIED", "UNAUTHORIZED_SCOPE") or re.search(
                r"not authorized|access denied|permission denied|insufficient (?:scope|permission)|forbidden", msg, re.I):
            return "oauth_permission_denied"
        if code in ("GRAPHQL_VALIDATION_FAILED", "GRAPHQL_VALIDATION_ERROR") or re.search(
                r"cannot query field|unknown argument|unknown type|field .* is not defined", msg, re.I):
            return "graphql_schema_mismatch"
    return "graphql_rejected"



def verify_oauth_identity(token, *, transport=None):
    """Check OAuth access-token validity before any Railway GraphQL calls.

    Only GET /oauth/me is used. Never display identity, response or token.
    An expired/revoked token is not proof of missing project:viewer consent.
    """
    ensure(type(token) is str and 24 <= len(token) <= 4096)
    if transport is None:
        def transport(credential):
            tls = ssl.create_default_context()
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            conn = http.client.HTTPSConnection(API, 443, timeout=10, context=tls)
            try:
                conn.request("GET", "/oauth/me", headers={
                    "Authorization": "Bearer " + credential,
                    "Accept": "application/json",
                    "Cache-Control": "no-store",
                })
                response = conn.getresponse()
                raw = response.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    raise ProbeFailure("response_too_large", "oauth_identity")
                if response.status != 200:
                    return response.status, None
                return response.status, json.loads(raw)
            finally:
                conn.close()
    try:
        status, payload = transport(token)
    except ProbeFailure:
        raise
    except (OSError, TimeoutError, ssl.SSLError):
        raise ProbeFailure("transport_error", "oauth_identity") from None
    except (ValueError, TypeError):
        raise ProbeFailure("invalid_response", "oauth_identity") from None
    if status == 401:
        raise ProbeFailure("oauth_access_token_expired_or_invalid", "oauth_identity")
    if status == 403:
        raise ProbeFailure("oauth_identity_forbidden", "oauth_identity")
    if status != 200:
        raise ProbeFailure("oauth_identity_http_error", "oauth_identity")
    if type(payload) is not dict or type(payload.get("sub")) is not str or not payload["sub"]:
        raise ProbeFailure("oauth_identity_invalid_shape", "oauth_identity")
    return True


def query(token, source, variables, *, transport=None, stage="query"):
    ensure(type(source) is str and source.lstrip().startswith("query ")
           and not re.search(r"\bmutation\b", source)
           and type(variables) is dict)
    request = {"query": source, "variables": variables}
    if transport is None:
        def transport(payload):
            tls = ssl.create_default_context()
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            conn = http.client.HTTPSConnection(API, 443, timeout=10, context=tls)
            try:
                conn.request("POST", "/graphql/v2", body=json.dumps(payload), headers={
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Cache-Control": "no-store",
                })
                response = conn.getresponse()
                body = response.read(MAX_BYTES + 1)
                if response.status != 200:
                    reason = ("http_" + str(response.status)
                              if response.status in (400, 401, 403, 404, 429)
                              else "http_other")
                    raise ProbeFailure(reason, stage)
                if len(body) > MAX_BYTES:
                    raise ProbeFailure("response_too_large", stage)
                return json.loads(body)
            finally:
                conn.close()
    try:
        result = transport(request)
    except ProbeFailure:
        raise
    except (OSError, TimeoutError, ssl.SSLError):
        raise ProbeFailure("transport_error", stage) from None
    if type(result) is dict and result.get("errors"):
        raise ProbeFailure(safe_graphql_reason(result["errors"]), stage)
    if type(result) is not dict or type(result.get("data")) is not dict:
        raise ProbeFailure("malformed_response", stage)
    return result["data"]


def run(token, project, environment, operator, deployment=None, *, transport=None, access_only=False):
    """Read-only access diagnostic; access_only never attests execution.

    Strict mode preserves the existing refusal when deployment logs are denied.
    With no pinned deployment, choose the newest SUCCESS/SLEEPING deployment
    from the already project/environment/operator-filtered provider response.
    This is access diagnostics ONLY, not evidence of synthetic execution.
    """
    ensure(type(token) is str and 24 <= len(token) <= 4096
           and all(type(v) is str and UUID.fullmatch(v)
                   for v in (project, environment, operator))
           and (deployment is None or (type(deployment) is str and UUID.fullmatch(deployment))))
    # Railway documents externalWorkspaces for the exact projects included
    # in an OAuth project:viewer consent. This is strictly read-only.
    # A credential that cannot enumerate the intended grant cannot attest it.
    scopes = query(token, "query ViewerSelectedProjects { "
                   "externalWorkspaces { id projects { id } } }",
                   {}, transport=transport, stage="oauth_project_scope"
                   ).get("externalWorkspaces")
    if (type(scopes) is not list or len(scopes) > 100):
        raise ProbeFailure("invalid_shape", "oauth_project_scope")
    granted=[]
    for workspace in scopes:
        if type(workspace) is not dict or type(workspace.get("projects")) is not list or len(workspace["projects"])>1000:
            raise ProbeFailure("invalid_shape", "oauth_project_scope")
        for selected in workspace["projects"]:
            if type(selected) is not dict or type(selected.get("id")) is not str or not UUID.fullmatch(selected["id"]):
                raise ProbeFailure("invalid_shape", "oauth_project_scope")
            granted.append(selected["id"])
    if project not in granted:
        raise ProbeFailure("preview_project_not_granted", "oauth_project_scope")
    # A token that exposes ANY other project is not the Owner's restricted
    # Preview-only grant; never silently accept an expanded consent.
    if granted != [project]:
        raise ProbeFailure("oauth_project_scope_exceeds_preview", "oauth_project_scope")
    bindings = {"input": {
        "projectId": project, "environmentId": environment, "serviceId": operator}}
    deployments = query(token, "query ($input: DeploymentListInput!) { "
                        "deployments(input:$input,first:50) { edges { node { id status } } } }",
                        bindings, transport=transport, stage="deployments").get("deployments")
    if (type(deployments) is not dict or
            type(deployments.get("edges")) is not list):
        raise ProbeFailure("invalid_shape", "deployments")
    # Deployment IDs rotate with each Preview push; a stale hardcoded UUID is
    # not a reason to reauthorize the Owner. A pinned ID remains mandatory in
    # the *separate* independently signed runtime witness workflow.
    selected = None
    if len(deployments["edges"]) > 50:
        raise ProbeFailure("invalid_shape", "deployments")
    for item in deployments["edges"]:
        node = item.get("node") if type(item) is dict else None
        if type(node) is not dict or type(node.get("id")) is not str or not UUID.fullmatch(node["id"]):
            raise ProbeFailure("invalid_shape", "deployments")
        if type(node.get("status")) is not str:
            raise ProbeFailure("invalid_shape", "deployments")
        if deployment is None and selected is None and node["status"] in ("SUCCESS", "SLEEPING"):
            selected = node["id"]
        elif deployment is not None and node["id"] == deployment:
            selected = deployment
    if selected is None:
        raise ProbeFailure("no_pinned_or_healthy_deployment", "deployments")
    deployment = selected
    # OAuth project:viewer can reject deploymentLogs. Keep the denial explicit,
    # but continue independent read-only sandbox verification before failing.
    logs_denied = False
    try:
        logs = query(token, "query ($id: String!) { deploymentLogs(deploymentId:$id,limit:2)"
                     " { timestamp message severity } }",
                     {"id": deployment}, transport=transport, stage="deployment_logs").get("deploymentLogs")
        if type(logs) is not list:
            raise ProbeFailure("invalid_shape", "deployment_logs")
    except ProbeFailure as exc:
        if exc.reason != "oauth_permission_denied":
            raise
        logs_denied = True
    inventory = query(token, "query ($e:String!,$after:String) { "
                      "sandboxes(environmentId:$e,first:1,after:$after) "
                      "{ edges { node { id status environmentId } } "
                      "pageInfo { hasNextPage endCursor } } }",
                      {"e": environment, "after": None},
                      transport=transport, stage="sandboxes").get("sandboxes")
    if (type(inventory) is not dict or
            type(inventory.get("edges")) is not list or
            type(inventory.get("pageInfo")) is not dict):
        raise ProbeFailure("invalid_shape", "sandboxes")
    if logs_denied:
        if access_only:
            # Only access to project/deployment/inventory was confirmed.
            # Never use this output for witness approval, signing or release.
            return "ACCESS_ONLY_LOGS_DENIED_NO_EXECUTION_ATTESTATION"
        raise ProbeFailure("oauth_permission_denied", "deployment_logs_after_sandbox_check")
    return "ACCESS_ONLY_LOGS_READABLE_NO_EXECUTION_ATTESTATION" if access_only else True


def verify_pinned_preview_deployment(token, project, environment, operator,
                                     deployment, *, transport=None):
    """Independent OAuth Viewer metadata proof, no deploymentLogs query.

    Exactly the selected Preview project. Confirms *deployment existence*
    from Railway's own API, not its command logs, guest or 22 isolation checks.
    A denial of this metadata also fails closed. Intended for a protected
    Witness host, not CI with a synthetic Viewer credential.
    """
    ensure(type(token) is str and 24<=len(token)<=4096
           and all(type(v) is str and UUID.fullmatch(v)
                   for v in (project,environment,operator,deployment)))
    scopes=query(token,
       "query ViewerSelectedProjects { externalWorkspaces { id projects { id } } }",
       {},transport=transport,stage="oauth_project_scope").get("externalWorkspaces")
    if type(scopes) is not list or len(scopes)>100:
        raise ProbeFailure("invalid_shape","oauth_project_scope")
    projects=[]
    for workspace in scopes:
        if type(workspace) is not dict or type(workspace.get("projects")) is not list:
            raise ProbeFailure("invalid_shape","oauth_project_scope")
        if len(workspace["projects"])>1000:
            raise ProbeFailure("invalid_shape","oauth_project_scope")
        for item in workspace["projects"]:
            if type(item) is not dict or type(item.get("id")) is not str:
                raise ProbeFailure("invalid_shape","oauth_project_scope")
            projects.append(item["id"])
    if projects!=[project]:
        raise ProbeFailure("oauth_project_scope_mismatch","oauth_project_scope")
    data=query(token,"query ($input: DeploymentListInput!) { "
        "deployments(input:$input,first:50) { edges { node { id status } } } }",
        {"input":{"projectId":project,"environmentId":environment,
                  "serviceId":operator}},
        transport=transport,stage="preview_deployment_metadata").get("deployments")
    if (type(data) is not dict or type(data.get("edges")) is not list
        or len(data["edges"])>50):
        raise ProbeFailure("invalid_shape","preview_deployment_metadata")
    matches=[]
    for entry in data["edges"]:
        row=entry.get("node") if type(entry) is dict else None
        if type(row) is not dict or type(row.get("id")) is not str:
            raise ProbeFailure("invalid_shape","preview_deployment_metadata")
        if row["id"]==deployment and row.get("status") in ("SUCCESS","SLEEPING"):
            matches.append(row)
    if len(matches)!=1:
        raise ProbeFailure("preview_deployment_not_pinned",
                           "preview_deployment_metadata")
    return "PREVIEW_DEPLOYMENT_METADATA_ONLY_NO_EXECUTION_ATTESTATION"


def acquire_access_token(env=os.environ):
    # Rotating OAuth tokens requires trusted PERSISTENT private storage.
    # Never rotate on an ephemeral GitHub-hosted Actions runner: a rotated
    # refresh token would be lost, potentially revoking Owner consent later.
    store=env.get("HAIA_VIEWER_OAUTH_TOKEN_STORE")
    if store:
        if env.get("GITHUB_ACTIONS")=="true" or env.get("RUNNER_ENVIRONMENT"):
            raise oauth_refresh_store.OAuthBlocked("PERSISTENT_BROKER_REQUIRED")
        return oauth_refresh_store.access_token(store,
            env.get("RAILWAY_OAUTH_CLIENT_ID",""),env.get("RAILWAY_OAUTH_CLIENT_SECRET",""))
    return env.get("RAILWAY_READONLY_VIEWER_TOKEN","")

def main():
    try:
        ensure(os.environ.get("GITHUB_REPOSITORY") == "Megasoftdotnet/HAIA-Dev01-Witness"
               and os.environ.get("GITHUB_REF") == "refs/heads/main"
               and os.environ.get("GITHUB_EVENT_NAME") in ("workflow_dispatch", "push"))
        token=acquire_access_token()
        verify_oauth_identity(token)
        result = run(token,
            os.environ["PREVIEW_PROJECT_ID"], os.environ["PREVIEW_ENVIRONMENT_ID"],
            os.environ["PREVIEW_OPERATOR_ID"],
            None, access_only=True)
        # Diagnostic only: newest Preview deployment may differ after a deploy.
        # This never supplies the signed grant's pinned execution deployment.
        print("VIEWER_" + result + "__WITNESS_EXECUTION_STILL_UNVERIFIED")
        return 0
    except oauth_refresh_store.OAuthBlocked:
        print("VIEWER_READ_QUERIES_NOT_VERIFIED stage=oauth_refresh reason=persistent_broker_or_refresh_unavailable")
        return 2
    except ProbeFailure as exc:
        # Fixed labels only; no provider-controlled content reaches the logs.
        print("VIEWER_READ_QUERIES_NOT_VERIFIED stage=" + exc.stage
              + " reason=" + exc.reason)
        return 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError,
            IndexError, json.JSONDecodeError):
        print("VIEWER_READ_QUERIES_NOT_VERIFIED stage=preflight reason=invalid_input")
        return 2


if __name__ == "__main__":
    sys.exit(main())
