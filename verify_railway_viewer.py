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

API = "backboard.railway.com"
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
MAX_BYTES = 32768


def ensure(condition):
    if not condition:
        raise ValueError("VIEWER_PROBE_NOT_VERIFIED")


def query(token, source, variables, *, transport=None):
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
                ensure(response.status == 200 and len(body) <= MAX_BYTES)
                return json.loads(body)
            finally:
                conn.close()
    result = transport(request)
    ensure(type(result) is dict and not result.get("errors")
           and type(result.get("data")) is dict)
    return result["data"]


def run(token, project, environment, operator, deployment, *, transport=None):
    ensure(type(token) is str and 24 <= len(token) <= 4096
           and all(type(v) is str and UUID.fullmatch(v)
                   for v in (project, environment, operator, deployment)))
    bindings = {"input": {
        "projectId": project, "environmentId": environment, "serviceId": operator}}
    deployments = query(token, "query ($input: DeploymentListInput!) { "
                        "deployments(input:$input,first:50) { edges { node { id status } } } }",
                        bindings, transport=transport).get("deployments")
    ensure(type(deployments) is dict and type(deployments.get("edges")) is list
           and any(item.get("node", {}).get("id") == deployment
                   for item in deployments["edges"]))
    logs = query(token, "query ($id: String!) { deploymentLogs(deploymentId:$id,limit:2)"
                 " { timestamp message attributes { key value } } }",
                 {"id": deployment}, transport=transport).get("deploymentLogs")
    ensure(type(logs) is list)
    inventory = query(token, "query ($e:String!,$after:String) { "
                      "sandboxes(environmentId:$e,first:1,after:$after) "
                      "{ edges { node { id status environmentId } } "
                      "pageInfo { hasNextPage endCursor } } }",
                      {"e": environment, "after": None},
                      transport=transport).get("sandboxes")
    ensure(type(inventory) is dict and type(inventory.get("edges")) is list
           and type(inventory.get("pageInfo")) is dict)
    return True


def main():
    try:
        ensure(os.environ.get("GITHUB_REPOSITORY") == "Megasoftdotnet/HAIA-Dev01-Witness"
               and os.environ.get("GITHUB_REF") == "refs/heads/main"
               and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch")
        run(os.environ["RAILWAY_READONLY_VIEWER_TOKEN"],
            os.environ["PREVIEW_PROJECT_ID"], os.environ["PREVIEW_ENVIRONMENT_ID"],
            os.environ["PREVIEW_OPERATOR_ID"],
            "2252cdfc-5043-4ab7-9ffd-d6a64d091e8e")
        print("VIEWER_READ_QUERIES_PASS__SCOPE_STILL_REQUIRES_OAUTH_CONFIRMATION")
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError,
            IndexError, json.JSONDecodeError):
        print("VIEWER_READ_QUERIES_NOT_VERIFIED")
        return 2


if __name__ == "__main__":
    sys.exit(main())
