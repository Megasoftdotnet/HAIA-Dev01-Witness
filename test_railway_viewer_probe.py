"""Offline-only regression of Railway Reader query construction."""
import unittest
import verify_railway_viewer as probe


class ViewerProbeTests(unittest.TestCase):
    def setUp(self):
        self.project = "792b404f-2b20-4fce-86b4-033dc1a60bf3"
        self.environment = "cbec7be6-4f9e-4f4d-89ea-9a19883be7b8"
        self.operator = "d031860b-3210-400b-bafa-4e985151d091"
        self.deployment = "2252cdfc-5043-4ab7-9ffd-d6a64d091e8e"

    def test_read_only_queries_do_not_require_secrets_for_offline_mock(self):
        operations = []

        def transport(payload):
            q = payload["query"]
            self.assertTrue(q.lstrip().startswith("query "))
            self.assertNotIn("mutation", q.lower())
            operations.append(q)
            if "externalWorkspaces" in q:
                self.assertEqual(payload["variables"], {})
                return {"data": {"externalWorkspaces": [
                    {"id": "selected-workspace", "projects": [{"id": self.project}]}
                ]}}
            if "deployments(" in q:
                self.assertEqual(payload["variables"]["input"]["projectId"], self.project)
                return {"data": {"deployments": {"edges": [
                    {"node": {"id": self.deployment, "status": "SLEEPING"}}]}}}
            if "deploymentLogs(" in q:
                self.assertEqual(payload["variables"]["id"], self.deployment)
                self.assertIn("timestamp message severity", q)
                self.assertNotIn("attributes", q)
                return {"data": {"deploymentLogs": []}}
            if "sandboxes(" in q:
                self.assertEqual(payload["variables"]["e"], self.environment)
                return {"data": {"sandboxes": {
                    "edges": [], "pageInfo": {"hasNextPage": False, "endCursor": None}}}}
            self.fail("unexpected query")

        self.assertTrue(probe.run("test-nonsecret-viewer-token", self.project,
                                  self.environment, self.operator, self.deployment,
                                  transport=transport))
        self.assertEqual(len(operations), 4)

    def test_missing_deployment_fails_closed(self):
        def transport(payload):
            if "externalWorkspaces" in payload["query"]:
                return {"data": {"externalWorkspaces": [{"id": "workspace", "projects": [{"id": self.project}]}]}}
            return {"data": {"deployments": {"edges": []}}}
        with self.assertRaises(ValueError):
            probe.run("test-nonsecret-viewer-token", self.project,
                      self.environment, self.operator, self.deployment,
                      transport=transport)

    def test_graphql_error_fails_closed_and_does_not_echo(self):
        def transport(payload):
            return {"errors": [{"message": "secret text should not appear in logs"}]}
        with self.assertRaisesRegex(ValueError, "^VIEWER_PROBE_NOT_VERIFIED$"):
            probe.run("test-nonsecret-viewer-token", self.project,
                      self.environment, self.operator, self.deployment,
                      transport=transport)

    def test_graphql_rejection_has_safe_stage_without_provider_text(self):
        provider_secret = "provider included private marker"
        def transport(payload):
            return {"errors": [{"message": provider_secret}]}
        with self.assertRaises(probe.ProbeFailure) as raised:
            probe.run("test-nonsecret-viewer-token", self.project,
                      self.environment, self.operator, self.deployment,
                      transport=transport)
        self.assertEqual(raised.exception.stage, "oauth_project_scope")
        self.assertEqual(raised.exception.reason, "graphql_rejected")
        self.assertNotIn(provider_secret, str(raised.exception))

    def test_http_denial_classification_without_remote_body(self):
        def transport(_):
            raise probe.ProbeFailure("http_403", "deployments")
        with self.assertRaises(probe.ProbeFailure) as raised:
            probe.query("test-token", "query { me { id } }", {},
                        transport=transport, stage="deployments")
        self.assertEqual((raised.exception.stage, raised.exception.reason),
                         ("deployments", "http_403"))

    def test_safe_graphql_reason_never_echoes_provider_data(self):
        cases = [
            ({"message": "Cannot query field deploymentLogs", "extensions": {"code": "GRAPHQL_VALIDATION_FAILED"}}, "graphql_schema_mismatch"),
            ({"message": "Not authorized for this resource", "extensions": {"code": "FORBIDDEN"}}, "oauth_permission_denied"),
            ({"message": "Access token expired", "extensions": {"code": "UNAUTHENTICATED"}}, "oauth_unauthorized_or_expired"),
            ({"message": "a secret that should not be logged", "extensions": {"code": "PRIVATE_DETAIL"}}, "graphql_rejected"),
        ]
        for row, expected in cases:
            self.assertEqual(probe.safe_graphql_reason([row]), expected)
            self.assertNotIn("secret", probe.safe_graphql_reason([row]))

    def test_denied_log_read_never_counts_as_verified(self):
        operations = []
        def transport(payload):
            operations.append(payload["query"])
            if "externalWorkspaces" in payload["query"]:
                return {"data": {"externalWorkspaces": [{"id": "workspace", "projects": [{"id": self.project}]}]}}
            if "deployments(" in payload["query"]:
                return {"data": {"deployments": {"edges": [
                    {"node": {"id": self.deployment, "status": "SUCCESS"}}]}}}
            if "sandboxes(" in payload["query"]:
                return {"data": {"sandboxes": {
                    "edges": [], "pageInfo": {"hasNextPage": False, "endCursor": None}}}}
            return {"errors": [{"message": "You do not have permission to read deployment logs",
                                "extensions": {"code": "FORBIDDEN"}}]}
        with self.assertRaises(probe.ProbeFailure) as error:
            probe.run("test-nonsecret-viewer-token", self.project,
                      self.environment, self.operator, self.deployment, transport=transport)
        self.assertEqual(error.exception.stage, "deployment_logs_after_sandbox_check")
        self.assertEqual(error.exception.reason, "oauth_permission_denied")
        self.assertEqual(len(operations), 4)

    def test_access_only_reports_denied_logs_without_authorizing_execution(self):
        operations = []
        def transport(payload):
            q = payload["query"]
            operations.append(q)
            if "externalWorkspaces" in q:
                return {"data": {"externalWorkspaces": [
                    {"id": "workspace", "projects": [{"id": self.project}]}]}}
            if "deployments(" in q:
                return {"data": {"deployments": {"edges": [
                    {"node": {"id": self.deployment, "status": "SUCCESS"}}]}}}
            if "deploymentLogs(" in q:
                return {"errors": [{"extensions": {"code": "FORBIDDEN"},
                                    "message": "Not authorized"}]}
            if "sandboxes(" in q:
                return {"data": {"sandboxes": {
                    "edges": [], "pageInfo": {"hasNextPage": False, "endCursor": None}}}}
            self.fail("unexpected request")
        result = probe.run("test-nonsecret-viewer-token", self.project,
                           self.environment, self.operator, self.deployment,
                           transport=transport, access_only=True)
        self.assertEqual(result, "ACCESS_ONLY_LOGS_DENIED_NO_EXECUTION_ATTESTATION")
        self.assertEqual(len(operations), 4)

    def test_access_only_never_ignores_sandbox_denial(self):
        def transport(payload):
            q = payload["query"]
            if "externalWorkspaces" in q:
                return {"data": {"externalWorkspaces": [
                    {"id": "workspace", "projects": [{"id": self.project}]}]}}
            if "deployments(" in q:
                return {"data": {"deployments": {"edges": [
                    {"node": {"id": self.deployment, "status": "SUCCESS"}}]}}}
            return {"errors": [{"extensions": {"code": "FORBIDDEN"},
                                "message": "Not authorized"}]}
        with self.assertRaises(probe.ProbeFailure) as err:
            probe.run("test-nonsecret-viewer-token", self.project,
                      self.environment, self.operator, self.deployment,
                      transport=transport, access_only=True)
        self.assertEqual(err.exception.stage, "sandboxes")
        self.assertEqual(err.exception.reason, "oauth_permission_denied")

    def test_not_selected_project_fails_before_deployments(self):
        operations = []
        def transport(payload):
            operations.append(payload["query"])
            return {"data": {"externalWorkspaces": [
                {"id": "workspace", "projects": [{"id": "00000000-0000-0000-0000-000000000000"}]}
            ]}}
        with self.assertRaises(probe.ProbeFailure) as caught:
            probe.run("test-nonsecret-viewer-token", self.project,
                      self.environment, self.operator, self.deployment, transport=transport)
        self.assertEqual(caught.exception.stage, "oauth_project_scope")
        self.assertEqual(caught.exception.reason, "preview_project_not_granted")
        self.assertEqual(len(operations), 1)

    def test_oauth_identity_freshness_preflight(self):
        self.assertTrue(probe.verify_oauth_identity(
            "test-nonsecret-viewer-token",
            transport=lambda _: (200, {"sub": "opaque-user-id"})))
        cases = [
            (401, "oauth_access_token_expired_or_invalid"),
            (403, "oauth_identity_forbidden"),
            (429, "oauth_identity_http_error"),
        ]
        for status, reason in cases:
            with self.assertRaises(probe.ProbeFailure) as error:
                probe.verify_oauth_identity("test-nonsecret-viewer-token",
                                          transport=lambda _, status=status: (status, {}))
            self.assertEqual(error.exception.stage, "oauth_identity")
            self.assertEqual(error.exception.reason, reason)

    def test_oauth_identity_rejects_malformed_and_never_echoes_identity(self):
        for payload in ({}, {"email": "private@example.com"},
                        {"sub": ""}, {"sub": 7}, ["bad"]):
            with self.assertRaises(probe.ProbeFailure) as error:
                probe.verify_oauth_identity("test-nonsecret-viewer-token",
                                          transport=lambda _, payload=payload: (200, payload))
            self.assertEqual(error.exception.reason, "oauth_identity_invalid_shape")
            self.assertNotIn("private@example.com", str(error.exception))

    def test_oauth_identity_no_provider_info_in_errors(self):
        def unsafe_transport(_):
            raise ValueError("secret from provider")
        with self.assertRaises(probe.ProbeFailure) as error:
            probe.verify_oauth_identity("test-nonsecret-viewer-token",
                                       transport=unsafe_transport)
        self.assertEqual(error.exception.reason, "invalid_response")
        self.assertNotIn("secret from provider", str(error.exception))

    def test_rejects_mutations_even_with_mock_transport(self):
        with self.assertRaisesRegex(ValueError, "^VIEWER_PROBE_NOT_VERIFIED$"):
            probe.query("test-nonsecret-viewer-token",
                        "mutation { redeploy }", {}, transport=lambda _: self.fail("called"))


    def test_latest_scoped_deployment_selected_after_previous_deployment_removed(self):
        active = "5f98e991-9a53-4626-a064-2ed4088956d2"
        seen = []

        def transport(payload):
            q = payload["query"]
            self.assertTrue(q.lstrip().startswith("query "))
            self.assertNotIn("mutation", q.lower())
            if "externalWorkspaces" in q:
                return {"data": {"externalWorkspaces": [{
                    "id": "workspace", "projects": [{"id": self.project}]}]}}
            if "deployments(" in q:
                self.assertEqual(payload["variables"]["input"],
                                 {"projectId": self.project, "environmentId": self.environment,
                                  "serviceId": self.operator})
                return {"data": {"deployments": {"edges": [
                    {"node": {"id": "11111111-1111-4111-8111-111111111111", "status": "FAILED"}},
                    {"node": {"id": active, "status": "SUCCESS"}},
                    {"node": {"id": self.deployment, "status": "REMOVED"}}]}}}
            if "deploymentLogs(" in q:
                self.assertEqual(payload["variables"]["id"], active)
                seen.append(active)
                return {"errors": [{"extensions": {"code": "FORBIDDEN"},
                                    "message": "not authorized to read deployment logs"}]}
            if "sandboxes(" in q:
                return {"data": {"sandboxes": {"edges": [],
                   "pageInfo": {"hasNextPage": False, "endCursor": None}}}}
            self.fail("unexpected read operation")

        result = probe.run("test-nonsecret-viewer-token", self.project,
                           self.environment, self.operator, None,
                           transport=transport, access_only=True)
        self.assertEqual(result, "ACCESS_ONLY_LOGS_DENIED_NO_EXECUTION_ATTESTATION")
        self.assertEqual(seen, [active])

    def test_dynamic_probe_requires_provider_scoped_healthy_deployment(self):
        def transport(payload):
            if "externalWorkspaces" in payload["query"]:
                return {"data": {"externalWorkspaces": [
                    {"id": "workspace", "projects": [{"id": self.project}]}]}}
            if "deployments(" in payload["query"]:
                return {"data": {"deployments": {"edges": [
                    {"node": {"id": self.deployment, "status": "REMOVED"}}]}}}
            self.fail("no logs or sandbox read when no healthy deployment exists")
        with self.assertRaises(probe.ProbeFailure) as error:
            probe.run("test-nonsecret-viewer-token", self.project,
                      self.environment, self.operator, None,
                      transport=transport, access_only=True)
        self.assertEqual((error.exception.stage, error.exception.reason),
                         ("deployments", "no_pinned_or_healthy_deployment"))

    def test_pinned_deployment_retains_explicit_binding(self):
        recent = "5f98e991-9a53-4626-a064-2ed4088956d2"
        observed = []
        def transport(payload):
            q = payload["query"]
            if "externalWorkspaces" in q:
                return {"data": {"externalWorkspaces": [
                    {"id": "workspace", "projects": [{"id": self.project}]}]}}
            if "deployments(" in q:
                return {"data": {"deployments": {"edges": [
                    {"node": {"id": recent, "status": "SUCCESS"}},
                    {"node": {"id": self.deployment, "status": "REMOVED"}}]}}}
            if "deploymentLogs(" in q:
                observed.append(payload["variables"]["id"])
                return {"data": {"deploymentLogs": []}}
            if "sandboxes(" in q:
                return {"data": {"sandboxes": {"edges": [],
                    "pageInfo": {"hasNextPage": False, "endCursor": None}}}}
            self.fail("unexpected")
        self.assertEqual(probe.run("test-nonsecret-viewer-token", self.project,
                         self.environment, self.operator, self.deployment,
                         transport=transport, access_only=True),
                         "ACCESS_ONLY_LOGS_READABLE_NO_EXECUTION_ATTESTATION")
        self.assertEqual(observed, [self.deployment])

    def test_latest_provider_malformed_deployment_fails_closed(self):
        def transport(payload):
            if "externalWorkspaces" in payload["query"]:
                return {"data": {"externalWorkspaces": [
                    {"id": "workspace", "projects": [{"id": self.project}]}]}}
            if "deployments(" in payload["query"]:
                return {"data": {"deployments": {"edges": [{"node": {"id": "bogus", "status": "SUCCESS"}}]}}}
            self.fail("should not inspect logs for invalid target")
        with self.assertRaises(probe.ProbeFailure) as error:
            probe.run("test-nonsecret-viewer-token", self.project,
                      self.environment, self.operator, None,
                      transport=transport, access_only=True)
        self.assertEqual(error.exception.reason, "invalid_shape")


    def test_expired_token_does_not_trigger_unsafe_refresh_in_ephemeral_actions(self):
        from oauth_refresh_store import OAuthBlocked
        with self.assertRaisesRegex(OAuthBlocked, "PERSISTENT_BROKER_REQUIRED"):
            probe.acquire_access_token({
                "GITHUB_ACTIONS":"true",
                "RAILWAY_OAUTH_CLIENT_ID":"example-client",
                "RAILWAY_OAUTH_CLIENT_SECRET":"example-secret",
                "HAIA_VIEWER_OAUTH_TOKEN_STORE":"/protected/viewer-token.json"})
    def test_existing_access_token_path_preserved_without_durable_store(self):
        token="test-probe-access-token-not-a-secret"
        self.assertEqual(probe.acquire_access_token({"RAILWAY_READONLY_VIEWER_TOKEN":token}),token)


    def test_scope_rejects_any_additional_project_even_if_preview_is_granted(self):
        extra="00000000-0000-4000-8000-000000000001"
        for projects in [
            [{"id":self.project},{"id":extra}],
            [{"id":extra},{"id":self.project}],
            [{"id":self.project},{"id":self.project}],
        ]:
            observed=[]
            def transport(payload):
                observed.append(payload["query"])
                return {"data":{"externalWorkspaces":[{"id":"workspace","projects":projects}]}}
            with self.assertRaises(probe.ProbeFailure) as caught:
                probe.run("test-nonsecret-viewer-token",self.project,
                          self.environment,self.operator,self.deployment,
                          transport=transport,access_only=True)
            self.assertEqual(caught.exception.stage,"oauth_project_scope")
            self.assertEqual(caught.exception.reason,"oauth_project_scope_exceeds_preview")
            self.assertEqual(len(observed),1)


    def test_pinned_preview_metadata_only_avoids_forbidden_deploymentLogs(self):
        requests=[]
        def transport(payload):
            query=payload["query"]
            requests.append(query)
            if "deploymentLogs" in query:
                self.fail("metadata-only MUST NOT request forbidden deploymentLogs")
            if "externalWorkspaces" in query:
                return {"data":{"externalWorkspaces":[
                    {"id":"workspace","projects":[{"id":self.project}]}]}}
            if "deployments(" in query:
                return {"data":{"deployments":{"edges":[
                    {"node":{"id":self.deployment,"status":"SUCCESS"}}]}}}
            self.fail("unexpected Railway query")
        out=probe.verify_pinned_preview_deployment(
            "test-nonsecret-viewer-token",self.project,self.environment,
            self.operator,self.deployment,transport=transport)
        self.assertEqual(out,
            "PREVIEW_DEPLOYMENT_METADATA_ONLY_NO_EXECUTION_ATTESTATION")
        self.assertEqual(len(requests),2)
        with self.assertRaises(probe.ProbeFailure):
            probe.verify_pinned_preview_deployment(
                "test-nonsecret-viewer-token",self.project,self.environment,
                self.operator,"00000000-0000-4000-8000-000000000000",
                transport=transport)



if __name__ == "__main__":
    unittest.main()
