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
        self.assertEqual(len(operations), 3)

    def test_missing_deployment_fails_closed(self):
        def transport(payload):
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
        self.assertEqual(raised.exception.stage, "deployments")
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
        def transport(payload):
            if "deployments(" in payload["query"]:
                return {"data": {"deployments": {"edges": [
                    {"node": {"id": self.deployment, "status": "SUCCESS"}}]}}}
            return {"errors": [{"message": "You do not have permission to read deployment logs",
                                "extensions": {"code": "FORBIDDEN"}}]}
        with self.assertRaises(probe.ProbeFailure) as error:
            probe.run("test-nonsecret-viewer-token", self.project,
                      self.environment, self.operator, self.deployment, transport=transport)
        self.assertEqual(error.exception.stage, "deployment_logs")
        self.assertEqual(error.exception.reason, "oauth_permission_denied")

    def test_rejects_mutations_even_with_mock_transport(self):
        with self.assertRaisesRegex(ValueError, "^VIEWER_PROBE_NOT_VERIFIED$"):
            probe.query("test-nonsecret-viewer-token",
                        "mutation { redeploy }", {}, transport=lambda _: self.fail("called"))


if __name__ == "__main__":
    unittest.main()
