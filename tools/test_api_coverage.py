"""Guard against overstated or silently missing coverage entries."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from api_coverage import called, canonical, inventory, report, validate, wrappers


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "src").mkdir()
        (self.root / "tests").mkdir()
        (self.root / "src/fleet.rs").write_text('''
impl<'a> Fleet<'a> {
    pub fn agent(&self, id: &str) -> GetAgent<'a> {
        GetAgent(self.0.request(Method::GET, Scope::Space, &["api", "fleet", "agents", id]))
    }
}

impl GetAgent<'_> {
    pub fn with_metrics(self, enabled: bool) -> Self {
        Self(self.0.param("withMetrics", enabled))
    }
}
''')
        (self.root / "tests/fleet.rs").write_text("client\n    .fleet()\n    .agent(\"a\")\n")
        self.spec = {"paths": {"/api/fleet/agents/{agentId}": {
            "get": {"operationId": "get-agent"}
        }}}
        self.metadata = {"version": "9.5.4", "url": "https://example.invalid/kibana.yaml", "sha256": "0" * 64}
        self.rows = [{"wrapper": "fleet.agent", "method": "GET",
                      "path": "/api/fleet/agents/{agentId}", "scope": "Space",
                      "operation_id": "get-agent", "contract": "unreviewed",
                      "notes": "No live agent evidence."}]

    def test_parameter_spelling_matches_but_space_prefix_does_not_disappear(self):
        validate(self.root, inventory(self.spec), self.rows)
        self.assertEqual(canonical("/api/fleet/agents/{id}"), canonical(self.rows[0]["path"]))
        self.assertNotEqual(canonical("/s/{spaceId}/api/fleet/agents/{id}"), canonical(self.rows[0]["path"]))

    def test_missing_wrapper_and_wrong_scope_fail(self):
        with self.assertRaisesRegex(ValueError, "Wrapper inventory differs"):
            validate(self.root, inventory(self.spec), [])
        self.rows[0]["scope"] = "Global"
        with self.assertRaisesRegex(ValueError, "Rust route differs"):
            validate(self.root, inventory(self.spec), self.rows)

    def test_changed_route_and_operation_id_fail(self):
        rows = copy.deepcopy(self.rows)
        rows[0]["method"] = "DELETE"
        with self.assertRaisesRegex(ValueError, "absent from pinned spec"):
            validate(self.root, inventory(self.spec), rows)
        self.rows[0]["operation_id"] = "renamed-operation"
        with self.assertRaisesRegex(ValueError, "Operation ID changed"):
            validate(self.root, inventory(self.spec), self.rows)
        validate(self.root, inventory(self.spec), self.rows, check_ids=False)
        with self.assertRaisesRegex(ValueError, "absent from pinned spec"):
            validate(self.root, inventory(self.spec), rows, check_ids=False)

    def test_duplicate_upstream_route_is_not_silently_collapsed(self):
        self.spec["paths"]["/api/fleet/agents/{id}"] = {"get": {"operationId": "other-agent"}}
        with self.assertRaisesRegex(ValueError, "Ambiguous upstream route"):
            inventory(self.spec)

    def test_unrecognized_new_wrapper_fails_closed(self):
        with (self.root / "src/fleet.rs").open("a") as source:
            source.write("pub fn new_method<I: IntoIterator<Item = S>>(&self, x: I) -> X<'a> { indirect() }")
        with self.assertRaisesRegex(ValueError, "Review route extraction for fleet.new_method"):
            wrappers(self.root)

    def test_second_builders_share_a_route_but_need_their_own_test(self):
        with (self.root / "src/fleet.rs").open("a") as source:
            source.write('''
impl<'a> Fleet<'a> {
    pub fn agent_metrics(&self, id: &str) -> GetAgentMetrics<'a> {
        GetAgentMetrics(self.0.request(Method::GET, Scope::Space, &["api", "fleet", "agents", id]))
    }
}
''')
        with patch.dict("api_coverage.SECOND_BUILDERS", {"fleet.agent_metrics": "fleet.agent"}):
            with self.assertRaisesRegex(ValueError, "without an offline wire test.*fleet.agent_metrics"):
                validate(self.root, inventory(self.spec), self.rows)
            with (self.root / "tests/fleet.rs").open("a") as tests:
                tests.write("client\n    .fleet()\n    .agent_metrics(\"a\")\n")
            validate(self.root, inventory(self.spec), self.rows)

        with patch.dict("api_coverage.SECOND_BUILDERS", {"fleet.removed": "fleet.agent"}):
            with self.assertRaisesRegex(ValueError, "Missing second builder: fleet.removed"):
                wrappers(self.root)
        with patch.dict("api_coverage.SECOND_BUILDERS", {"fleet.agent_metrics": "fleet.other"}):
            with self.assertRaisesRegex(ValueError, "must share the route of fleet.other"):
                wrappers(self.root)

    def test_directory_modules_form_one_namespace_and_http_is_ignored(self):
        (self.root / "src/fleet.rs").rename(self.root / "src/fleet_agents.rs")
        (self.root / "src/fleet").mkdir()
        (self.root / "src/fleet_agents.rs").rename(self.root / "src/fleet/agents.rs")
        (self.root / "src/http").mkdir()
        (self.root / "src/http/response.rs").write_text("pub fn status_code(&self) -> u16 { 200 }")
        self.assertEqual(wrappers(self.root), {"fleet.agent": ("GET", "/api/fleet/agents/{}", "Space")})
        validate(self.root, inventory(self.spec), self.rows)

    def test_wrappers_need_an_offline_wire_test(self):
        (self.root / "tests/fleet.rs").write_text("// no calls")
        (self.root / "tests/live.rs").write_text("client.fleet().agent(id)")
        with self.assertRaisesRegex(ValueError, "without an offline wire test.*fleet.agent"):
            validate(self.root, inventory(self.spec), self.rows)

    def test_live_column_counts_calls_through_namespace_variables_only(self):
        (self.root / "tests/live.rs").write_text("let fleet = client.fleet();\nfleet.agent(&id).send();")
        self.assertEqual(called(self.root, {"fleet.agent"}, live=True), {"fleet.agent"})
        (self.root / "tests/live.rs").write_text("let other = client.fleet();\nother.agent(&id).send();")
        self.assertEqual(called(self.root, {"fleet.agent"}, live=True), set())
        (self.root / "tests/live.rs").write_text("let fleet = client.fleet();\nfleet.wait_for_agent_policy(&id, p, 1, o);")
        self.rows[0]["wrapper"] = "fleet.get_agent"
        self.assertEqual(called(self.root, {"fleet.get_agent"}, live=True), {"fleet.get_agent"})
        self.rows[0]["wrapper"] = "fleet.agent"
        (self.root / "tests/live.rs").write_text("")
        content = report(self.root, self.metadata, inventory(self.spec), self.rows)
        self.assertIn("| `fleet.agent` | `get-agent` | `GET /api/fleet/agents/{agentId}` | unreviewed | - |", content)

    def test_reviewed_live_outcomes_require_a_scenario_and_call(self):
        evidence = {"outcome": "rejection", "test": "live.rs:container_upgrade"}
        self.rows[0]["live_evidence"] = evidence
        source = self.root / "tests/live.rs"
        source.write_text("async fn container_upgrade() { client.fleet().agent(id).send().await.unwrap_err(); }")
        validate(self.root, inventory(self.spec), self.rows)
        content = report(self.root, self.metadata, inventory(self.spec), self.rows)
        self.assertIn('[rejection](../tests/live.rs "container_upgrade")', content)
        evidence["outcome"] = "success"
        self.assertIn('[success](../tests/live.rs "container_upgrade")', report(self.root, self.metadata, inventory(self.spec), self.rows))
        evidence["test"] = "live.rs:missing"
        with self.assertRaisesRegex(ValueError, "Missing live scenario"):
            validate(self.root, inventory(self.spec), self.rows)
        evidence["test"] = "live.rs:container_upgrade"
        source.write_text("async fn container_upgrade() {}")
        with self.assertRaisesRegex(ValueError, "No live call"):
            validate(self.root, inventory(self.spec), self.rows)

    def test_agent_policy_edit_helper_counts_as_an_update_call(self):
        (self.root / "tests/live.rs").write_text("client.fleet().edit_agent_policy(&edit);")
        self.assertEqual(
            called(self.root, {"fleet.update_agent_policy"}, live=True),
            {"fleet.update_agent_policy"},
        )


if __name__ == "__main__":
    unittest.main()
