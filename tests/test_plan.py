import unittest

from whitehat_mcp import plan


class PlanTests(unittest.TestCase):
    def test_web_target_plan_has_reasons(self):
        result = plan.build_plan("http://example.com", deep=True)
        tools = [step["tool"] for step in result["steps"]]
        self.assertIn("web_audit", tools)
        self.assertIn("vuln_scan", tools)
        self.assertIn("sql_injection_scan", tools)
        self.assertIn("port_scan", tools)
        self.assertTrue(all(step["reason"] for step in result["steps"]))
        self.assertTrue(result["human_approval_required"])
        for step in result["steps"]:
            self.assertIn("available", step)
            self.assertIn("requires_authorization", step)

    def test_deep_false_omits_deep_tools(self):
        narrow = plan.build_plan("http://example.com", deep=False)
        self.assertNotIn("sql_injection_scan", [step["tool"] for step in narrow["steps"]])

    def test_missing_tools_are_reported(self):
        result = plan.build_plan("http://example.com")
        self.assertIsInstance(result["missing_tools"], list)
