import unittest

from services.parser import parse_report, normalize_severity, normalize_confidence
from services.analyzer import analyze_findings, calculate_risk_score, build_duplicate_key


class ParserTests(unittest.TestCase):
    def test_valid_report_normalizes_fields(self):
        parsed = parse_report({"findings": [{"title": "  XSS  ", "severity": "HIGH", "confidence": 1.2, "asset": "site", "evidence": "evidence"}]})
        self.assertEqual(parsed[0]["title"], "XSS")
        self.assertEqual(parsed[0]["severity"], "high")
        self.assertEqual(parsed[0]["confidence"], 1.0)

    def test_rejects_invalid_report_shape(self):
        with self.assertRaises(ValueError):
            parse_report([])
        with self.assertRaises(ValueError):
            parse_report({"findings": "not a list"})
        with self.assertRaises(ValueError):
            parse_report({"findings": [{"severity": "high"}]})

    def test_unknown_severity_and_bad_confidence_are_safe_defaults(self):
        self.assertEqual(normalize_severity("urgent"), "informational")
        self.assertIsNone(normalize_confidence("not numeric"))
        self.assertEqual(normalize_confidence(-2), 0.0)

    def test_import_limits_reject_large_reports_and_fields(self):
        with self.assertRaises(ValueError):
            parse_report({"findings": [{}] * 501})
        with self.assertRaises(ValueError):
            parse_report({"findings": [{"title": "ok", "evidence": "e" * 20001}]})


class DeterministicAnalysisTests(unittest.TestCase):
    def test_risk_score_is_bounded_and_deterministic(self):
        a = calculate_risk_score("critical", 1, 1, "asset")
        b = calculate_risk_score("critical", 1, 1, "asset")
        self.assertEqual(a, b)
        self.assertLessEqual(a, 100)
        self.assertGreaterEqual(a, 0)

    def test_duplicate_key_normalizes_case_and_whitespace(self):
        self.assertEqual(build_duplicate_key(" SQL   Injection ", "https://host"), build_duplicate_key("sql injection", "https://host"))

    def test_analysis_adds_priority_fields(self):
        normalized = parse_report({"findings": [{"title": "test", "severity": "high", "confidence": .9, "evidence": "long evidence text", "description": "details", "asset": "host"}]})
        result = analyze_findings(normalized)[0]
        self.assertIn("risk_score", result)
        self.assertIn("priority", result)
        self.assertIn("duplicate_key", result)


if __name__ == "__main__":
    unittest.main()


class ReleaseRegressionTests(unittest.TestCase):
    def test_demo_load_route_removed(self):
        from pathlib import Path
        import ast
        app_source = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
        tree = ast.parse(app_source)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    if isinstance(decorator, ast.Call) and getattr(decorator.func, "attr", None) == "route":
                        self.assertNotEqual(node.name, "load_demo_report")
                        route_args = decorator.args
                        if route_args and isinstance(route_args[0], ast.Constant):
                            self.assertNotEqual(route_args[0].value, "/reports/demo")

    def test_upload_template_has_no_demo_loader(self):
        from pathlib import Path
        templates = Path(__file__).resolve().parents[1] / "templates"
        for name in ("upload.html", "reports.html"):
            template = (templates / name).read_text(encoding="utf-8")
            self.assertNotIn("load_demo_report", template)
            self.assertNotIn("Load Demo Report", template)
        reports_template = (templates / "reports.html").read_text(encoding="utf-8")
        self.assertNotIn("load the built-in demonstration", reports_template.lower())

    def test_finding_get_route_does_not_run_local_ai(self):
        from pathlib import Path
        import ast
        app_source = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
        tree = ast.parse(app_source)
        view = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "view_finding")
        calls = [node for node in ast.walk(view) if isinstance(node, ast.Call)]
        self.assertFalse(any(isinstance(call.func, ast.Name) and call.func.id == "analyze_finding" for call in calls))

    def test_verification_submission_does_not_run_local_ai(self):
        from pathlib import Path
        import ast
        app_source = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
        tree = ast.parse(app_source)
        submit = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "submit_verification")
        calls = [node for node in ast.walk(submit) if isinstance(node, ast.Call)]
        self.assertFalse(any(isinstance(call.func, ast.Name) and call.func.id == "analyze_finding" for call in calls))
