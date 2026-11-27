#!/usr/bin/env python3
"""HuntSeeker test suite — stdlib unittest only.

Run:  python3 -m unittest discover -v
      (or) python3 test_huntseeker.py

Lab-app tests start the real lab server on 127.0.0.1 with an ephemeral
port and run the real deterministic checks against it. Nothing here
touches a real website.
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import huntseeker
from lab_app import LabHandler

BASE = os.path.dirname(os.path.abspath(__file__))


class LabServerMixin:
    """Start the lab app on an ephemeral localhost port for one test class."""

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), LabHandler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()


class TestSkillLibrary(unittest.TestCase):
    def test_skill_count(self):
        skills = huntseeker.load_skills()
        self.assertEqual(len(skills), 22, "expected 22 skill files")

    def test_every_skill_has_required_fields(self):
        required_sections = ("Purpose", "When to use", "Steps", "Validation", "Fix guidance")
        for skill in huntseeker.load_skills():
            for field in ("id", "name", "class", "cwe"):
                self.assertTrue(skill.get(field), f"{skill.get('_file')}: missing {field}")
            for section in required_sections:
                self.assertIn(section, skill["_body"],
                              f"{skill.get('id')}: missing section '{section}'")

    def test_skill_ids_unique(self):
        ids = [s["id"] for s in huntseeker.load_skills()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_ad_skills_present(self):
        ad = [s for s in huntseeker.load_skills() if s.get("class") == "ad"]
        self.assertGreaterEqual(len(ad), 5, "expected >= 5 AD / post-exploit skills")
        names = " ".join(s["name"] for s in ad).lower()
        for keyword in ("kerberoast", "dcsync", "mapping", "privilege", "persistence"):
            self.assertIn(keyword, names, f"AD bundle missing '{keyword}' skill")

    def test_list_filter_by_class(self):
        xss = huntseeker.list_skills("xss")
        self.assertEqual(len(xss), 1)
        self.assertEqual(xss[0]["id"], "HS-SK-03")
        self.assertEqual(huntseeker.list_skills("no-such-class"), [])


class TestPatterns(unittest.TestCase):
    def test_pattern_count_and_fields(self):
        patterns = huntseeker.load_patterns()
        self.assertGreaterEqual(len(patterns), 25, "expected >= 25 patterns")
        for p in patterns:
            for field in ("id", "name", "class", "cwe", "severity", "fix"):
                self.assertTrue(p.get(field), f"{p.get('id')}: missing {field}")
            self.assertIn(p["severity"],
                          ("Critical", "High", "Medium", "Low", "Informational"))

    def test_pattern_ids_unique(self):
        ids = [p["id"] for p in huntseeker.load_patterns()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_match_patterns_detects_xss_signature(self):
        body = "<html><body><script>alert(1)</script></body></html>"
        hits = huntseeker.match_patterns(body)
        self.assertTrue(any(h["id"] == "HS-PAT-001" for h in hits))

    def test_match_patterns_detects_sql_error(self):
        hits = huntseeker.match_patterns("You have an error in your SQL syntax near 'x'")
        self.assertTrue(any(h["id"] == "HS-PAT-002" for h in hits))

    def test_match_patterns_clean_on_benign_text(self):
        hits = huntseeker.match_patterns("<html><body>Hello, world.</body></html>")
        self.assertEqual(hits, [])


class TestValidationGate(unittest.TestCase):
    def _finding(self, **gate):
        base = {key: True for key, _q in huntseeker.GATE_QUESTIONS}
        base.update(gate)
        return {"id": "HS-TEST", "title": "Test finding", "gate": base}

    def test_gate_has_seven_questions(self):
        self.assertEqual(len(huntseeker.GATE_QUESTIONS), 7)

    def test_full_gate_passes(self):
        passed, answers = huntseeker.validate_finding(self._finding())
        self.assertTrue(passed)
        self.assertTrue(all(ok for _k, _q, ok in answers))

    def test_one_no_answer_fails(self):
        passed, _answers = huntseeker.validate_finding(self._finding(in_scope=False))
        self.assertFalse(passed)

    def test_empty_gate_fails(self):
        passed, _answers = huntseeker.validate_finding({"id": "X", "title": "Y", "gate": {}})
        self.assertFalse(passed)

    def test_missing_gate_key_fails(self):
        passed, _answers = huntseeker.validate_finding({"id": "X", "title": "Y"})
        self.assertFalse(passed)

    def test_validate_findings_summary(self):
        results = huntseeker.validate_findings(
            [self._finding(), self._finding(real_impact=False)])
        self.assertEqual(len(results), 2)
        self.assertTrue(results[0]["passed"])
        self.assertFalse(results[1]["passed"])


class TestReport(unittest.TestCase):
    def test_report_contains_disclaimer_and_finding(self):
        findings = [{
            "id": "HS-XSS-REFLECTED", "title": "Reflected XSS candidate",
            "class": "xss", "cwe": "CWE-79", "severity": "High",
            "url": "http://127.0.0.1:8765/search", "evidence": "payload reflected",
            "fix": "Encode output.", "validated": True,
        }]
        text = huntseeker.render_report(findings, target="http://127.0.0.1:8765/")
        self.assertIn(huntseeker.DISCLAIMER, text)
        self.assertIn("Reflected XSS candidate", text)
        self.assertIn("High: 1", text)
        self.assertIn("CWE-79", text)

    def test_report_empty_findings(self):
        text = huntseeker.render_report([])
        self.assertIn("No findings.", text)
        self.assertIn(huntseeker.DISCLAIMER, text)


class TestScaffold(unittest.TestCase):
    def test_scaffold_creates_structure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = huntseeker.scaffold_engagement("test-engagement",
                                                  target="http://127.0.0.1:8765/",
                                                  base_dir=tmp)
            for sub in ("recon", "findings", "evidence", "report"):
                self.assertTrue(os.path.isdir(os.path.join(root, sub)), sub)
            self.assertTrue(os.path.isfile(os.path.join(root, "scope.md")))
            template = os.path.join(root, "findings", "findings-template.json")
            with open(template, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(len(data), 1)
            self.assertEqual(len(data[0]["gate"]), 7)


class TestChecksAgainstLab(LabServerMixin, unittest.TestCase):
    def test_fetch_does_not_follow_redirects(self):
        status, headers, _body, _url = huntseeker.fetch(
            f"{self.base}/go?url=https://evil.example.com/")
        self.assertEqual(status, 302)
        self.assertIn("evil.example.com", headers.get("location", [""])[0])

    def test_missing_headers_found_on_root(self):
        findings, _notes = huntseeker.run_checks(self.base + "/", checks=["headers"])
        missing = {f["id"] for f in findings}
        self.assertIn("HS-HEADER-CONTENT-SECURITY-POLICY", missing)
        self.assertIn("HS-HEADER-X-FRAME-OPTIONS", missing)
        self.assertIn("HS-HEADER-X-CONTENT-TYPE-OPTIONS", missing)

    def test_reflected_xss_found_on_search(self):
        findings, _notes = huntseeker.run_checks(self.base + "/search", checks=["reflected"])
        ids = {f["id"] for f in findings}
        self.assertIn("HS-XSS-REFLECTED", ids)
        xss = next(f for f in findings if f["id"] == "HS-XSS-REFLECTED")
        self.assertEqual(xss["cwe"], "CWE-79")
        self.assertEqual(xss["severity"], "High")

    def test_open_redirect_found_on_go(self):
        findings, _notes = huntseeker.run_checks(self.base + "/go", checks=["redirect"])
        ids = {f["id"] for f in findings}
        self.assertIn("HS-OPEN-REDIRECT", ids)

    def test_cookie_flags_found_on_set_cookie(self):
        findings, _notes = huntseeker.run_checks(self.base + "/set-cookie", checks=["cookies"])
        self.assertTrue(any(f["id"] == "HS-COOKIE-FLAGS" for f in findings))
        cookie_finding = next(f for f in findings if f["id"] == "HS-COOKIE-FLAGS")
        self.assertIn("HttpOnly", cookie_finding["title"])

    def test_safe_endpoint_is_clean(self):
        findings, _notes = huntseeker.run_checks(self.base + "/safe")
        ids = {f["id"] for f in findings}
        self.assertNotIn("HS-XSS-REFLECTED", ids)
        self.assertNotIn("HS-OPEN-REDIRECT", ids)
        self.assertNotIn("HS-HEADER-CONTENT-SECURITY-POLICY", ids)
        self.assertNotIn("HS-HEADER-X-FRAME-OPTIONS", ids)

    def test_error_disclosure_no_false_positive(self):
        findings, _notes = huntseeker.run_checks(self.base + "/", checks=["error"])
        self.assertEqual([f for f in findings if f["id"] == "HS-ERROR-DISCLOSURE"], [])

    def test_unreachable_target_reports_note(self):
        findings, notes = huntseeker.run_checks("http://127.0.0.1:1/")
        self.assertEqual(findings, [])
        self.assertTrue(any("Could not reach" in n for n in notes))

    def test_full_run_finds_multiple_classes(self):
        findings, _notes = huntseeker.run_checks(self.base + "/search")
        classes = {f["class"] for f in findings}
        self.assertIn("xss", classes)
        self.assertIn("security-misconfiguration", classes)


class TestOllamaOptional(unittest.TestCase):
    def test_ollama_available_returns_bool(self):
        self.assertIsInstance(huntseeker.ollama_available(timeout=1), bool)

    def test_ollama_explain_none_when_unavailable(self):
        if not huntseeker.ollama_available(timeout=1):
            finding = {"title": "Test", "cwe": "CWE-79", "severity": "High",
                       "evidence": "x", "fix": "y"}
            self.assertIsNone(huntseeker.ollama_explain(finding, timeout=2))


class TestCLI(unittest.TestCase):
    def _run_cli(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(BASE, "huntseeker.py"), *args],
            capture_output=True, text=True, timeout=60)

    def test_cli_list(self):
        result = self._run_cli("list")
        self.assertEqual(result.returncode, 0)
        self.assertIn("22 skill(s)", result.stdout)
        self.assertIn("Kerberoasting", result.stdout)
        self.assertIn("AUTHORIZED USE ONLY", result.stdout)

    def test_cli_list_filter(self):
        result = self._run_cli("list", "--class", "ad")
        self.assertEqual(result.returncode, 0)
        self.assertIn("5 skill(s)", result.stdout)

    def test_cli_no_args_shows_banner(self):
        result = self._run_cli()
        self.assertEqual(result.returncode, 0)
        self.assertIn("HuntSeeker", result.stdout)

    def test_cli_validate_pass_and_fail(self):
        good = [{"id": "HS-1", "title": "Good",
                 "gate": {k: True for k, _q in huntseeker.GATE_QUESTIONS}}]
        bad = [{"id": "HS-2", "title": "Bad",
                "gate": {k: False for k, _q in huntseeker.GATE_QUESTIONS}}]
        with tempfile.TemporaryDirectory() as tmp:
            good_path = os.path.join(tmp, "good.json")
            bad_path = os.path.join(tmp, "bad.json")
            for path, data in ((good_path, good), (bad_path, bad)):
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(data, fh)
            self.assertEqual(self._run_cli("validate", "--file", good_path).returncode, 0)
            result = self._run_cli("validate", "--file", bad_path)
            self.assertEqual(result.returncode, 1)
            self.assertIn("FAIL", result.stdout)

    def test_cli_scaffold(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                result = self._run_cli("scaffold", "--name", "demo-engagement")
            finally:
                os.chdir(cwd)
            self.assertEqual(result.returncode, 0)
            self.assertTrue(os.path.isdir(os.path.join(tmp, "demo-engagement", "recon")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
