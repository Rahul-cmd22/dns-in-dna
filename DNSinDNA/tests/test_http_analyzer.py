import unittest
from unittest.mock import Mock, patch

import requests

from app.analyzers.http_analyzer import analyze_http


def fake_response(url, status=200, history=None):
    response = Mock()
    response.url = url
    response.status_code = status
    response.history = history or []
    response.headers = {"Content-Type": "text/html", "Server": "Example"}
    return response


class HttpAnalyzerTests(unittest.TestCase):
    @patch("app.analyzers.http_analyzer.requests.get")
    def test_https_response_is_reported(self, get):
        get.return_value = fake_response("https://example.com/")
        findings, context, warnings = analyze_http("https://example.com/")
        values = {item.label: item.value for item in findings}
        self.assertEqual(values["HTTPS availability"], "Available and observed")
        self.assertIn("requested resource was not found", values["404 Not Found"].lower())
        self.assertEqual(context["redirects"], 0)
        self.assertEqual(warnings, [])

    @patch("app.analyzers.http_analyzer.requests.get")
    def test_http_input_receives_independent_https_probe(self, get):
        get.side_effect = [
            fake_response("http://example.com/"),
            fake_response("https://example.com/", 204),
        ]
        findings, _, _ = analyze_http("http://example.com/")
        values = {item.label: item.value for item in findings}
        self.assertIn("returned HTTP 204", values["HTTPS availability"])
        self.assertEqual(get.call_count, 2)

    @patch("app.analyzers.http_analyzer.requests.get")
    def test_timeout_becomes_availability_note(self, get):
        get.side_effect = requests.exceptions.Timeout()
        findings, context, warnings = analyze_http("https://example.com/")
        self.assertEqual(findings, [])
        self.assertEqual(context, {})
        self.assertIn("timed out", warnings[0])


if __name__ == "__main__":
    unittest.main()
