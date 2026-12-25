import unittest
from unittest.mock import patch

import dns.resolver

from app.analyzers.dns_analyzer import analyze_dns


class DnsAnalyzerTests(unittest.TestCase):
    def test_literal_private_ip_is_preserved_without_dns_query(self):
        findings, timing, ipv4, ipv6, warnings = analyze_dns("127.0.0.1")
        values = {item.label: item.value for item in findings}
        self.assertEqual(values["A record"], "127.0.0.1")
        self.assertEqual(ipv4, ["127.0.0.1"])
        self.assertEqual(ipv6, [])
        self.assertEqual(timing, 0.0)
        self.assertEqual(warnings, [])

    @patch("app.analyzers.dns_analyzer.dns.resolver.resolve")
    def test_no_answer_is_not_described_as_confirmed_absence(self, resolve):
        resolve.side_effect = dns.resolver.NoAnswer()
        findings, _, ipv4, ipv6, warnings = analyze_dns("example.com")
        self.assertEqual(len(findings), 6)
        self.assertTrue(all(item.value == "Not observed" for item in findings))
        self.assertTrue(all("different from proving" in item.learning_note for item in findings))
        self.assertEqual(ipv4, [])
        self.assertEqual(ipv6, [])
        self.assertEqual(warnings, [])


if __name__ == "__main__":
    unittest.main()
