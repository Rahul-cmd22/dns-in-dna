import unittest

from app.analyzers.anatomy_analyzer import analyze_anatomy
from app.validation import validate_target


class AnatomyTests(unittest.TestCase):
    def test_explains_url_and_ipv4_parts(self):
        findings = analyze_anatomy(
            validate_target("https://www.example.com/docs?q=dns"),
            ["93.184.216.34"],
        )
        values = {finding.label: finding for finding in findings}
        self.assertEqual(values["URL scheme"].value, "HTTPS")
        self.assertEqual(values["URL path"].value, "/docs")
        self.assertIn("Octet 1: 93", values["IPv4 anatomy — 93.184.216.34"].value)
        self.assertIn("does not stand for a country", values["IPv4 anatomy — 93.184.216.34"].learning_note)

    def test_domain_is_explained_right_to_left(self):
        findings = analyze_anatomy(validate_target("sub.example.com"), [])
        domain = next(item for item in findings if item.label == "Domain labels")
        self.assertIn("com ← example ← sub", domain.how_to_read)

    def test_ipv6_expands_groups_without_claiming_geography(self):
        findings = analyze_anatomy(validate_target("example.com"), [], ["2001:db8::1"])
        item = next(value for value in findings if value.label.startswith("IPv6 anatomy"))
        self.assertIn("Group 8: 0001", item.value)
        self.assertIn("No single group reliably denotes a country", item.learning_note)


if __name__ == "__main__":
    unittest.main()
