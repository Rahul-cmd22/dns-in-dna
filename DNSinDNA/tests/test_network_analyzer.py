import unittest
import socket
from unittest.mock import Mock, patch

from app.analyzers.network_analyzer import _readable_utc_offset, analyze_network


class NetworkAnalyzerTests(unittest.TestCase):
    def test_utc_offset_is_explained_in_human_form(self):
        display, explanation = _readable_utc_offset("+0530")
        self.assertEqual(display, "UTC+05:30")
        self.assertIn("5 hours and 30 minutes ahead", explanation)

    @patch("app.analyzers.network_analyzer.requests.get")
    @patch("app.analyzers.network_analyzer.socket.gethostbyaddr")
    def test_public_location_is_never_labelled_as_website_address(self, reverse, request):
        reverse.side_effect = socket.herror()
        response = Mock()
        response.json.return_value = {
            "city": "Paris", "region": "Ile-de-France", "country_name": "France",
            "asn": "AS16509", "org": "Amazon AWS", "timezone": "Europe/Paris",
            "utc_offset": "+0100", "latitude": 48.8, "longitude": 2.3,
        }
        request.return_value = response
        findings, warnings = analyze_network(["17.253.144.10"])
        labels = {item.label: item.value for item in findings}
        self.assertIn("not website address", next(label for label in labels if "location" in label.lower()))
        self.assertEqual(labels["Website organization's physical location"], "Cannot be determined from DNS/IP alone")
        self.assertEqual(labels["Likely network role"], "Likely cloud, hosting, or CDN infrastructure")
        self.assertIn("UTC+01:00", labels["Timezone details"])
        self.assertIn("France", labels["Timezone details"])
        self.assertEqual(warnings, [])

    @patch("app.analyzers.network_analyzer.requests.get")
    @patch("app.analyzers.network_analyzer.socket.gethostbyaddr")
    def test_private_address_never_uses_public_geolocation(self, reverse, request):
        reverse.return_value = ("router.local", [], ["192.168.1.1"])
        findings, warnings = analyze_network(["192.168.1.1"])
        values = {item.label: item.value for item in findings}
        self.assertEqual(values["Address scope"], "Private")
        self.assertEqual(values["Public geolocation"], "Not applicable")
        self.assertEqual(warnings, [])
        request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
