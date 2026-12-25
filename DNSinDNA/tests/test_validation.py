import unittest

from app.validation import ValidationError, validate_target


class ValidationTests(unittest.TestCase):
    def test_domain_defaults_to_https(self):
        target = validate_target("example.com")
        self.assertEqual(target.hostname, "example.com")
        self.assertEqual(target.url, "https://example.com/")

    def test_url_keeps_path_and_query(self):
        target = validate_target("http://example.com/docs?q=1#part")
        self.assertEqual(target.url, "http://example.com/docs?q=1")

    def test_rejects_unsupported_scheme(self):
        with self.assertRaises(ValidationError):
            validate_target("ftp://example.com")

    def test_rejects_empty_input(self):
        with self.assertRaises(ValidationError):
            validate_target("   ")

    def test_private_ip_is_supported(self):
        target = validate_target("192.168.1.1")
        self.assertTrue(target.allow_private)
        self.assertEqual(target.hostname, "192.168.1.1")

    def test_single_label_intranet_name_is_supported(self):
        target = validate_target("intranet")
        self.assertEqual(target.hostname, "intranet")


if __name__ == "__main__":
    unittest.main()
