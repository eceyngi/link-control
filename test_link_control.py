"""Calistirma: python -m unittest -v   (internet gerekmez)"""
import os, unittest
for k in ("SAFE_BROWSING_KEY", "CHECK_SERVER"):
    os.environ.pop(k, None)
from link_control import check, public

class LinkTests(unittest.TestCase):
    def test_lookalikes(self):
        for url in ("https://yuutube.com", "https://paypa1.com", "https://arnazon.com",
                    "https://instagram.com.evil.io/x"):
            self.assertEqual(check(url)["verdict"], "Şüpheli", url)

    def test_real_sites_are_not_flagged(self):
        for url in ("https://www.youtube.com/", "https://m.youtube.com/", "https://www.paypal.com/",
                    "https://www.google.com.tr/", "https://github.com/"):
            self.assertEqual(check(url)["reasons"], [], url)

    def test_warning_signs(self):
        for url in ("http://example.org", "https://a@example.org", "https://93.184.216.34/", "https://bit.ly/x"):
            self.assertEqual(check(url)["verdict"], "Şüpheli", url)

    def test_invalid(self):
        for url in ("javascript:alert(1)", "file:///etc/passwd", "hello", ""):
            self.assertEqual(check(url)["verdict"], "Geçersiz link", url)

    def test_private_network_blocked(self):
        for url in ("http://127.0.0.1:8000", "http://192.168.1.1", "http://169.254.169.254"):
            self.assertFalse(public(url), url)

    def test_only_allowed_content_is_embedded(self):
        self.assertIn("youtube-nocookie", check("https://youtu.be/dQw4w9WgXcQ")["embed"])
        self.assertIsNone(check("https://example.org")["embed"])

if __name__ == "__main__":
    unittest.main()
