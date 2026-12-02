"""Verify local demo server creates only temporary fictitious accounts."""
from pathlib import Path
import ipaddress
import tempfile
import unittest

import server as app
from scripts.demo_server import DEMO_USERS, seed_demo, configure_network


class DemoServerTests(unittest.TestCase):
    def test_insecure_public_and_wildcard_binds_are_rejected(self):
        for addr in ("0.0.0.0", "8.8.8.8", "2001:4860:4860::8888"):
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                configure_network(addr)
        with self.assertRaises(ValueError):
            configure_network("192.168.1.23")
        with self.assertRaises(ValueError):
            configure_network("192.168.1.23", "0.0.0.0/0", "cert.pem", "key.pem")
        with self.assertRaises(ValueError):
            configure_network("192.168.1.23", "192.168.2.0/24", "cert.pem", "key.pem")
        with self.assertRaises(ValueError):
            configure_network("127.0.0.1", "192.168.1.0/24")

    def test_private_wlan_requires_tls_and_restricts_client_cidr(self):
        originals = (app.SECURE_COOKIES, app.UNI_NETWORKS,
                     app.TRUSTED_PROXY_NETWORKS, app.REQUIRE_ADMIN_MFA)
        try:
            self.assertTrue(configure_network(
                "192.168.1.23", "192.168.1.0/24", "cert.pem", "key.pem"))
            self.assertTrue(app.SECURE_COOKIES)
            self.assertTrue(any(ipaddress.ip_address("192.168.1.50") in n
                                for n in app.UNI_NETWORKS))
            self.assertFalse(any(ipaddress.ip_address("8.8.8.8") in n
                                 for n in app.UNI_NETWORKS))
            self.assertFalse(configure_network("127.0.0.1"))
            self.assertFalse(app.SECURE_COOKIES)
        finally:
            (app.SECURE_COOKIES, app.UNI_NETWORKS,
             app.TRUSTED_PROXY_NETWORKS, app.REQUIRE_ADMIN_MFA) = originals

    def test_five_accounts_are_fictitious_and_not_reinitialized(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_dir, old_db = app.DATA_DIR, app.DB_PATH
            try:
                app.DATA_DIR = Path(tmp)
                app.DB_PATH = app.DATA_DIR / "demo-test.sqlite3"
                credentials = seed_demo()
                self.assertEqual(len(credentials), 5)
                self.assertTrue(all(email.endswith("@example.invalid")
                                    for _, email, _ in credentials))
                with app.conn() as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM users").fetchone()[0], 5)
                    self.assertEqual(db.execute("SELECT count(*) FROM shifts").fetchone()[0], 0)
                    self.assertEqual(db.execute("SELECT count(*) FROM users WHERE role='admin'").fetchone()[0], 1)
                with self.assertRaises(RuntimeError):
                    seed_demo()
            finally:
                app.DATA_DIR, app.DB_PATH = old_dir, old_db


if __name__ == "__main__":
    unittest.main()
