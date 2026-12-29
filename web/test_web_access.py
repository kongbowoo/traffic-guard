import os
import unittest
from unittest.mock import patch
from email.message import Message
import server

class WebAccessTests(unittest.TestCase):
    def test_defaults(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(server, "deployment_config", None):
            self.assertEqual(server.web_config(), ("127.0.0.1", 8765, frozenset(("localhost:8765", "127.0.0.1:8765"))))

    def test_external(self):
        with patch.dict(os.environ, {"TG_WEB_BIND":"0.0.0.0", "TG_WEB_ALLOWED_HOSTS":"localhost,127.0.0.1,example.test"}, clear=True):
            bind, port, hosts = server.web_config()
            self.assertEqual(bind, "0.0.0.0")
            handler = object.__new__(server.Handler)
            handler.headers = Message()
            handler.headers["Host"] = "example.test:8765"
            with patch.object(server, "ALLOWED_HOSTS", hosts):
                self.assertTrue(handler.valid_host())
                handler.headers["Host"] = "evil.test:8765"
                self.assertFalse(handler.valid_host())

    def test_external_requires_allowlist(self):
        with patch.dict(os.environ, {"TG_WEB_BIND":"0.0.0.0"}, clear=True), patch.object(server, "deployment_config", None):
            with self.assertRaises(ValueError):
                server.web_config()
