import json
import os
import tempfile
import unittest

import alert_action_script as aas
import webhook_receiver as wr


class AlertActionTests(unittest.TestCase):
    def test_known_bad(self):
        payload = {"search_name": "Brute force", "sid": "1", "result": {"src_ip": "203.0.113.45"}}
        inc = aas.build_incident(payload, {"203.0.113.45"})
        self.assertTrue(inc["known_bad"])
        self.assertEqual(inc["severity"], "high")

    def test_invalid_ip(self):
        inc = aas.build_incident({"search_name": "x", "result": {"src_ip": "not-an-ip"}}, set())
        self.assertIsNone(inc["ip"])
        self.assertEqual(inc["severity"], "medium")

    def test_missing_result(self):
        inc = aas.build_incident({"search_name": "x"}, set())
        self.assertEqual(inc["result"], {})

    def test_write_incident(self):
        with tempfile.TemporaryDirectory() as d:
            path = aas.write_incident({"alert": "A/B c", "x": 1}, d)
            self.assertTrue(os.path.exists(path))
            self.assertEqual(json.load(open(path))["x"], 1)


class WebhookTests(unittest.TestCase):
    def test_secret(self):
        self.assertTrue(wr.secret_ok("abc", "abc"))
        self.assertFalse(wr.secret_ok("abd", "abc"))
        self.assertFalse(wr.secret_ok(None, "abc"))
        self.assertFalse(wr.secret_ok("", ""))

    def test_ticket_numbers(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(wr.make_ticket({"search_name": "a"}, d)["id"], "TKT-00001")
            self.assertEqual(wr.make_ticket({"search_name": "b"}, d)["id"], "TKT-00002")


if __name__ == "__main__":
    unittest.main()
