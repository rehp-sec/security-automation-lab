import json
import unittest
from pathlib import Path

from policy import priority
from reconcile import review

BASE = dict(kev=False, cvss=6, epss=0.04)


class PolicyTests(unittest.TestCase):
    def test_confirmed_signal_takes_precedence(self):
        self.assertEqual(priority({"kev": True}), "expedite")

    def test_boundaries(self):
        for change in ({"cvss": 9}, {"epss": 0.5}):
            self.assertEqual(priority(dict(BASE, **change)), "investigate")

    def test_untrusted_numbers(self):
        for value in (-1, True, None, "0", float("nan"), 1.1):
            self.assertEqual(priority(dict(BASE, epss=value)), "needs_context")

    def test_missing_kev_is_unknown(self):
        self.assertEqual(priority(dict(BASE, kev=None)), "needs_context")

    def test_routine(self):
        self.assertEqual(priority(BASE), "routine")


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = json.loads(Path(__file__).with_name("events.json").read_text())

    def test_provenance(self):
        queue = review(self.snapshot)["queue"]
        self.assertEqual(len(queue), 5)
        self.assertEqual(queue[0]["sources"], ["endpoint", "inventory"])
        self.assertEqual([r["action"] for r in queue],
                         ["expedite", "investigate", "needs_context", "needs_context", "routine"])

    def test_replay_and_reverse_order(self):
        original = review(self.snapshot)
        self.snapshot["endpoint"] *= 2
        self.snapshot["endpoint"].reverse()
        self.assertEqual(review(self.snapshot), original)

    def test_different_devices_stay_separate(self):
        self.snapshot["endpoint"].append({"device": "demo-z", "issue": "DEMO-01"})
        self.assertEqual(len(review(self.snapshot)["queue"]), 6)

    def test_unrelated_fields_are_dropped(self):
        event = self.snapshot["endpoint"][0]
        event["notes"] = "discard_this"
        self.assertNotIn("discard_this", json.dumps(review(self.snapshot)))

    def test_malformed_events_are_counted(self):
        self.snapshot["endpoint"] += [None, {}, {"device": " ", "issue": "DEMO-99"}]
        self.assertEqual(review(self.snapshot)["rejected"], 3)
