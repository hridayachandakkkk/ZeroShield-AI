import unittest
import tempfile
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))

from baseline import contaminated_event, training_status
from anomaly_detector import score, train


class BaselineTests(unittest.TestCase):
    def test_demo_and_suspicious_events_are_excluded(self):
        self.assertTrue(contaminated_event({"sourceKind": "DEMO", "payload": {}}))
        self.assertTrue(contaminated_event({"payload": {"knownMaliciousHash": True}}))
        self.assertFalse(contaminated_event({"sourceKind": "LIVE", "payload": {"cpuPercent": 20}}))

    def test_insufficient_training_data_is_explicit(self):
        events = [{"sourceKind": "LIVE", "payload": {"cpuPercent": 10}} for _ in range(99)]
        status = training_status(events)
        self.assertFalse(status["ready"])
        self.assertEqual(status["reason"], "insufficient_clean_history")

    def test_100_clean_events_enable_training(self):
        events = [{"sourceKind": "LIVE", "payload": {"cpuPercent": 10}} for _ in range(100)]
        status = training_status(events)
        self.assertTrue(status["ready"])

    def test_model_training_is_explicit_and_anomaly_scoring_is_not_a_probability(self):
        clean = [
            {"eventId": f"clean-{index}", "sourceKind": "LIVE", "payload": {
                "cpuPercent": 10,
                "memoryUsagePercent": 40,
                "diskUsagePercent": 30,
                "uptimeSeconds": 1000,
                "processCount": 50,
                "connectionCount": 5,
            }}
            for index in range(100)
        ]
        with tempfile.TemporaryDirectory() as directory:
            trained = train(clean, Path(directory))
            self.assertTrue(trained["modelReady"])
            scored = score(clean[:1], trained["modelPath"])
            self.assertTrue(scored["modelReady"])
            self.assertIn("anomalyDetected", scored["results"][0])


if __name__ == "__main__":
    unittest.main()
