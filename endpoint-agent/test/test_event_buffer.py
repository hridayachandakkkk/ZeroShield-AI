import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from event_buffer import EventBuffer, EventBufferFullError
from agent import _flush_event_buffer
import requests


def encrypt(value):
    return b"encrypted:" + value.encode("utf-8")


def decrypt(value):
    prefix = b"encrypted:"
    if not value.startswith(prefix):
        raise ValueError("invalid test ciphertext")
    return value[len(prefix):].decode("utf-8")


class EventBufferTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.path = Path(self.temporary.name) / "events.sqlite3"

    def tearDown(self):
        self.temporary.cleanup()

    def create_buffer(self, maximum=3):
        return EventBuffer(self.path, maximum, encrypt=encrypt, decrypt=decrypt)

    def test_persists_encrypted_events_until_backend_acknowledgement(self):
        buffer = self.create_buffer()
        event = {"eventId": "event-1", "payload": {"processId": 10}}

        self.assertEqual(buffer.enqueue_many([event]), 1)
        self.assertEqual(buffer.enqueue_many([event]), 0)
        self.assertEqual(self.create_buffer().peek(), [event])
        self.assertEqual(buffer.acknowledge(["event-1"]), 1)
        self.assertEqual(buffer.count(), 0)

    def test_buffer_limit_is_reported_without_evicting_unacknowledged_events(self):
        buffer = self.create_buffer(maximum=1)
        first = {"eventId": "event-1", "payload": {}}
        second = {"eventId": "event-2", "payload": {}}
        buffer.enqueue_many([first])

        with self.assertRaises(EventBufferFullError):
            buffer.enqueue_many([second])

        self.assertEqual(buffer.peek(), [first])

    def test_rejects_duplicate_ids_in_one_batch_and_oversized_events(self):
        buffer = self.create_buffer()
        event = {"eventId": "event-1", "payload": {}}
        with self.assertRaises(ValueError):
            buffer.enqueue_many([event, event])
        with self.assertRaises(ValueError):
            buffer.enqueue_many([{"eventId": "large", "payload": {"value": "x" * (49 * 1024)}}])
        self.assertEqual(buffer.count(), 0)

    def test_backend_outage_retains_events_until_a_complete_acknowledgement(self):
        buffer = self.create_buffer()
        item = {"eventId": "offline-event", "payload": {"processId": 10}}
        buffer.enqueue_many([item])

        with patch("agent.requests.post", side_effect=requests.ConnectionError()), \
                patch("agent.time.sleep"):
            with self.assertRaises(RuntimeError):
                _flush_event_buffer(buffer, "https://example.test/api", "credential", {
                    "requestTimeoutSeconds": 1
                })
        self.assertEqual(buffer.peek(), [item])

        response = requests.Response()
        response.status_code = 202
        response._content = b'{"accepted":1,"duplicates":0}'
        with patch("agent.requests.post", return_value=response):
            self.assertEqual(_flush_event_buffer(buffer, "https://example.test/api", "credential", {
                "requestTimeoutSeconds": 1
            }), 1)
        self.assertEqual(buffer.count(), 0)


if __name__ == "__main__":
    unittest.main()
