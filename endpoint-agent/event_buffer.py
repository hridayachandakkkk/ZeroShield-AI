import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path


class EventBufferFullError(RuntimeError):
    pass


class EventBuffer:
    def __init__(self, path, max_events=5000, encrypt=None, decrypt=None):
        if encrypt is None or decrypt is None:
            raise ValueError("Event encryption and decryption functions are required.")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_events = max(1, int(max_events))
        self.encrypt = encrypt
        self.decrypt = decrypt
        with self._connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_events (
                    event_id TEXT PRIMARY KEY,
                    payload BLOB NOT NULL,
                    queued_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS pending_events_queued_at ON pending_events(queued_at)"
            )

    def _connect(self):
        connection = sqlite3.connect(str(self.path), timeout=10)
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def count(self):
        with self._connection() as connection:
            return connection.execute("SELECT COUNT(*) FROM pending_events").fetchone()[0]

    def enqueue_many(self, events):
        if not events:
            return 0
        inserted = 0
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            new_events = []
            seen = set()
            for item in events:
                event_id = item.get("eventId")
                if not isinstance(event_id, str) or not event_id:
                    raise ValueError("Buffered events require a unique eventId.")
                if event_id in seen:
                    raise ValueError("An event batch contains duplicate event IDs.")
                seen.add(event_id)
                exists = connection.execute(
                    "SELECT 1 FROM pending_events WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
                if not exists:
                    new_events.append(item)

            queued = connection.execute(
                "SELECT COUNT(*) FROM pending_events"
            ).fetchone()[0]
            if queued + len(new_events) > self.max_events:
                raise EventBufferFullError(
                    "The encrypted event buffer is full; pending events were retained."
                )

            for item in new_events:
                encoded = json.dumps(item, separators=(",", ":"), ensure_ascii=False)
                if len(encoded.encode("utf-8")) > 44 * 1024:
                    raise ValueError("An endpoint event exceeds the local buffer size limit.")
                connection.execute(
                    "INSERT INTO pending_events (event_id, payload) VALUES (?, ?)",
                    (item["eventId"], self.encrypt(encoded)),
                )
                inserted += 1
        return inserted

    def peek(self, limit=100, max_bytes=48 * 1024):
        rows = []
        total_bytes = 2
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT event_id, payload FROM pending_events ORDER BY queued_at, rowid LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        events = []
        for event_id, encrypted in rows:
            item = json.loads(self.decrypt(bytes(encrypted)))
            encoded_size = len(json.dumps(item, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
            if events and total_bytes + encoded_size + 1 > max_bytes:
                break
            if encoded_size + 2 > max_bytes:
                raise ValueError("A buffered endpoint event exceeds the upload size limit.")
            if item.get("eventId") != event_id:
                raise ValueError("A buffered endpoint event failed its integrity check.")
            events.append(item)
            total_bytes += encoded_size + 1
        return events

    def acknowledge(self, event_ids):
        ids = list(dict.fromkeys(event_ids))
        if not ids:
            return 0
        deleted = 0
        with self._connection() as connection:
            for offset in range(0, len(ids), 500):
                batch = ids[offset:offset + 500]
                cursor = connection.execute(
                    "DELETE FROM pending_events WHERE event_id IN ({})".format(
                        ",".join("?" for _ in batch)
                    ),
                    batch,
                )
                deleted += cursor.rowcount
        return deleted
