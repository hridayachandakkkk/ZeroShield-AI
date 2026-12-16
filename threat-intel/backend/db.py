"""SQLite persistence helpers for collected threat intelligence."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator


def _database_path() -> Path:
    """Return the configured SQLite database path."""
    return Path(os.getenv("THREAT_INTEL_DB_PATH", "threat-intel.db")).expanduser()


def _connect() -> sqlite3.Connection:
    """Open a row-aware SQLite connection with a bounded lock wait."""
    path = _database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


@contextmanager
def _connection() -> Iterator[sqlite3.Connection]:
    """Commit or roll back an operation, then always close its connection."""
    connection = _connect()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def init_db() -> None:
    """Create the threat and metadata tables and their query indexes."""
    with _connection() as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                type TEXT NOT NULL CHECK (type IN ('vulnerability', 'news', 'ioc')),
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                published TEXT,
                url TEXT NOT NULL DEFAULT '',
                tags TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                UNIQUE (source, type, title, url)
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_threats_type_published "
            "ON threats (type, published DESC)"
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )


def save_threats(threats: Iterable[dict[str, Any]]) -> int:
    """Insert new threat records without duplicating previously collected data."""
    now = datetime.now(timezone.utc).isoformat()
    rows = [
        (
            item["source"],
            item["type"],
            item["title"],
            item["severity"],
            item.get("published"),
            item.get("url", ""),
            item.get("tags", ""),
            now,
        )
        for item in threats
    ]
    if not rows:
        return 0

    with _connection() as connection:
        cursor = connection.executemany(
            """
            INSERT OR IGNORE INTO threats
                (source, type, title, severity, published, url, tags, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        return cursor.rowcount


def query_threats(threat_type: str | None, limit: int = 50) -> list[dict[str, Any]]:
    """Return recent threats, optionally filtered by their validated type."""
    with _connection() as connection:
        if threat_type:
            rows = connection.execute(
                """
                SELECT id, source, type, title, severity, published, url, tags
                FROM threats
                WHERE type = ?
                ORDER BY COALESCE(published, '') DESC, id DESC
                LIMIT ?
                """,
                (threat_type, limit),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT id, source, type, title, severity, published, url, tags
                FROM threats
                ORDER BY COALESCE(published, '') DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [dict(row) for row in rows]


def get_stats() -> dict[str, Any]:
    """Return dashboard counts and the most recent completed collection time."""
    now = datetime.now(timezone.utc)
    today = now.date().isoformat()
    seven_days_ago = (now.date() - timedelta(days=6)).isoformat()
    with _connection() as connection:
        exploited = connection.execute(
            """
            SELECT COUNT(*) AS count
            FROM threats
            WHERE type = 'vulnerability' AND published >= ?
            """,
            (seven_days_ago,),
        ).fetchone()["count"]
        ransomware = connection.execute(
            """
            SELECT COUNT(*) AS count
            FROM threats
            WHERE type = 'vulnerability'
              AND (',' || lower(tags) || ',') LIKE ?
            """,
            ("%,ransomware,%",),
        ).fetchone()["count"]
        news_today = connection.execute(
            """
            SELECT COUNT(*) AS count
            FROM threats
            WHERE type = 'news' AND published >= ?
            """,
            (today,),
        ).fetchone()["count"]
        last_updated_row = connection.execute(
            "SELECT value FROM metadata WHERE key = 'last_updated'"
        ).fetchone()

    return {
        "exploited_vulnerabilities_7d": exploited,
        "ransomware_linked": ransomware,
        "news_today": news_today,
        "last_updated": last_updated_row["value"] if last_updated_row else None,
    }


def mark_collection_complete() -> str:
    """Record the UTC completion time of a full collector cycle."""
    completed_at = datetime.now(timezone.utc).isoformat()
    with _connection() as connection:
        connection.execute(
            """
            INSERT INTO metadata (key, value)
            VALUES ('last_updated', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (completed_at,),
        )
    return completed_at
