
import json
import secrets
import sqlite3
import time
import uuid

from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

HOST = "127.0.0.1"
PORT = 8000

DATA = Path(__file__).resolve().parent / "sentinel_data"
DB = DATA / "security.db"
KEY = DATA / "key.txt"


# ==============================
# DATABASE
# ==============================

def connect():
    db = sqlite3.connect(DB, timeout=5)
    db.row_factory = sqlite3.Row
    return db


def initialize():
    DATA.mkdir(exist_ok=True)

    if not KEY.exists():
        KEY.write_text(
            secrets.token_urlsafe(32),
            encoding="utf-8"
        )

    with closing(connect()) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                received_at REAL NOT NULL,
                source TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                metadata TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                username TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                evidence TEXT NOT NULL
            );
        """)


# ==============================
# EVENT VALIDATION
# ==============================

def validate(event):

    if not isinstance(event, dict):
        raise ValueError("Expected JSON object")

    for field in ("source", "asset_id", "event_type"):

        if (
            not isinstance(event.get(field), str)
            or not event[field].strip()
        ):
            raise ValueError(f"Invalid {field}")

    for field in (
        "username", "description", "event_id"
    ):
        if field in event:
            if not isinstance(event[field], str):
                raise ValueError(f"Invalid {field}")

    if event.get("severity", "info") not in (
        "info", "warning", "high", "critical"
    ):
        raise ValueError("Invalid severity")

    if not isinstance(event.get("metadata", {}), dict):
        raise ValueError("Invalid metadata")

    if event["event_type"] == "AUTHENTICATION_FAILED":
        if not event.get("username", "").strip():
            raise ValueError("Username required")


# ==============================
# SIEM CORRELATION ENGINE
# ==============================

def correlate(db, event, now, stamp):

    # R1: Five failed logins within 30 seconds

    if (
        event["source"] != "workstation"
        or event["event_type"] != "AUTHENTICATION_FAILED"
    ):
        return None

    asset = event["asset_id"]
    user = event["username"]

    rows = db.execute("""
        SELECT event_id FROM events

        WHERE source = 'workstation'
        AND event_type = 'AUTHENTICATION_FAILED'
        AND asset_id = ?
        AND username = ?
        AND received_at >= ?

        ORDER BY received_at
    """, (asset, user, now - 30)).fetchall()

    if len(rows) < 5:
        return None

    evidence = json.dumps([
        row["event_id"] for row in rows
    ])

    existing = db.execute("""
        SELECT incident_id FROM incidents

        WHERE rule_id = 'R1'
        AND asset_id = ?
        AND username = ?
        AND status = 'OPEN'
    """, (asset, user)).fetchone()

    if existing:

        db.execute("""
            UPDATE incidents
            SET evidence = ?
            WHERE incident_id = ?
        """, (
            evidence,
            existing["incident_id"]
        ))

        return existing["incident_id"]

    incident_id = str(uuid.uuid4())

    db.execute("""
        INSERT INTO incidents
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        incident_id,
        "R1",
        "Repeated authentication failures",
        asset,
        user,
        "high",
        "OPEN",
        stamp,
        evidence
    ))

    print(
        f"[ALERT] R1: Repeated login failures - {user}",
        flush=True
    )

    return incident_id


# ==============================
# EVENT INGESTION
# ==============================

def ingest(event):

    validate(event)

    now = time.time()

    stamp = datetime.fromtimestamp(
        now, timezone.utc
    ).isoformat()

    event_id = (
        event.get("event_id") or str(uuid.uuid4())
    )

    with closing(connect()) as db, db:

        result = db.execute("""
            INSERT INTO events
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT(event_id) DO NOTHING
        """, (
            event_id,
            stamp,
            now,
            event["source"],
            event["asset_id"],
            event["event_type"],
            event.get("username", ""),
            event.get("severity", "info"),
            event.get("description", ""),
            json.dumps(event.get("metadata", {}))
        ))

        if result.rowcount == 0:
            return {
                "event_id": event_id,
                "duplicate": True
            }

        incident_id = correlate(
            db, event, now, stamp
        )

    print(
        f"[EVENT] {event['source']} | "
        f"{event['event_type']}",
        flush=True
    )

    return {
        "event_id": event_id,
        "incident_id": incident_id,
        "duplicate": False
    }


# ==============================
# HTTP API SERVER
# ==============================

class Handler(BaseHTTPRequestHandler):

    def reply(self, status, data):

        body = json.dumps(data).encode("utf-8")

        self.send_response(status)

        self.send_header(
            "Content-Type", "application/json"
        )

        self.send_header(
            "Content-Length", str(len(body))
        )

        self.end_headers()
        self.wfile.write(body)

    def authorized(self):

        expected = KEY.read_text(
            encoding="utf-8"
        ).strip()

        supplied = self.headers.get(
            "X-Sentinel-Key", ""
        )

        return secrets.compare_digest(
            supplied.encode(),
            expected.encode()
        )

    def do_GET(self):

        if self.path == "/health":

            return self.reply(200, {
                "service": "SIEM",
                "status": "online"
            })

        if not self.authorized():

            return self.reply(401, {
                "error": "Unauthorized"
            })

        queries = {

            "/events": """
                SELECT * FROM events
                ORDER BY received_at DESC
                LIMIT 100
            """,

            "/incidents": """
                SELECT * FROM incidents
                ORDER BY created_at DESC
                LIMIT 100
            """

        }

        if self.path not in queries:

            return self.reply(404, {
                "error": "Not found"
            })

        with closing(connect()) as db:

            rows = [
                dict(row)
                for row in db.execute(
                    queries[self.path]
                )
            ]

        self.reply(200, rows)

    def do_POST(self):

        if not self.authorized():

            return self.reply(401, {
                "error": "Unauthorized"
            })

        if self.path != "/events":

            return self.reply(404, {
                "error": "Not found"
            })

        try:

            size = int(
                self.headers.get("Content-Length", "0")
            )

            if not 0 < size <= 65536:
                raise ValueError("Invalid message size")

            event = json.loads(
                self.rfile.read(size)
            )

            result = ingest(event)

        except (ValueError, UnicodeError) as exc:

            return self.reply(400, {
                "error": str(exc)
            })

        self.reply(
            200 if result["duplicate"] else 201,
            result
        )


# ==============================
# START SERVER
# ==============================

if __name__ == "__main__":

    initialize()

    with HTTPServer((HOST, PORT), Handler) as server:

        print("=" * 50)
        print("         SENTINEL OT - SIEM SERVER")
        print("=" * 50)

        print(f"Server: http://{HOST}:{PORT}")
        print(f"Database: {DB}")
        print("Status: ONLINE")
        print("Waiting for security events...")
        print("=" * 50, flush=True)

        try:

            server.serve_forever()

        except KeyboardInterrupt:

            print("\nSIEM server stopped.")
