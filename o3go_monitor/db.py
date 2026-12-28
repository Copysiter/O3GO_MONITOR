from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from html import escape
from pathlib import Path

import aiosqlite

from .reports import incident_category_label

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied REAL NOT NULL);
INSERT OR IGNORE INTO schema_migrations VALUES(1, unixepoch());
CREATE TABLE IF NOT EXISTS users(
 user_id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL, expires REAL NOT NULL,
 auth_version TEXT NOT NULL, subscribed INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS auth_attempts(
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, ts REAL NOT NULL, success INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS auth_time ON auth_attempts(ts);
CREATE TABLE IF NOT EXISTS check_runs(
 id INTEGER PRIMARY KEY, started REAL NOT NULL, finished REAL, initiator TEXT NOT NULL,
 config_revision TEXT NOT NULL, report TEXT);
CREATE TABLE IF NOT EXISTS service_state(
 id TEXT PRIMARY KEY, ts REAL NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS host_samples(
 id INTEGER PRIMARY KEY, host TEXT NOT NULL, ts REAL NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS host_samples_time ON host_samples(ts);
CREATE TABLE IF NOT EXISTS runtime_state(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS signals(
 key TEXT PRIMARY KEY, bad INTEGER NOT NULL, good INTEGER NOT NULL, active INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS incidents(
 id INTEGER PRIMARY KEY, scope TEXT NOT NULL, category TEXT NOT NULL, severity INTEGER NOT NULL,
 detail TEXT NOT NULL, opened REAL NOT NULL, updated REAL NOT NULL, closed REAL,
 last_notified REAL NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_incident ON incidents(scope,category) WHERE closed IS NULL;
CREATE TABLE IF NOT EXISTS recovery_actions(
 id TEXT PRIMARY KEY, host TEXT NOT NULL, service TEXT NOT NULL, component TEXT NOT NULL,
 container_id TEXT NOT NULL, kind TEXT NOT NULL, automatic INTEGER NOT NULL,
 requester INTEGER, created REAL NOT NULL, finished REAL, status TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS maintenance_windows(scope TEXT PRIMARY KEY, until REAL NOT NULL, requester INTEGER);
CREATE TABLE IF NOT EXISTS confirmations(
 token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires REAL NOT NULL, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notification_outbox(
 id INTEGER PRIMARY KEY, event_key TEXT NOT NULL, user_id INTEGER NOT NULL,
 text TEXT NOT NULL, created REAL NOT NULL, next_attempt REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
 sent REAL, telegram_message_id INTEGER, scope TEXT, report_id INTEGER,
 UNIQUE(event_key,user_id));
"""


class ActionDenied(ValueError):
    pass


class Database:
    def __init__(self, path: str):
        self.path = path
        self.lock = asyncio.Lock()
        self.connection: aiosqlite.Connection | None = None

    async def open(self):
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.connection = await aiosqlite.connect(self.path, isolation_level=None)
        self.connection.row_factory = aiosqlite.Row
        await self.connection.execute("PRAGMA journal_mode=WAL")
        await self.connection.execute("PRAGMA busy_timeout=5000")
        await self.connection.execute("PRAGMA foreign_keys=ON")
        await self.connection.executescript(SCHEMA)
        await self._migrate()
        return self

    async def _migrate(self):
        """Add columns introduced after the first deployed schema."""
        cursor = await self.connection.execute("PRAGMA table_info(notification_outbox)")
        columns = {row["name"] for row in await cursor.fetchall()}
        if "scope" not in columns:
            await self.connection.execute("ALTER TABLE notification_outbox ADD COLUMN scope TEXT")
        if "report_id" not in columns:
            await self.connection.execute("ALTER TABLE notification_outbox ADD COLUMN report_id INTEGER")
        await self.connection.execute("INSERT OR IGNORE INTO schema_migrations VALUES(2, unixepoch())")

    async def close(self):
        if self.connection:
            await self.connection.close()

    @asynccontextmanager
    async def transaction(self):
        async with self.lock:
            await self.connection.execute("BEGIN IMMEDIATE")
            try:
                yield self.connection
            except BaseException:
                await self.connection.rollback()
                raise
            else:
                await self.connection.commit()

    async def rows(self, sql, args=()):
        async with self.lock:
            cursor = await self.connection.execute(sql, args)
            return [dict(row) for row in await cursor.fetchall()]

    async def execute(self, sql, args=()):
        async with self.lock:
            cursor = await self.connection.execute(sql, args)
            return cursor.lastrowid

    async def state(self, key, default=None):
        rows = await self.rows("SELECT value FROM runtime_state WHERE key=?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    async def set_state(self, key, value):
        await self.execute("INSERT OR REPLACE INTO runtime_state VALUES(?,?)", (key, json.dumps(value)))

    async def user(self, user_id, auth_version, now=None):
        rows = await self.rows(
            "SELECT * FROM users WHERE user_id=? AND expires>? AND auth_version=?",
            (user_id, now or time.time(), auth_version),
        )
        return rows[0] if rows else None

    async def reserve_login(self, user_id, window, per_user, global_limit, now=None):
        now = now or time.time()
        async with self.transaction() as conn:
            cursor = await conn.execute(
                "SELECT COUNT(*) AS total, SUM(user_id=?) AS personal FROM auth_attempts "
                "WHERE ts>? AND success=0",
                (user_id, now - window),
            )
            count = await cursor.fetchone()
            if count["total"] >= global_limit or (count["personal"] or 0) >= per_user:
                return None
            cursor = await conn.execute("INSERT INTO auth_attempts(user_id,ts) VALUES(?,?)", (user_id, now))
            return cursor.lastrowid

    async def login(self, attempt, user_id, chat_id, auth_version, expires, subscribed):
        async with self.transaction() as conn:
            await conn.execute("UPDATE auth_attempts SET success=1 WHERE id=?", (attempt,))
            await conn.execute(
                "INSERT OR REPLACE INTO users VALUES(?,?,?,?,?)",
                (user_id, chat_id, expires, auth_version, int(subscribed)),
            )

    async def logout(self, user_id):
        async with self.transaction() as conn:
            await conn.execute("DELETE FROM users WHERE user_id=?", (user_id,))
            await conn.execute("DELETE FROM confirmations WHERE user_id=?", (user_id,))
            await conn.execute("DELETE FROM notification_outbox WHERE user_id=? AND sent IS NULL", (user_id,))

    async def signal(self, key, severity: int | None, *, confirm=1, recover=2):
        async with self.transaction() as conn:
            cursor = await conn.execute("SELECT * FROM signals WHERE key=?", (key,))
            old = await cursor.fetchone()
            bad, good, active = (old["bad"], old["good"], old["active"]) if old else (0, 0, 0)
            if severity is not None:
                if severity:
                    bad, good = bad + 1, 0
                    if bad >= confirm:
                        active = severity
                else:
                    bad, good = 0, good + 1
                    if good >= recover:
                        active = 0
                await conn.execute("INSERT OR REPLACE INTO signals VALUES(?,?,?,?)", (key, bad, good, active))
            return active

    async def maintenance(self, scope, now=None):
        rows = await self.rows(
            "SELECT until FROM maintenance_windows WHERE scope=? AND until>?", (scope, now or time.time())
        )
        return rows[0]["until"] if rows else None

    async def set_maintenance(self, scope, until, requester):
        await self.execute(
            "INSERT OR REPLACE INTO maintenance_windows VALUES(?,?,?)", (scope, until, requester)
        )

    async def confirm(self, token, user_id):
        async with self.transaction() as conn:
            cursor = await conn.execute(
                "SELECT payload FROM confirmations WHERE token=? AND user_id=? AND expires>?",
                (token, user_id, time.time()),
            )
            row = await cursor.fetchone()
            if not row:
                return None
            await conn.execute("DELETE FROM confirmations WHERE token=?", (token,))
            return json.loads(row["payload"])

    async def reserve_action(
        self, action_id, host, service, component, container_id, kind, automatic, requester, policy
    ):
        now = time.time()
        async with self.transaction() as conn:
            cursor = await conn.execute(
                "SELECT id FROM recovery_actions WHERE host=? AND status IN ('pending','running','unknown')",
                (host,),
            )
            if await cursor.fetchone():
                raise ActionDenied("На сервере уже есть действие с незавершённым результатом")
            cursor = await conn.execute(
                "SELECT created FROM recovery_actions WHERE service=? AND component=? AND created>?",
                (service, component, now - max(21600, policy.cooldown_seconds)),
            )
            previous = await cursor.fetchall()
            if any(row["created"] > now - policy.cooldown_seconds for row in previous):
                raise ActionDenied("Ещё действует пауза между перезапусками")
            if len([r for r in previous if r["created"] > now - 21600]) >= policy.max_actions_per_6h:
                raise ActionDenied("Достигнут лимит действий за 6 часов")
            await conn.execute(
                "INSERT INTO recovery_actions VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    action_id,
                    host,
                    service,
                    component,
                    container_id,
                    kind,
                    int(automatic),
                    requester,
                    now,
                    None,
                    "pending",
                    "Действие зарегистрировано",
                ),
            )

    async def action_status(self, action_id, status, detail):
        await self.execute(
            "UPDATE recovery_actions SET status=?,detail=?,finished=? WHERE id=?",
            (status, detail, None if status in {"pending", "running", "unknown"} else time.time(), action_id),
        )

    async def incident_updates(
        self,
        scope,
        issues,
        *,
        complete,
        reminders,
        muted=False,
        auth_version=None,
        label=None,
        report_id=None,
    ):
        """Commit incident changes and notification events in one transaction."""
        now = time.time()
        display = escape(label or scope, quote=False)
        events = []
        async with self.transaction() as conn:
            cursor = await conn.execute("SELECT * FROM incidents WHERE scope=? AND closed IS NULL", (scope,))
            active = {r["category"]: dict(r) for r in await cursor.fetchall()}
            for category, issue in issues.items():
                old = active.get(category)
                if old is None:
                    cursor = await conn.execute(
                        "INSERT INTO incidents(scope,category,severity,detail,opened,updated) VALUES(?,?,?,?,?,?)",
                        (scope, category, issue["severity"], issue["detail"], now, now),
                    )
                    incident_id = cursor.lastrowid
                    notification = (
                        f"{'🔴' if issue['severity'] >= 2 else '🟠'} {display}\n"
                        f"Инцидент #{incident_id}\n{issue['detail']}"
                    )
                else:
                    incident_id = old["id"]
                    await conn.execute(
                        "UPDATE incidents SET severity=?,detail=?,updated=? WHERE id=?",
                        (issue["severity"], issue["detail"], now, incident_id),
                    )
                    notification = None
                    if old["severity"] != issue["severity"] or now - old["last_notified"] >= reminders:
                        notification = f"⚠️ {display}\nИнцидент #{incident_id} продолжается\n{issue['detail']}"
                if notification and not muted:
                    events.append((f"incident:{incident_id}:{int(now)}", notification))
                    await conn.execute("UPDATE incidents SET last_notified=? WHERE id=?", (now, incident_id))
            if complete:
                for category, old in active.items():
                    if category not in issues:
                        await conn.execute(
                            "UPDATE incidents SET closed=?,updated=? WHERE id=?", (now, now, old["id"])
                        )
                        if not muted:
                            elapsed = int(now - old["opened"])
                            events.append(
                                (
                                    f"closed:{old['id']}",
                                    f"✅ {display}\n"
                                    f"Инцидент #{old['id']} закрыт\n"
                                    f"{escape(incident_category_label(category), quote=False)}: норма\n"
                                    f"Наблюдаемая длительность: {elapsed // 60} мин {elapsed % 60} с",
                                )
                            )
            if auth_version is not None:
                for key, text in events:
                    await self._enqueue(conn, key, text, auth_version, now, scope=scope, report_id=report_id)
        return events

    @staticmethod
    async def _enqueue(conn, key, text, auth_version, now, *, scope=None, report_id=None):
        # A long Telegram outage must not replay every obsolete reminder.
        parts = key.split(":")
        pattern = None
        if parts[0] in {"incident", "closed"} and len(parts) >= 2:
            pattern = f"incident:{parts[1]}:*"
        elif parts[0] in {"log", "action"} and len(parts) >= 3:
            pattern = f"{parts[0]}:{parts[1]}:*"
        if pattern:
            await conn.execute(
                "DELETE FROM notification_outbox WHERE sent IS NULL AND event_key GLOB ? AND event_key!=?",
                (pattern, key),
            )
        await conn.execute(
            "INSERT OR IGNORE INTO notification_outbox"
            "(event_key,user_id,text,created,next_attempt,scope,report_id) "
            "SELECT ?,user_id,?,?,?,?,? FROM users WHERE expires>? AND auth_version=? AND subscribed=1",
            (key, text, now, now, scope, report_id, now, auth_version),
        )

    async def enqueue(self, key, text, auth_version, *, scope=None, report_id=None):
        now = time.time()
        async with self.transaction() as conn:
            await self._enqueue(conn, key, text, auth_version, now, scope=scope, report_id=report_id)

    async def cleanup(self, storage):
        now = time.time()
        # Bound each deletion so retention never monopolizes the database.
        specifications = [
            ("check_runs", "started", storage.samples_retention_days),
            ("host_samples", "ts", storage.samples_retention_days),
            ("incidents", "closed", storage.incidents_retention_days),
            ("recovery_actions", "finished", storage.actions_retention_days),
            ("auth_attempts", "ts", 1),
            ("notification_outbox", "sent", 7),
            ("confirmations", "expires", 1),
        ]
        async with self.transaction() as conn:
            for table, field, days in specifications:
                await conn.execute(
                    f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {field}<? LIMIT 1000)",
                    (now - days * 86400,),
                )

    async def backup(self, path):
        async with self.lock:
            target = await aiosqlite.connect(path)
            try:
                await self.connection.backup(target)
            finally:
                await target.close()
