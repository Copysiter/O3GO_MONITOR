import asyncio
import json
import time

import pytest

from o3go_monitor.db import ActionDenied, Database
from o3go_monitor.engine import Engine, auth_version
from o3go_monitor.reports import report_text


async def test_auth_limits_revocation_and_confirmation(db, config):
    for _ in range(5):
        assert await db.reserve_login(42, 900, 5, 40) is not None
    assert await db.reserve_login(42, 900, 5, 40) is None
    assert await db.reserve_login(43, 900, 5, 40) is not None
    await db.login(1, 42, 42, auth_version(config), time.time() + 100, True)
    assert await db.user(42, auth_version(config))
    assert not await db.user(42, "changed-password")
    await db.execute(
        "INSERT INTO confirmations VALUES(?,?,?,?)", ("once", 42, time.time() + 60, '{"action":"restart"}')
    )
    assert await db.confirm("once", 99) is None
    assert await db.confirm("once", 42) == {"action": "restart"}
    assert await db.confirm("once", 42) is None
    await db.logout(42)
    assert not await db.user(42, auth_version(config))


async def test_action_reservation_is_atomic_and_survives_restart(config, db):
    policy = config.services["o3go"].recovery

    async def reserve(identity):
        await db.reserve_action(identity, "stat", "o3go", "api", "cid", "restart", True, None, policy)

    results = await asyncio.gather(reserve("one"), reserve("two"), return_exceptions=True)
    assert sum(isinstance(result, ActionDenied) for result in results) == 1
    row = (await db.rows("SELECT * FROM recovery_actions"))[0]
    await db.action_status(row["id"], "failed", "test")
    second = await Database(config.storage.sqlite_path).open()
    try:
        with pytest.raises(ActionDenied, match="пауза"):
            await second.reserve_action("three", "stat", "o3go", "api", "cid", "restart", True, None, policy)
    finally:
        await second.close()


async def test_outbox_dedup_and_current_access(db, config):
    await db.login(1, 42, 42, auth_version(config), time.time() + 100, True)
    await db.enqueue("event-1", "message", auth_version(config))
    await db.enqueue("event-1", "message", auth_version(config))
    assert len(await db.rows("SELECT * FROM notification_outbox")) == 1
    await db.logout(42)
    assert not await db.rows("SELECT * FROM notification_outbox")


async def test_outbox_schema_upgrade_adds_attachment_columns(tmp_path):
    import sqlite3

    path = tmp_path / "legacy.sqlite3"
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE notification_outbox("
        "id INTEGER PRIMARY KEY, event_key TEXT NOT NULL, user_id INTEGER NOT NULL, "
        "text TEXT NOT NULL, created REAL NOT NULL, next_attempt REAL NOT NULL, "
        "attempts INTEGER NOT NULL DEFAULT 0, sent REAL, telegram_message_id INTEGER, "
        "UNIQUE(event_key,user_id))"
    )
    connection.commit()
    connection.close()
    legacy = await Database(str(path)).open()
    try:
        columns = {row["name"] for row in await legacy.rows("PRAGMA table_info(notification_outbox)")}
        assert {"scope", "report_id"} <= columns
        versions = {row["version"] for row in await legacy.rows("SELECT version FROM schema_migrations")}
        assert 2 in versions
    finally:
        await legacy.close()


async def test_incident_outbox_carries_service_scope_and_report(config, db, remote, http):
    await db.login(1, 42, 42, auth_version(config), time.time() + 100, True)
    remote.unhealthy.add(("o3go", "api"))
    engine = Engine(config, db, remote, http)
    try:
        report = await engine.check()
        outbox = await db.rows("SELECT * FROM notification_outbox")
        assert len(outbox) == 1
        assert outbox[0]["scope"] == "service:o3go"
        assert outbox[0]["report_id"] == report["id"]
    finally:
        await engine.close()


async def test_incident_outbox_carries_host_scope_and_report(config, db, remote, http):
    await db.login(1, 42, 42, auth_version(config), time.time() + 100, True)
    remote.unavailable.add("stat")
    engine = Engine(config, db, remote, http)
    try:
        report = await engine.check()
        outbox = await db.rows("SELECT * FROM notification_outbox")
        assert len(outbox) == 1
        assert outbox[0]["scope"] == "host:stat"
        assert outbox[0]["report_id"] == report["id"]
    finally:
        await engine.close()


async def test_successful_manual_report_shared_host_and_single_flight(config, db, remote, http):
    engine = Engine(config, db, remote, http)
    try:
        first, second = await asyncio.gather(engine.check(), engine.check())
        assert first["id"] == second["id"]
        assert all(service["status"] == "OK" for service in first["services"].values())
        assert len([c for c in remote.calls if c[1] == "snapshot"]) == 2
        assert not [c for c in remote.calls if c[1] == "action"]
        assert not [c for c in remote.calls if c[1] == "logs"]
        text = report_text(first)
        assert "Свободно:" in text
        assert (await db.state("last_cycle")) > 0
        assert (await engine.latest())["id"] == first["id"]
        assert not await db.rows("SELECT * FROM incidents")
    finally:
        await engine.close()


async def test_healthy_http_does_not_hide_worker_failure(config, db, remote, http):
    remote.unhealthy.add(("o3go_campaigner", "worker-normal"))
    engine = Engine(config, db, remote, http)
    try:
        report = await engine.check()
        assert report["services"]["o3go_campaigner"]["status"] == "DEGRADED"
        assert report["services"]["o3go"]["status"] == "OK"
        rows = await db.rows("SELECT * FROM incidents")
        assert len(rows) == 1 and "worker-normal" in rows[0]["detail"]
    finally:
        await engine.close()


async def test_unreachable_shared_host_is_one_incident(config, db, remote, http):
    remote.unavailable.add("stat")
    engine = Engine(config, db, remote, http)
    try:
        report = await engine.check()
        assert not report["hosts"]["stat"]["ok"]
        assert report["services"]["o3go_campaigner"]["status"] == "OK"
        incidents = await db.rows("SELECT * FROM incidents")
        assert len(incidents) == 1
        assert incidents[0]["scope"] == "host:stat"
        assert "o3go_wa" in incidents[0]["detail"]
    finally:
        await engine.close()


async def test_cpu_requires_two_cycles_and_maintenance_mutes(config, db, remote, http):
    remote.cpu = 97
    await db.login(1, 42, 42, auth_version(config), time.time() + 100, True)
    await db.set_maintenance("host:stat", time.time() + 100, 42)
    engine = Engine(config, db, remote, http)
    try:
        await engine.check()
        assert not await db.rows("SELECT * FROM incidents")
        await engine.check()
        incidents = await db.rows("SELECT * FROM incidents")
        assert len(incidents) == 2
        outbox = await db.rows("SELECT * FROM notification_outbox")
        assert len(outbox) == 1 and "camp_cloud" in outbox[0]["text"]
    finally:
        await engine.close()


async def test_manual_check_never_restarts_and_manual_action_checks_maintenance(config, db, remote, http):
    config.services["o3go"].recovery.mode = "safe_restart"
    remote.unhealthy.add(("o3go", "api"))
    engine = Engine(config, db, remote, http)
    try:
        report = await engine.check()
        assert not [c for c in remote.calls if c[1] == "action"]
        container = report["services"]["o3go"]["containers"][2]
        await db.set_maintenance("service:o3go", time.time() + 100, 42)
        with pytest.raises(ActionDenied, match="обслуживания"):
            await engine.perform_action(
                "o3go", "api", "restart", container["id"], container["started_at"], requester=42
            )
    finally:
        await engine.close()


async def test_history_retained_and_secrets_not_persisted(config, db, remote, http):
    remote.snapshots["stat"]["errors"] = ["password=ssh-password-stat"]
    engine = Engine(config, db, remote, http)
    try:
        await engine.check()
        data = json.dumps(await db.rows("SELECT * FROM check_runs"))
        assert "ssh-password-stat" not in data
    finally:
        await engine.close()


async def test_auto_recovery_uses_fresh_metrics_and_blocks_first_high_sample(config, db, remote, http):
    config.services["o3go"].recovery.mode = "safe_restart"
    remote.unhealthy.add(("o3go", "api"))
    engine = Engine(config, db, remote, http)
    try:
        report = await engine.check()
        data, host = report["services"]["o3go"], report["hosts"]["stat"]
        candidate = engine.automatic_candidate("o3go", data, host)
        assert candidate and candidate["service"] == "api"
        host["metrics"]["cpu"]["used_pct"] = 97
        assert engine.automatic_candidate("o3go", data, host) is None
        remote.cpu = 97
        with pytest.raises(ActionDenied):
            await engine.perform_action(
                "o3go", "api", "restart", candidate["id"], candidate["started_at"], automatic=True
            )
        assert not await db.rows("SELECT * FROM recovery_actions")
        assert not [c for c in remote.calls if c[1] == "action"]
    finally:
        await engine.close()


async def test_incident_and_outbox_commit_together(db, config):
    await db.login(1, 42, 42, auth_version(config), time.time() + 100, True)
    await db.incident_updates(
        "host:stat",
        {"ssh": {"severity": 2, "detail": "SSH unavailable"}},
        complete=False,
        reminders=1800,
        muted=False,
        auth_version=auth_version(config),
    )
    assert len(await db.rows("SELECT * FROM incidents")) == 1
    assert len(await db.rows("SELECT * FROM notification_outbox")) == 1


async def test_outbox_coalesces_unsent_reminders_and_recovery(db, config):
    version = auth_version(config)
    await db.login(1, 42, 42, version, time.time() + 100, True)
    await db.enqueue("incident:10:1", "down", version)
    await db.enqueue("incident:10:2", "still down", version)
    assert len(await db.rows("SELECT * FROM notification_outbox")) == 1
    await db.enqueue("closed:10", "recovered", version)
    rows = await db.rows("SELECT * FROM notification_outbox")
    assert len(rows) == 1 and rows[0]["text"] == "recovered"


async def test_manual_restart_verified_by_new_start_health_and_http(config, db, remote, http, monkeypatch):
    original_call = remote.call

    async def call(host, operation, **kwargs):
        if operation == "action":
            target = next(
                c
                for c in remote.snapshots[host]["projects"][kwargs["service"]]["containers"]
                if c["id"] == kwargs["container_id"]
            )
            target["started_at"] = "2026-12-23T12:00:00+00:00"
            return {"status": "executed"}
        return await original_call(host, operation, **kwargs)

    monkeypatch.setattr(remote, "call", call)
    engine = Engine(config, db, remote, http)
    try:
        report = await engine.check()
        target = next(c for c in report["services"]["o3go"]["containers"] if c["service"] == "api")
        result = await engine.perform_action(
            "o3go", "api", "restart", target["id"], target["started_at"], requester=42
        )
        assert result["status"] == "success"
        assert (await db.rows("SELECT status FROM recovery_actions"))[0]["status"] == "success"
    finally:
        await engine.close()


async def test_lost_ssh_action_response_persists_unknown(config, db, remote, http, monkeypatch):
    from o3go_monitor.ssh import RemoteError

    original_call = remote.call

    async def call(host, operation, **kwargs):
        if operation == "action":
            raise RemoteError("connection lost after command")
        return await original_call(host, operation, **kwargs)

    monkeypatch.setattr(remote, "call", call)
    engine = Engine(config, db, remote, http)
    try:
        report = await engine.check()
        target = next(c for c in report["services"]["o3go"]["containers"] if c["service"] == "api")
        with pytest.raises(RemoteError):
            await engine.perform_action(
                "o3go", "api", "restart", target["id"], target["started_at"], requester=42
            )
        assert (await db.rows("SELECT status FROM recovery_actions"))[0]["status"] == "unknown"
        with pytest.raises(ActionDenied, match="незавершённым"):
            await engine.perform_action(
                "o3go", "api", "restart", target["id"], target["started_at"], requester=42
            )
    finally:
        await engine.close()


async def test_latency_incident_has_values_threshold_and_details(config, db, remote, http):
    config.monitor.http.slow_response_ms = 0.001
    engine = Engine(config, db, remote, http)
    try:
        await engine.check()
        assert not await db.rows("SELECT * FROM incidents")
        await engine.check()
        rows = await db.rows("SELECT * FROM incidents WHERE category='latency' ORDER BY id")
        assert len(rows) == 3
        detail = rows[0]["detail"]
        assert "Время ответа выше порога" in detail
        assert "api" in detail
        assert "HTTP:" in detail
        assert "<pre>" in detail
        assert "порог медленного ответа" in detail
    finally:
        await engine.close()


async def test_disk_threshold_is_one_incident_with_filesystem_details(config, db, remote, http):
    disks = remote.snapshots["stat"]["host"]["disks"]
    disks.update(
        total=1000 * 1000**3,
        available=90 * 1000**3,
        used=910 * 1000**3,
        used_pct=91.0,
    )
    disks["filesystems"] = [
        {
            "source": "/dev/test",
            "total": 1000 * 1000**3,
            "available": 90 * 1000**3,
            "used": 910 * 1000**3,
            "free_pct": 9.0,
            "inode_free_pct": 99.0,
        }
    ]
    engine = Engine(config, db, remote, http)
    try:
        await engine.check()
        rows = await db.rows("SELECT * FROM incidents")
        assert len(rows) == 1
        assert rows[0]["category"] == "disk"
        assert "/dev/test" in rows[0]["detail"]
        assert "Свободного места на сервере мало" in rows[0]["detail"]
    finally:
        await engine.close()
