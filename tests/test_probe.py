from types import SimpleNamespace

import pytest

from o3go_monitor.probe import ActionRejected, action, cpu_percent, disk_metrics, memory_metrics


def test_cpu_and_memory_semantics():
    cpu = cpu_percent([100, 0, 100, 700, 100, 0, 0, 0], [120, 0, 110, 750, 120, 0, 0, 0])
    assert cpu["used_pct"] == 30
    assert cpu["iowait_pct"] == 20
    mem = memory_metrics(
        "MemTotal: 1000 kB\nMemAvailable: 600 kB\nMemFree: 100 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"
    )
    assert mem["used_pct"] == 40
    assert mem["swap_used"] == 0


def test_disks_exclude_virtual_and_deduplicate_bind_mounts():
    mounts = "\n".join(
        [
            "1 0 8:1 / / rw - ext4 /dev/vda1 rw",
            "2 1 8:1 /logs /logs rw - ext4 /dev/vda1 rw",
            "3 1 0:2 / /tmp rw - tmpfs tmpfs rw",
            "4 1 0:3 / /docker rw - overlay overlay rw",
            "5 1 8:2 / /data rw - xfs /dev/vdb1 rw",
            "6 1 7:0 / /snap ro - squashfs /dev/loop0 ro",
        ]
    )

    def stats(path):
        assert path in {"/", "/data"}
        return SimpleNamespace(f_blocks=100, f_bavail=40, f_frsize=1024, f_files=1000, f_favail=800)

    result = disk_metrics(mounts, stats)
    assert result["total"] == 200 * 1024
    assert result["available"] == 80 * 1024
    assert result["complete"] and len(result["filesystems"]) == 2


def test_partial_disk_collection_is_not_success():
    def failure(path):
        raise OSError()

    result = disk_metrics("1 0 8:1 / / rw - ext4 /dev/vda1 rw", failure)
    assert not result["complete"] and result["total"] == 0


def test_remote_policy_rejects_forbidden_restart(config, tmp_path):
    from o3go_monitor.remote import host_policy

    with pytest.raises(ActionRejected):
        action(
            host_policy(config, "stat"),
            {
                "service": "o3go",
                "component": "redis",
                "kind": "restart",
                "automatic": True,
                "action_id": "a" * 32,
            },
            tmp_path,
        )


def action_fixture(config):
    from o3go_monitor.remote import host_policy

    policy = host_policy(config, "stat")
    policy["projects"]["o3go"]["recovery"]["mode"] = "safe_restart"
    container = {
        "id": "a" * 64,
        "project": config.services["o3go"].compose.project_name,
        "service": "api",
        "status": "running",
        "health": "unhealthy",
        "oom_killed": False,
        "started_at": "2020-01-01T00:00:00Z",
    }
    request = {
        "service": "o3go",
        "component": "api",
        "kind": "restart",
        "automatic": True,
        "action_id": "b" * 32,
        "container_id": container["id"],
        "expected_started_at": container["started_at"],
    }
    return policy, container, request


def test_remote_restart_is_idempotent_and_limited(config, tmp_path, monkeypatch):
    from o3go_monitor import probe

    policy, container, request = action_fixture(config)
    commands = []
    monkeypatch.setattr(probe, "inspect_containers", lambda ids: [container])
    monkeypatch.setattr(probe, "run_command", lambda args, **kw: commands.append(args))
    assert action(policy, request, tmp_path)["status"] == "executed"
    assert action(policy, request, tmp_path)["status"] == "executed"
    assert len(commands) == 1
    assert commands[0] == ["docker", "restart", "--time", "30", container["id"]]
    request["action_id"] = "c" * 32
    assert action(policy, request, tmp_path)["status"] == "denied"
    assert len(commands) == 1


def test_unknown_restart_is_blocked_until_health_and_new_start(config, tmp_path, monkeypatch):
    import subprocess

    from o3go_monitor import probe

    policy, container, request = action_fixture(config)
    calls = []
    monkeypatch.setattr(probe, "inspect_containers", lambda ids: [container])

    def timeout(args, **kw):
        calls.append(args)
        raise subprocess.TimeoutExpired(args, 30)

    monkeypatch.setattr(probe, "run_command", timeout)
    assert action(policy, request, tmp_path)["status"] == "unknown"
    assert action(policy, {**request, "action_id": "c" * 32}, tmp_path)["status"] == "denied"
    assert probe.reconcile(policy, request, tmp_path)["status"] == "unknown"
    container.update(health="healthy", started_at="2020-01-02T00:00:00Z")
    assert probe.reconcile(policy, request, tmp_path)["status"] == "executed"
    assert len(calls) == 1


def test_container_identity_rechecked_before_command(config, tmp_path, monkeypatch):
    from o3go_monitor import probe

    policy, container, request = action_fixture(config)
    container["project"] = "someone_else"
    monkeypatch.setattr(probe, "inspect_containers", lambda ids: [container])
    monkeypatch.setattr(probe, "run_command", lambda *a, **k: pytest.fail("must not execute"))
    with pytest.raises(ActionRejected):
        action(policy, request, tmp_path)


def test_dispatch_distinguishes_refusal_from_uncertain_action(config, tmp_path, monkeypatch):
    from o3go_monitor import probe

    policy, container, request = action_fixture(config)
    container["started_at"] = "2020-02-01T00:00:00Z"
    monkeypatch.setattr(probe, "inspect_containers", lambda ids: [container])
    original = probe.action
    monkeypatch.setattr(probe, "action", lambda policy, request: original(policy, request, tmp_path))
    result = probe.dispatch(policy, {**request, "operation": "action"})
    assert result["status"] == "denied"
    assert not (tmp_path / "actions.json").exists()
