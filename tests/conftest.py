import copy
import time
from datetime import datetime, timezone

import httpx
import pytest
from argon2 import PasswordHasher

from o3go_monitor.config import load_config
from o3go_monitor.db import Database


@pytest.fixture
def config(tmp_path):
    value = load_config(
        "config/services.yml",
        env_file=None,
        environ={
            "TELEGRAM_BOT_TOKEN": "123456789:" + "x" * 35,
            "BOT_LOGIN_PASSWORD_HASH": PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1).hash(
                "test-bot-password"
            ),
            "TELEGRAM_ADMIN_IDS": "42",
            "STAT_SSH_PASSWORD": "ssh-password-stat",
            "CAMPAIGNER_SSH_PASSWORD": "ssh-password-campaigner",
        },
    )
    value.storage.sqlite_path = str(tmp_path / "o3go_monitor.sqlite3")
    value.monitor.http.retry_delay_seconds = 0
    value.monitor.http.total_timeout_seconds = 0.1
    return value


@pytest.fixture
async def db(config):
    database = await Database(config.storage.sqlite_path).open()
    yield database
    await database.close()


class FakeRemote:
    def __init__(self, config):
        self.config = config
        self.calls = []
        self.unavailable = set()
        self.unhealthy = set()
        self.cpu = 10
        self.snapshots = {}
        self.log_result = {
            "complete": True,
            "files": [],
            "errors": [],
            "bytes_read": 0,
            "total": 0,
            "levels": {},
            "unique": [],
        }
        for host_id in config.hosts:
            self.snapshots[host_id] = {
                "ts": time.time(),
                "host": {
                    "cpu": {"count": 4, "used_pct": 10, "iowait_pct": 0, "steal_pct": 0},
                    "memory": {
                        "total": 8 * 1024**3,
                        "available": 6 * 1024**3,
                        "used": 2 * 1024**3,
                        "used_pct": 25,
                        "swap_total": 0,
                        "swap_used": 0,
                    },
                    "disks": {
                        "total": 100 * 1024**3,
                        "available": 70 * 1024**3,
                        "used": 30 * 1024**3,
                        "used_pct": 30,
                        "complete": True,
                        "filesystems": [],
                        "errors": [],
                    },
                    "load": [0.2, 0.3, 0.4],
                    "uptime": 10000,
                    "boot_time": time.time() - 10000,
                    "boot_id": "test-boot",
                },
                "projects": {},
                "errors": [],
            }
            for name, cfg in config.services.items():
                if cfg.host != host_id:
                    continue
                containers = []
                for index, component in enumerate(cfg.compose.required_services):
                    containers.append(
                        {
                            "id": f"{name}-{index}",
                            "service": component,
                            "project": cfg.compose.project_name,
                            "status": "running",
                            "health": "healthy",
                            "restart_count": 0,
                            "oom_killed": False,
                            "exit_code": 0,
                            "health_log": [],
                            "started_at": datetime.fromtimestamp(
                                time.time() - 3600, timezone.utc
                            ).isoformat(),
                            "stats": {"CPUPerc": "1%", "MemUsage": "10MiB / 8GiB", "PIDs": "2"},
                        }
                    )
                self.snapshots[host_id]["projects"][name] = {"error": None, "containers": containers}

    async def call(self, host, operation, **kwargs):
        from o3go_monitor.ssh import RemoteError

        self.calls.append((host, operation, kwargs))
        if host in self.unavailable:
            raise RemoteError("SSH unavailable")
        if operation == "snapshot":
            result = copy.deepcopy(self.snapshots[host])
            result["host"]["cpu"]["used_pct"] = self.cpu
            for name, project in result["projects"].items():
                for container in project["containers"]:
                    if (name, container["service"]) in self.unhealthy:
                        container["health"] = "unhealthy"
            return result
        if operation == "logs":
            return copy.deepcopy(self.log_result)
        if operation == "diagnostics":
            return {
                "local_api_url": {"status_code": 503},
                "local_web_url": {"status_code": 503},
            }
        if operation == "action":
            return {"status": "denied", "detail": "test remote action denied"}
        if operation == "reconcile":
            return {"status": "not_found"}
        raise AssertionError(operation)

    async def close(self):
        pass


@pytest.fixture
def remote(config):
    return FakeRemote(config)


@pytest.fixture
def http(config):
    def handler(request):
        for service in config.services.values():
            for check in service.checks:
                if str(request.url) == check.resolved_url(service.base_url):
                    return httpx.Response(
                        200,
                        json={
                            "service": check.expected_service,
                            "status": "ok",
                            "checks": check.expected_checks,
                        },
                    )
        return httpx.Response(404)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))
