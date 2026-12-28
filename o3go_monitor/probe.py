#!/usr/bin/env python3
"""One-shot diagnostic commands sent by the bot over SSH and executed in memory."""

from __future__ import annotations

import fcntl
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from .log_reader import analyze_logs
from .security import scrub as scrub

# Only a restart/start writes this journal; diagnostics do not create server files.
ACTION_DIR = Path("/var/lib/o3go_monitor-probe")
LOCAL_FILESYSTEMS = {
    "ext2",
    "ext3",
    "ext4",
    "xfs",
    "btrfs",
    "f2fs",
    "jfs",
    "reiserfs",
    "zfs",
    "bcachefs",
    "vfat",
    "exfat",
    "ntfs",
    "ntfs3",
}
INSPECT_FORMAT = (
    '{"id":{{json .Id}},"name":{{json .Name}},'
    '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"oneoff":{{json (index .Config.Labels "com.docker.compose.oneoff")}},'
    '"state":{{json .State}},"restart_count":{{json .RestartCount}},'
    '"memory_limit":{{json .HostConfig.Memory}}}'
)


def run_command(args, timeout=20):
    result = subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env={
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C.UTF-8",
            "HOME": "/root",
        },
    )
    if result.returncode:
        raise RuntimeError(f"{args[0]} завершился с кодом {result.returncode}")
    if len(result.stdout) > 4 * 1024 * 1024:
        raise RuntimeError("Слишком большой ответ команды")
    return result.stdout


def cpu_sample(path=Path("/proc/stat")):
    return [int(value) for value in path.read_text().splitlines()[0].split()[1:9]]


def cpu_percent(first, second):
    delta = [max(0, b - a) for a, b in zip(first, second)]
    total = sum(delta)
    if not total:
        return {"used_pct": 0.0, "iowait_pct": 0.0, "steal_pct": 0.0}
    return {
        "used_pct": round(100 * (total - delta[3] - delta[4]) / total, 2),
        "iowait_pct": round(100 * delta[4] / total, 2),
        "steal_pct": round(100 * delta[7] / total, 2),
    }


def memory_metrics(text):
    values = {}
    for line in text.splitlines():
        key, value = line.split(":", 1)
        values[key] = int(value.strip().split()[0]) * 1024
    total = values["MemTotal"]
    available = values["MemAvailable"]
    return {
        "total": total,
        "available": available,
        "used": total - available,
        "used_pct": round(100 * (total - available) / total, 2),
        "swap_total": values.get("SwapTotal", 0),
        "swap_used": values.get("SwapTotal", 0) - values.get("SwapFree", 0),
    }


def unescape_mount(value):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)


def disk_metrics(mountinfo=None, statvfs=os.statvfs):
    mountinfo = Path("/proc/self/mountinfo").read_text() if mountinfo is None else mountinfo
    seen, filesystems, errors = set(), [], []
    for line in mountinfo.splitlines():
        before, sep, after = line.partition(" - ")
        if not sep:
            continue
        fields, filesystem = before.split(), after.split()
        if len(fields) < 6 or len(filesystem) < 2 or filesystem[0] not in LOCAL_FILESYSTEMS:
            continue
        if "ro" in fields[5].split(","):
            continue
        source, mount = unescape_mount(filesystem[1]), unescape_mount(fields[4])
        # Btrfs subvolumes share backing capacity. ZFS datasets share a pool.
        identity = (
            filesystem[0],
            source.split("/")[0]
            if filesystem[0] == "zfs"
            else (source if filesystem[0] == "btrfs" else fields[2]),
        )
        if identity in seen:
            continue
        try:
            value = statvfs(mount)
            total, available = value.f_blocks * value.f_frsize, value.f_bavail * value.f_frsize
            if not total:
                continue
            seen.add(identity)
            if filesystem[0] == "zfs":
                errors.append("ZFS: сводка по dataset может зависеть от квоты; ёмкость пула не подтверждена")
            filesystems.append(
                {
                    "source": source,
                    "total": total,
                    "available": available,
                    "used": total - available,
                    "free_pct": round(100 * available / total, 2),
                    "inode_free_pct": round(100 * value.f_favail / value.f_files, 2)
                    if value.f_files
                    else None,
                }
            )
        except OSError:
            errors.append(f"Метрики файловой системы {source} недоступны")
    total = sum(f["total"] for f in filesystems)
    available = sum(f["available"] for f in filesystems)
    return {
        "total": total,
        "available": available,
        "used": total - available,
        "used_pct": round(100 * (total - available) / total, 2) if total else None,
        "filesystems": filesystems,
        "complete": bool(filesystems) and not errors,
        "errors": errors,
    }


def host_metrics(sample_seconds=1):
    first = cpu_sample()
    time.sleep(min(max(sample_seconds, 0.1), 5))
    uptime = float(Path("/proc/uptime").read_text().split()[0])
    return {
        "cpu": {**cpu_percent(first, cpu_sample()), "count": os.cpu_count() or 1},
        "load": list(os.getloadavg()),
        "memory": memory_metrics(Path("/proc/meminfo").read_text()),
        "disks": disk_metrics(),
        "uptime": uptime,
        "boot_time": time.time() - uptime,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    }


def inspect_containers(ids):
    if not ids:
        return []
    if any(not re.fullmatch(r"[a-f0-9]{12,64}", item) for item in ids):
        raise ValueError("Invalid container identity")
    result = []
    output = run_command(["docker", "inspect", "--format", INSPECT_FORMAT, *ids])
    for line in output.splitlines():
        item = json.loads(line)
        if str(item.get("oneoff", "")).lower() == "true":
            continue
        state = item.pop("state")
        health = state.get("Health", {})
        item.update(
            status=state.get("Status"),
            health=health.get("Status", "none"),
            started_at=state.get("StartedAt"),
            finished_at=state.get("FinishedAt"),
            exit_code=state.get("ExitCode"),
            oom_killed=state.get("OOMKilled", False),
            health_log=[
                {"exit_code": h.get("ExitCode"), "end": h.get("End"), "output": h.get("Output", "")[:512]}
                for h in health.get("Log", [])[-2:]
            ],
        )
        result.append(item)
    return result


def snapshot(policy):
    result = {"ts": time.time(), "host": None, "projects": {}, "errors": []}
    if policy.get("host_metrics", {}).get("enabled", True):
        try:
            result["host"] = host_metrics(policy.get("host_metrics", {}).get("cpu_sample_seconds", 1))
        except (OSError, ValueError, KeyError) as exc:
            result["errors"].append(f"Метрики хоста недоступны ({type(exc).__name__})")
    all_containers = []
    for name, project in policy["projects"].items():
        try:
            ids = run_command(
                [
                    "docker",
                    "ps",
                    "-aq",
                    "--filter",
                    "label=com.docker.compose.project=" + project["compose"]["project_name"],
                ]
            ).split()
            containers = inspect_containers(ids)
            allowed = set(
                project["compose"]["required_services"] + project["compose"].get("optional_services", [])
            )
            containers = [
                c
                for c in containers
                if c["service"] in allowed and c["project"] == project["compose"]["project_name"]
            ]
            all_containers.extend(containers)
            result["projects"][name] = {"containers": containers, "error": None}
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            result["projects"][name] = {
                "containers": [],
                "error": "Docker недоступен или контейнеры изменились при сборе",
            }
    running = [c["id"] for c in all_containers if c["status"] == "running"]
    if running:
        try:
            rows = run_command(
                ["docker", "stats", "--no-stream", "--no-trunc", "--format", "{{json .}}", *running]
            )
            stats = {r["ID"]: r for r in (json.loads(line) for line in rows.splitlines())}
            for container in all_containers:
                container["stats"] = stats.get(container["id"])
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            result["errors"].append("Docker stats недоступен")
    return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_diagnostics(project):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    results = {}
    for name, url in project.get("diagnostics", {}).items():
        started = time.monotonic()
        try:
            try:
                response = opener.open(url, timeout=6)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                body = response.read(65537)
                raw = json.loads(body) if len(body) <= 65536 else None
                data = None
                if isinstance(raw, dict):
                    data = {key: str(raw.get(key, ""))[:128] for key in ("service", "status")}
                    checks = raw.get("checks")
                    data["checks"] = {
                        key: "ok" if checks[key] == "ok" else "error"
                        for key in ("postgres", "redis", "nginx", "web", "api")
                        if isinstance(checks, dict) and key in checks
                    }
                results[name] = {
                    "status_code": response.code,
                    "data": data,
                    "latency_ms": round(1000 * (time.monotonic() - started), 1),
                }
        except (OSError, ValueError):
            results[name] = {"error": "Локальная HTTP-проверка не выполнена"}
    return results


def write_atomic(path, data):
    temp = path.with_suffix(".tmp")
    with temp.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def container_age(container):
    try:
        return (
            time.time() - datetime.fromisoformat(container["started_at"].replace("Z", "+00:00")).timestamp()
        )
    except (ValueError, TypeError, KeyError):
        return 0


class ActionRejected(ValueError):
    """The Docker mutation has definitely not been submitted."""


def action(policy, request, state_dir=ACTION_DIR):
    project = policy["projects"][request["service"]]
    recovery = project["recovery"]
    component, kind, automatic = request["component"], request["kind"], request.get("automatic", False)
    if kind not in {"start", "restart"} or not re.fullmatch(r"[a-zA-Z0-9_-]{16,64}", request["action_id"]):
        raise ActionRejected("Invalid action")
    key = "automatic_restart_services" if automatic else "manual_" + kind + "_services"
    if component not in recovery.get(key, []) or (
        automatic and (recovery["mode"] != "safe_restart" or kind != "restart")
    ):
        raise ActionRejected("Действие не разрешено настройками бота")
    try:
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError:
        raise ActionRejected("Нет прав на создание журнала действий; команда Docker не отправлена") from None
    with (state_dir / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "denied", "detail": "Другое действие уже выполняется на сервере"}
        state_file = state_dir / "actions.json"
        history = json.loads(state_file.read_text()) if state_file.exists() else {}
        if request["action_id"] in history:
            return history[request["action_id"]]
        if any(a["status"] in {"pending", "unknown"} for a in history.values()):
            return {"status": "denied", "detail": "Есть действие с неизвестным результатом; нужна сверка"}
        prior = [
            a
            for a in history.values()
            if a["service"] == request["service"]
            and a["component"] == component
            and a["created"] > time.time() - max(21600, recovery["cooldown_seconds"])
        ]
        if (
            any(a["created"] > time.time() - recovery["cooldown_seconds"] for a in prior)
            or len([a for a in prior if a["created"] > time.time() - 21600]) >= recovery["max_actions_per_6h"]
        ):
            return {"status": "denied", "detail": "Серверный лимит действий исчерпан"}
        try:
            matches = inspect_containers([request["container_id"]])
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            raise ActionRejected("Не удалось подтвердить контейнер перед отправкой команды") from None
        if len(matches) != 1:
            raise ActionRejected("Контейнер больше не существует")
        container = matches[0]
        if container["project"] != project["compose"]["project_name"] or container["service"] != component:
            raise ActionRejected("Контейнер не принадлежит разрешённому проекту")
        if container["started_at"] != request["expected_started_at"]:
            raise ActionRejected("Контейнер уже изменился; нужна свежая проверка")
        if automatic and (
            container["status"] != "running"
            or container["health"] != "unhealthy"
            or container["oom_killed"]
            or container_age(container) < recovery["native_restart_wait_seconds"]
        ):
            raise ActionRejected("Состояние контейнера не допускает автоматический restart")
        if kind == "start" and container["status"] not in {"exited", "created"}:
            raise ActionRejected("Контейнер не остановлен")
        if kind == "restart" and container["status"] != "running":
            raise ActionRejected(
                "Для restart контейнер должен работать; используйте start для остановленного"
            )
        result = {
            "status": "pending",
            "service": request["service"],
            "component": component,
            "created": time.time(),
            "before_started_at": container["started_at"],
            "container_id": container["id"],
            "detail": "Действие зарегистрировано",
        }
        history[request["action_id"]] = result
        write_atomic(state_file, history)
        try:
            args = ["docker", kind]
            if kind == "restart":
                args += ["--time", str(recovery.get("stop_timeout_seconds", 30))]
            run_command(args + [container["id"]], timeout=recovery.get("stop_timeout_seconds", 30) + 30)
            result.update(status="executed", detail="Команда выполнена; требуется проверка healthcheck")
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            result.update(
                status="unknown", detail="Результат команды неизвестен; автоматический повтор запрещён"
            )
        write_atomic(state_file, history)
        return result


def reconcile(policy, request, state_dir=ACTION_DIR):
    """Only a changed start time plus healthy state resolves an uncertain action automatically."""
    if not (state_dir / "actions.json").exists():
        return {"status": "not_found"}
    with (state_dir / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        history = json.loads((state_dir / "actions.json").read_text())
        record = history.get(request["action_id"])
        if not record:
            return {"status": "not_found"}
        if record["service"] not in policy["projects"]:
            raise PermissionError("Unknown project")
        if record["status"] in {"pending", "unknown"}:
            containers = inspect_containers([record["container_id"]])
            if (
                containers
                and containers[0]["health"] == "healthy"
                and containers[0]["status"] == "running"
                and (containers[0]["started_at"] != record["before_started_at"])
            ):
                record.update(
                    status="executed", detail="Новый запуск и healthy подтверждены повторной диагностикой"
                )
                write_atomic(state_dir / "actions.json", history)
        return record


def dispatch(policy, request):
    operation = request.get("operation")
    if operation == "snapshot":
        return snapshot(policy)
    if operation == "reconcile":
        return reconcile(policy, request)
    service = request.get("service")
    if service not in policy["projects"]:
        if operation == "action":
            return {"status": "denied", "detail": "Проект отсутствует в настройках бота"}
        raise PermissionError("Неизвестный проект")
    project = policy["projects"][service]
    if operation == "logs":
        return analyze_logs(project["logs"])
    if operation == "diagnostics":
        return local_diagnostics(project)
    if operation == "action":
        try:
            return action(policy, request)
        except ActionRejected as exc:
            # These validation/inspection errors occur before the command is registered.
            # Command failures after registration are handled inside action() as unknown.
            return {"status": "denied", "detail": "Команда не отправлена: " + str(exc)}
    raise PermissionError("Операция не разрешена")
