from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from datetime import datetime

import httpx

from .config import Config
from .db import ActionDenied, Database
from .http_checks import check_service
from .reports import (
    detailed_block,
    latency_detail,
    service_text,
    size,
    unstable_detail,
)
from .security import scrub
from .ssh import RemoteError, SSHClient


def auth_version(config):
    value = config.telegram.password_version + ":" + config.telegram.password_hash.get_secret_value()
    return hashlib.sha256(value.encode()).hexdigest()


def evaluate_containers(service, project):
    required = service.compose.required_services
    expected = sum(service.compose.expected_replicas.get(name, 1) for name in required)
    if not project or project.get("error"):
        return {
            "containers": [],
            "healthy_count": 0,
            "expected_count": expected,
            "container_known": False,
            "problems": ["Состояние контейнеров неизвестно"],
        }
    containers = project.get("containers", [])
    healthy, problems = 0, []
    for name in required:
        matches = [c for c in containers if c["service"] == name]
        count = service.compose.expected_replicas.get(name, 1)
        if len(matches) != count:
            problems.append(f"{name}: найдено {len(matches)}, ожидается {count}")
        for item in matches:
            if item["status"] == "running" and item["health"] == "healthy":
                healthy += 1
            else:
                problems.append(f"{name}: {item['status']} / {item['health']}")
    return {
        "containers": containers,
        "healthy_count": healthy,
        "expected_count": expected,
        "container_known": True,
        "problems": problems,
    }


class Engine:
    def __init__(self, config: Config, db: Database, remote=None, http=None):
        self.config, self.db = config, db
        self.remote = remote or SSHClient(config)
        self.http = http or httpx.AsyncClient(
            trust_env=False,
            verify=True,
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
        self.auth_version = auth_version(config)
        self.check_task = None
        self.background = set()
        self.host_action_locks = {host: asyncio.Lock() for host in config.hosts}

    async def close(self):
        tasks = [*self.background, *([self.check_task] if self.check_task else [])]
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await self.remote.close()
        await self.http.aclose()

    def spawn(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.background.add(task)

        def finished(done):
            self.background.discard(done)
            if not done.cancelled():
                done.exception()

        task.add_done_callback(finished)
        return task

    async def check(self, initiator="вручную", automatic=False):
        # All callers share one cycle. Manual callers never turn a read-only cycle into a mutating one.
        if self.check_task is None or self.check_task.done():
            self.check_task = asyncio.create_task(self._cycle(initiator, automatic))
        return await asyncio.shield(self.check_task)

    async def latest(self):
        return await self.db.state("latest_report")

    async def notify(self, key, text, *, scope=None, report_id=None):
        await self.db.enqueue(
            key,
            scrub(text, self.config.secret_values()),
            self.auth_version,
            scope=scope,
            report_id=report_id,
        )

    async def _host(self, name):
        cfg = self.config.hosts[name]
        result = {
            "id": name,
            "title": cfg.title,
            "ts": time.time(),
            "metrics": None,
            "projects": {},
            "ok": False,
            "errors": [],
        }
        try:
            value = await self.remote.call(name, "snapshot", timeout=cfg.ssh.snapshot_timeout_seconds)
            result.update(
                ts=value["ts"],
                metrics=value.get("host"),
                projects=value.get("projects", {}),
                ok=True,
                errors=value.get("errors", []),
            )
        except RemoteError as exc:
            result["errors"].append(str(exc))
        return result

    async def check_logs(self, name):
        """Run an explicit, read-only log check; the result is not persisted."""
        service = self.config.services[name]
        if not service.logs.enabled:
            return {"disabled": True}
        try:
            result = await self.remote.call(
                service.host,
                "logs",
                service=name,
                timeout=service.logs.scan_timeout_seconds
                + self.config.hosts[service.host].ssh.connect_timeout_seconds
                + 5,
            )
            return scrub(result, self.config.secret_values())
        except RemoteError as exc:
            return {"complete": False, "errors": [str(exc)]}

    async def _diagnostics(self, name):
        cfg = self.config.services[name]
        try:
            diagnostic = await self.remote.call(
                cfg.host,
                "diagnostics",
                service=name,
                timeout=self.config.hosts[cfg.host].ssh.command_timeout_seconds,
            )
        except RemoteError:
            diagnostic = {"error": "Локальная диагностика недоступна"}
        return {"diagnostics": diagnostic}

    async def _cycle(self, initiator, automatic):
        started = time.time()
        deadline = time.monotonic() + self.config.monitor.cycle_timeout_seconds
        run_id = await self.db.execute(
            "INSERT INTO check_runs(started,initiator,config_revision) VALUES(?,?,?)",
            (started, initiator, self.config.revision()),
        )
        previous = await self.latest() or {"services": {}}
        tasks, extra_tasks = {}, {}
        for name, cfg in self.config.services.items():
            recovering = previous["services"].get(name, {}).get("status") in {"DOWN", "RECOVERING"}
            tasks["service:" + name] = asyncio.create_task(
                check_service(self.http, cfg, self.config.monitor.http, recovering=recovering)
            )
        for name in self.config.hosts:
            tasks["host:" + name] = asyncio.create_task(self._host(name))
        try:
            done, pending = await asyncio.wait(tasks.values(), timeout=max(0.1, deadline - time.monotonic()))
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            results, errors = {}, []
            for key, task in tasks.items():
                if task in done and not task.cancelled() and task.exception() is None:
                    results[key] = task.result()
                else:
                    errors.append(f"{key}: сбор не завершён")
            hosts = {
                name: results.get(
                    "host:" + name,
                    {
                        "id": name,
                        "title": cfg.title,
                        "ts": started,
                        "ok": False,
                        "metrics": None,
                        "projects": {},
                        "errors": ["SSH-сбор не завершён"],
                    },
                )
                for name, cfg in self.config.hosts.items()
            }
            services = {}
            for name, cfg in self.config.services.items():
                http = results.get("service:" + name, {})
                required = [item for item in http.values() if item.get("enabled") and item.get("required")]
                containers = evaluate_containers(cfg, hosts[cfg.host]["projects"].get(name))
                status = "OK"
                if not http or not required:
                    status = "UNKNOWN"
                elif any(not item["ok"] for item in required):
                    status = (
                        "RECOVERING"
                        if all(item.get("last_ok") for item in required)
                        else (
                            "DOWN"
                            if any(not item["ok"] and item["id"] == "api" for item in required)
                            else "DEGRADED"
                        )
                    )
                elif not containers["container_known"] or containers["problems"]:
                    status = "DEGRADED"
                maintenance = await self.db.maintenance("host:" + cfg.host) or await self.db.maintenance(
                    "service:" + name
                )
                services[name] = {
                    "id": name,
                    "title": cfg.title,
                    "host": cfg.host,
                    "host_title": self.config.hosts[cfg.host].title,
                    "ts": started,
                    "status": status,
                    "http": http,
                    "maintenance": maintenance,
                    **containers,
                }
            extra_tasks = {
                name: asyncio.create_task(self._diagnostics(name))
                for name, data in services.items()
                if hosts[data["host"]]["ok"]
            }
            if extra_tasks:
                complete, pending = await asyncio.wait(
                    extra_tasks.values(), timeout=max(0.1, deadline - time.monotonic())
                )
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                for name, task in extra_tasks.items():
                    if task in complete and not task.cancelled() and task.exception() is None:
                        services[name].update(task.result())
                    else:
                        services[name]["diagnostics"] = {"error": "Локальная диагностика недоступна"}
                        errors.append(f"{name}: локальная диагностика неполная")
            report = {
                "id": run_id,
                "started": started,
                "finished": time.time(),
                "initiator": initiator,
                "duration_seconds": time.time() - started,
                "services": services,
                "hosts": hosts,
                "errors": errors,
                "slow_response_ms": self.config.monitor.http.slow_response_ms,
            }
            for host_name, host_data in report["hosts"].items():
                host_data["thresholds"] = self.config.hosts[host_name].host_metrics.thresholds.model_dump()
            report = scrub(report, self.config.secret_values())
            # Commit the whole snapshot before any notification or recovery decision.
            async with self.db.transaction() as conn:
                await conn.execute(
                    "UPDATE check_runs SET finished=?,report=? WHERE id=?",
                    (report["finished"], json.dumps(report, ensure_ascii=False), run_id),
                )
                await conn.execute(
                    "INSERT OR REPLACE INTO runtime_state VALUES('latest_report',?)",
                    (json.dumps(report, ensure_ascii=False),),
                )
                for name, data in services.items():
                    await conn.execute(
                        "INSERT OR REPLACE INTO service_state VALUES(?,?,?)",
                        (
                            name,
                            started,
                            json.dumps(scrub(data, self.config.secret_values()), ensure_ascii=False),
                        ),
                    )
                for name, data in hosts.items():
                    await conn.execute(
                        "INSERT INTO host_samples(host,ts,data) VALUES(?,?,?)",
                        (
                            name,
                            started,
                            json.dumps(scrub(data, self.config.secret_values()), ensure_ascii=False),
                        ),
                    )
            await self.db.set_state("last_cycle", time.time())
            await self._incidents(report)
            await self.reconcile_actions()
            if automatic:
                for name, data in report["services"].items():
                    candidate = self.automatic_candidate(name, data, report["hosts"][data["host"]])
                    if candidate and not self.host_action_locks[data["host"]].locked():
                        self.spawn(self._automatic_action(name, candidate))
            await self.db.cleanup(self.config.storage)
            return report
        finally:
            all_tasks = [*tasks.values(), *extra_tasks.values()]
            for task in all_tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*all_tasks, return_exceptions=True)

    async def _host_issues(self, name, host):
        issues = {}
        if not host["ok"]:
            return {
                "ssh": {
                    "severity": 2,
                    "detail": detailed_block(
                        "SSH недоступен из точки мониторинга: состояние сервера, "
                        "контейнеров и ресурсов неизвестно."
                    ),
                }
            }, False
        metrics = host.get("metrics")
        if not metrics:
            if self.config.hosts[name].host_metrics.enabled:
                issues["metrics"] = {
                    "severity": 1,
                    "detail": detailed_block("Не удалось получить метрики CPU, RAM и дисков сервера."),
                }
            return issues, False
        cfg = self.config.hosts[name].host_metrics.thresholds
        cpu, ram = metrics["cpu"]["used_pct"], metrics["memory"]["used_pct"]
        load = metrics["load"][1] / metrics["cpu"]["count"]
        for key, value, warn, critical in (
            ("CPU", cpu, cfg.cpu_warn_pct, cfg.cpu_critical_pct),
            ("RAM", ram, cfg.ram_warn_pct, cfg.ram_critical_pct),
            ("load5/CPU", load, cfg.load5_per_cpu_warn, cfg.load5_per_cpu_critical),
        ):
            level = 2 if value >= critical else 1 if value >= warn else 0
            active = await self.db.signal(f"host:{name}:{key}", level, confirm=cfg.resource_confirm_cycles)
            if active:
                if key == "CPU":
                    description = (
                        f"Загрузка процессора выше порога: {value:.1f}% (порог {warn:g}% / {critical:g}%)."
                    )
                    lines = [
                        f"CPU: {value:.1f}%",
                        f"порог: {warn:g}% / {critical:g}%",
                        f"vCPU: {metrics['cpu']['count']}",
                    ]
                elif key == "RAM":
                    description = (
                        f"Занятая оперативная память выше порога: {value:.1f}% "
                        f"(порог {warn:g}% / {critical:g}%)."
                    )
                    lines = [
                        f"RAM: {value:.1f}%",
                        f"порог: {warn:g}% / {critical:g}%",
                        f"всего: {size(metrics['memory']['total'])}",
                        f"доступно: {size(metrics['memory']['available'])}",
                    ]
                else:
                    description = (
                        f"Средняя очередь задач за 5 минут выше порога: {value:.2f} "
                        f"на vCPU (порог {warn:g} / {critical:g})."
                    )
                    lines = [
                        f"load5: {metrics['load'][1]:.2f}",
                        f"vCPU: {metrics['cpu']['count']}",
                        f"load5/vCPU: {value:.2f}",
                        f"порог: {warn:g} / {critical:g}",
                    ]
                issues[key] = {"severity": active, "detail": detailed_block(description, lines)}
        disks = metrics["disks"]
        if not disks.get("complete"):
            disk_errors = disks.get("errors") or []
            description = "Дисковая сводка неполная: часть файловых систем не прочитана."
            if disk_errors:
                description += " " + "; ".join(str(error) for error in disk_errors[:3])
            issues["disk_collection"] = {"severity": 1, "detail": detailed_block(description)}
        disk_severity = 0
        disk_sentences = []
        disk_lines = []
        if disks.get("total"):
            free_pct = 100 * disks["available"] / disks["total"]
            free_gb = disks["available"] / 1000**3
            critical = free_pct < cfg.disk_free_critical_pct or free_gb < cfg.disk_free_critical_gb
            warning = free_pct < cfg.disk_free_warn_pct or free_gb < cfg.disk_free_warn_gb
            active = await self.db.signal(f"host:{name}:disk", 2 if critical else 1 if warning else 0)
            if active:
                disk_severity = max(disk_severity, active)
                disk_sentences.append(
                    f"Свободного места на сервере мало: {free_pct:.1f}% "
                    f"({size(disks['available'])} из {size(disks['total'])}), "
                    f"порог предупреждения {cfg.disk_free_warn_pct:g}%, "
                    f"критический {cfg.disk_free_critical_pct:g}%."
                )
                disk_lines.extend(
                    [
                        f"доступно: {size(disks['available'])} / {size(disks['total'])}",
                        f"свободно: {free_pct:.1f}%",
                        f"порог: {cfg.disk_free_warn_pct:g}% / {cfg.disk_free_critical_pct:g}%",
                        f"объёмный порог: {cfg.disk_free_warn_gb:g} GB / {cfg.disk_free_critical_gb:g} GB",
                    ]
                )
            for filesystem in disks["filesystems"]:
                for metric, warn, critical in (
                    ("free_pct", cfg.disk_free_warn_pct, cfg.disk_free_critical_pct),
                    ("inode_free_pct", cfg.inode_free_warn_pct, cfg.inode_free_critical_pct),
                ):
                    value = filesystem.get(metric)
                    if value is None:
                        continue
                    category = f"disk:{filesystem['source']}:{metric}"
                    level = 2 if value < critical else 1 if value < warn else 0
                    active = await self.db.signal(f"host:{name}:{category}", level)
                    if active:
                        disk_severity = max(disk_severity, active)
                        source = filesystem["source"]
                        if metric == "free_pct":
                            disk_sentences.append(
                                f"Файловая система {source}: свободно {value:.2f}% "
                                f"(порог предупреждения {warn:g}%, критический {critical:g}%)."
                            )
                            metric_label = "свободное место"
                        else:
                            disk_sentences.append(
                                f"Файловая система {source}: свободно inode {value:.2f}% "
                                f"(порог предупреждения {warn:g}%, критический {critical:g}%)."
                            )
                            metric_label = "inode"
                        disk_lines.extend(
                            [
                                f"ФС: {source}",
                                f"  {metric_label}: {value:.2f}%",
                                f"  порог: {warn:g}% / {critical:g}%",
                            ]
                        )
        if disk_severity:
            issues["disk"] = {
                "severity": disk_severity,
                "detail": detailed_block(" ".join(disk_sentences), disk_lines),
            }
        collection_errors = [str(error) for error in host.get("errors", [])]
        if collection_errors:
            issues["collection"] = {
                "severity": 1,
                "detail": detailed_block("Ошибки сбора данных: " + "; ".join(collection_errors)),
            }
        return issues, disks.get("complete", False)

    async def _incidents(self, report):
        for name, host in report["hosts"].items():
            issues, complete = await self._host_issues(name, host)
            host["resource_problem"] = any(key not in {"ssh", "metrics", "collection"} for key in issues)
            if not host["ok"]:
                affected = [service for service, cfg in self.config.services.items() if cfg.host == name]
                issues["ssh"]["detail"] += "\nПриложения: " + ", ".join(affected)
            events = await self.db.incident_updates(
                "host:" + name,
                issues,
                complete=complete,
                reminders=self.config.monitor.reminders_seconds,
                auth_version=self.auth_version,
                muted=bool(await self.db.maintenance("host:" + name)),
                label=host.get("title", name),
                report_id=report["id"],
            )
            for key, message in events:
                await self.notify(key, message, scope="host:" + name, report_id=report["id"])
        for name, data in report["services"].items():
            host = report["hosts"][data["host"]]
            issues = {}
            if data["status"] != "OK":
                issues["availability"] = {
                    "severity": 2 if data["status"] == "DOWN" else 1,
                    "detail": service_text(
                        data,
                        self.config.monitor.report_timezone,
                        slow_ms=self.config.monitor.http.slow_response_ms,
                    ),
                }
            slow = any(
                r.get("ok") and r.get("latency_ms", 0) > self.config.monitor.http.slow_response_ms
                for r in data["http"].values()
            )
            slow_active = await self.db.signal(
                "slow:" + name,
                int(slow) if data["http"] else None,
                confirm=self.config.monitor.http.slow_confirm_cycles,
            )
            if slow_active:
                issues["latency"] = {
                    "severity": 1,
                    "detail": latency_detail(data, self.config.monitor.http.slow_response_ms),
                }
            transient = any(r.get("transient") for r in data["http"].values())
            if await self.db.signal("transient:" + name, int(transient), confirm=2):
                issues["unstable"] = {
                    "severity": 1,
                    "detail": unstable_detail(data),
                }
            # Suppress child alerts while the host diagnostic channel is unavailable.
            if host["ok"]:
                events = await self.db.incident_updates(
                    "service:" + name,
                    issues,
                    complete=data["container_known"],
                    reminders=self.config.monitor.reminders_seconds,
                    auth_version=self.auth_version,
                    muted=bool(data["maintenance"]),
                    label=data.get("title", name),
                    report_id=report["id"],
                )
                for key, message in events:
                    await self.notify(key, message, scope="service:" + name, report_id=report["id"])

    def resources_safe(self, host_id, host):
        """Recovery uses the current sample, independent of alert debounce counters."""
        metrics = host.get("metrics")
        if not host["ok"] or not metrics or host.get("errors"):
            return False
        cfg = self.config.hosts[host_id].host_metrics.thresholds
        disks = metrics["disks"]
        if not disks.get("complete") or not disks.get("total"):
            return False
        if (
            metrics["cpu"]["used_pct"] >= cfg.cpu_warn_pct
            or metrics["memory"]["used_pct"] >= cfg.ram_warn_pct
            or metrics["load"][1] / metrics["cpu"]["count"] >= cfg.load5_per_cpu_warn
            or 100 * disks["available"] / disks["total"] < cfg.disk_free_warn_pct
            or disks["available"] / 1000**3 < cfg.disk_free_warn_gb
        ):
            return False
        return all(
            item.get("free_pct", 100) >= cfg.disk_free_warn_pct
            and (item.get("inode_free_pct") is None or item["inode_free_pct"] >= cfg.inode_free_warn_pct)
            for item in disks["filesystems"]
        )

    def automatic_candidate(self, name, data, host):
        cfg = self.config.services[name]
        if (
            cfg.recovery.mode != "safe_restart"
            or data["maintenance"]
            or not host["ok"]
            or host.get("resource_problem")
        ):
            return None
        if not data["container_known"] or not self.resources_safe(cfg.host, host):
            return None
        if any(
            result.get("error") in {"connection_dns_or_tls", "unexpected_response"}
            for result in data["http"].values()
        ):
            return None
        for component in cfg.recovery.automatic_restart_services:
            matches = [c for c in data["containers"] if c["service"] == component]
            if len(matches) != 1:
                continue
            container = matches[0]
            if (
                container["status"] != "running"
                or container["health"] != "unhealthy"
                or container["oom_killed"]
            ):
                continue
            # All other required components must be known, present and healthy.
            others = [name for name in cfg.compose.required_services if name != component]
            if not all(
                len(
                    [
                        c
                        for c in data["containers"]
                        if c["service"] == name and c["status"] == "running" and c["health"] == "healthy"
                    ]
                )
                == cfg.compose.expected_replicas.get(name, 1)
                for name in others
            ):
                continue
            if (
                component == "api"
                and data.get("diagnostics", {}).get("local_api_url", {}).get("status_code") == 200
            ):
                continue
            try:
                age = (
                    time.time()
                    - datetime.fromisoformat(container["started_at"].replace("Z", "+00:00")).timestamp()
                )
            except (ValueError, KeyError):
                continue
            if age >= cfg.recovery.native_restart_wait_seconds:
                return container
        return None

    async def _automatic_action(self, name, container):
        try:
            await self.perform_action(
                name,
                container["service"],
                "restart",
                container["id"],
                container["started_at"],
                automatic=True,
            )
        except ActionDenied:
            pass
        except Exception as exc:
            await self.notify(
                f"recovery-error:{name}:{int(time.time() // 1800)}",
                f"⚠️ {name}: восстановление не выполнено ({type(exc).__name__})",
                scope="service:" + name,
            )

    async def perform_action(
        self, name, component, kind, container_id, expected_started_at, *, automatic=False, requester=None
    ):
        cfg = self.config.services[name]
        key = "automatic_restart_services" if automatic else "manual_" + kind + "_services"
        if kind not in {"start", "restart"} or component not in getattr(cfg.recovery, key, []):
            raise ActionDenied("Действие не разрешено конфигурацией")
        if automatic and (kind != "restart" or cfg.recovery.mode != "safe_restart"):
            raise ActionDenied("Автовосстановление выключено")
        if self.host_action_locks[cfg.host].locked():
            raise ActionDenied("На сервере уже выполняется действие")
        async with self.host_action_locks[cfg.host]:
            if await self.db.maintenance("host:" + cfg.host) or await self.db.maintenance("service:" + name):
                raise ActionDenied("Включён режим обслуживания")
            fresh = await self._host(cfg.host)
            if not fresh["ok"]:
                raise ActionDenied("Нет свежей SSH-диагностики")
            current = evaluate_containers(cfg, fresh["projects"].get(name))
            matches = [
                c for c in current["containers"] if c["id"] == container_id and c["service"] == component
            ]
            if len(matches) != 1 or matches[0]["started_at"] != expected_started_at:
                raise ActionDenied("Контейнер изменился; выполните новую проверку")
            if kind == "start" and matches[0]["status"] not in {"exited", "created"}:
                raise ActionDenied("Start доступен только для остановленного контейнера")
            if kind == "restart" and matches[0]["status"] != "running":
                raise ActionDenied(
                    "Restart доступен только для работающего контейнера; для остановленного используйте Start"
                )
            if automatic:
                http = await check_service(self.http, cfg, self.config.monitor.http)
                diagnostic = await self.remote.call(cfg.host, "diagnostics", service=name)
                data = {**current, "maintenance": None, "http": http, "diagnostics": diagnostic}
                if not self.automatic_candidate(name, data, fresh):
                    raise ActionDenied("Условия автоматического восстановления больше не выполняются")
            action_id = uuid.uuid4().hex
            await self.db.reserve_action(
                action_id, cfg.host, name, component, container_id, kind, automatic, requester, cfg.recovery
            )
            await self.notify(
                f"action:{action_id}:start",
                f"♻️ {cfg.title} / {component}: {kind}\n"
                f"{'Автоматическое действие' if automatic else 'Подтверждено администратором'}\n"
                f"ID действия: {action_id[:8]}",
                scope="service:" + name,
            )
            try:
                await self.db.action_status(action_id, "running", "Команда отправляется")
                response = await self.remote.call(
                    cfg.host,
                    "action",
                    service=name,
                    component=component,
                    kind=kind,
                    automatic=automatic,
                    container_id=container_id,
                    expected_started_at=expected_started_at,
                    action_id=action_id,
                    timeout=cfg.recovery.stop_timeout_seconds + 45,
                )
                if response["status"] != "executed":
                    status = "denied" if response["status"] == "denied" else "unknown"
                    await self.db.action_status(action_id, status, response.get("detail", status))
                    await self.notify(
                        f"action:{action_id}:result",
                        f"⚠️ {name}/{component}: {response.get('detail', status)}",
                        scope="service:" + name,
                    )
                    return response
                deadline = time.monotonic() + cfg.recovery.verify_timeout_seconds
                while time.monotonic() < deadline:
                    fresh = await self._host(cfg.host)
                    state = evaluate_containers(cfg, fresh["projects"].get(name))
                    target = [c for c in state["containers"] if c["id"] == container_id]
                    if (
                        target
                        and target[0]["status"] == "running"
                        and target[0]["health"] == "healthy"
                        and (target[0]["started_at"] != expected_started_at)
                    ):
                        async with asyncio.timeout(max(0.1, deadline - time.monotonic())):
                            http = await check_service(
                                self.http, cfg, self.config.monitor.http, recovering=True
                            )
                        if all(r.get("ok") for r in http.values() if r.get("enabled") and r.get("required")):
                            await self.db.action_status(
                                action_id, "success", "Healthcheck и HTTP подтвердили восстановление"
                            )
                            await self.notify(
                                f"action:{action_id}:result",
                                f"✅ {name}/{component}: восстановлен после {kind}\n"
                                f"Подтверждены Docker healthcheck и {self.config.monitor.http.recovery_successes} HTTP-проверки",
                                scope="service:" + name,
                            )
                            return {"status": "success", "detail": "Восстановление подтверждено"}
                    await asyncio.sleep(min(10, max(0.1, deadline - time.monotonic())))
                await self.db.action_status(
                    action_id, "failed", "Команда выполнена, восстановление не подтверждено"
                )
                await self.notify(
                    f"action:{action_id}:result",
                    f"🔴 {name}/{component}: {kind} выполнен, сервис не восстановился. "
                    "Повтор ограничен политикой.",
                    scope="service:" + name,
                )
                return {"status": "failed", "detail": "Восстановление не подтверждено"}
            except (RemoteError, TimeoutError, asyncio.CancelledError):
                await self.db.action_status(
                    action_id, "unknown", "Результат действия неизвестен; требуется сверка"
                )
                await self.notify(
                    f"action:{action_id}:unknown",
                    f"⚠️ {name}/{component}: результат действия неизвестен. "
                    "Повтор заблокирован до сверки состояния.",
                    scope="service:" + name,
                )
                raise

    async def reconcile_actions(self):
        rows = await self.db.rows(
            "SELECT * FROM recovery_actions WHERE status IN ('pending','running','unknown')"
        )
        for row in rows:
            if self.host_action_locks[row["host"]].locked():
                continue
            try:
                result = await self.remote.call(row["host"], "reconcile", action_id=row["id"])
                if result["status"] == "executed":
                    await self.db.action_status(
                        row["id"], "reconciled", "Сервер подтвердил выполнение; актуальное состояние в отчёте"
                    )
                    await self.notify(
                        f"action:{row['id']}:reconciled",
                        f"ℹ️ {row['service']}/{row['component']}: "
                        "результат прежнего действия уточнён. Сервер подтвердил выполнение команды.",
                        scope="service:" + row["service"],
                    )
            except RemoteError:
                continue

    async def scheduler(self):
        while True:
            started = time.monotonic()
            try:
                await self.check("по расписанию", automatic=True)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                try:
                    await self.notify(
                        f"cycle-error:{int(time.time() // 1800)}",
                        f"⚠️ Цикл мониторинга не завершён ({type(exc).__name__})",
                    )
                except Exception:
                    pass
            await asyncio.sleep(max(1, self.config.monitor.interval_seconds - (time.monotonic() - started)))
