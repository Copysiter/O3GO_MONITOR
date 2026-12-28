"""Validated registry. Secrets are resolved only in the o3go_monitor process."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import yaml
from dotenv import load_dotenv
from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)

Name = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,49}$")]
Positive = Annotated[float, Field(gt=0)]


class ConfigError(ValueError):
    pass


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


def absolute_path(value: str) -> str:
    if not value.startswith("/") or ".." in PurePosixPath(value).parts or "\x00" in value:
        raise ValueError("An absolute path without '..' is required")
    return value


def http_url(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("An HTTP(S) URL without embedded credentials is required")
    if parsed.fragment:
        raise ValueError("URL fragments are not supported")
    return value


class HTTPSettings(Model):
    connect_timeout_seconds: Positive = 2
    total_timeout_seconds: Positive = 6
    max_response_bytes: int = Field(65536, ge=1024, le=1048576)
    attempts: int = Field(2, ge=1, le=5)
    retry_delay_seconds: float = Field(10, ge=0, le=60)
    recovery_successes: int = Field(2, ge=1, le=5)
    slow_response_ms: Positive = 1000
    slow_confirm_cycles: int = Field(2, ge=1)
    verify_tls: Literal[True] = True
    follow_redirects: Literal[False] = False


class Monitor(Model):
    interval_seconds: int = Field(300, ge=30)
    report_timezone: str = "Europe/Moscow"
    cycle_timeout_seconds: Positive = 90
    http: HTTPSettings = Field(default_factory=HTTPSettings)
    reminders_seconds: int = Field(1800, ge=60)

    @field_validator("report_timezone")
    @classmethod
    def timezone_exists(cls, value: str) -> str:
        ZoneInfo(value)
        return value


class Telegram(Model):
    token: SecretStr
    password_hash: SecretStr
    proxy_url: SecretStr | None = None
    password_version: str = "1"
    admin_user_ids: list[int] = Field(default_factory=list)
    private_chats_only: Literal[True] = True
    session_ttl_days: int = Field(30, ge=1, le=365)
    subscribe_after_login: bool = True
    login_max_attempts: int = Field(5, ge=1, le=20)
    login_window_seconds: int = Field(900, ge=30)
    global_login_max_attempts: int = Field(40, ge=5)

    @field_validator("proxy_url")
    @classmethod
    def valid_proxy(cls, value):
        if value is None or not value.get_secret_value().strip():
            return None
        raw = value.get_secret_value()
        parsed = urlsplit(raw)
        if (
            parsed.scheme not in {"http", "socks4", "socks5"}
            or not parsed.hostname
            or not parsed.port
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or any(character.isspace() for character in raw)
        ):
            raise ValueError("An HTTP/SOCKS4/SOCKS5 proxy URL with an explicit port is required")
        return value


class Storage(Model):
    sqlite_path: str = "/data/o3go_monitor.sqlite3"
    samples_retention_days: int = Field(30, ge=1)
    incidents_retention_days: int = Field(180, ge=1)
    actions_retention_days: int = Field(180, ge=1)


class Thresholds(Model):
    cpu_warn_pct: float = Field(85, gt=0, le=100)
    cpu_critical_pct: float = Field(95, gt=0, le=100)
    load5_per_cpu_warn: Positive = 1
    load5_per_cpu_critical: Positive = 2
    ram_warn_pct: float = Field(85, gt=0, le=100)
    ram_critical_pct: float = Field(95, gt=0, le=100)
    resource_confirm_cycles: int = Field(2, ge=1)
    disk_free_warn_pct: float = Field(15, ge=0, le=100)
    disk_free_critical_pct: float = Field(5, ge=0, le=100)
    disk_free_warn_gb: float = Field(
        5,
        ge=0,
        validation_alias=AliasChoices("disk_free_warn_gb", "disk_free_warn_gib"),
    )
    disk_free_critical_gb: float = Field(
        1,
        ge=0,
        validation_alias=AliasChoices("disk_free_critical_gb", "disk_free_critical_gib"),
    )
    inode_free_warn_pct: float = Field(15, ge=0, le=100)
    inode_free_critical_pct: float = Field(5, ge=0, le=100)

    @model_validator(mode="after")
    def ordered(self):
        for prefix in ("cpu", "ram"):
            if getattr(self, prefix + "_warn_pct") > getattr(self, prefix + "_critical_pct"):
                raise ValueError("Warning threshold must precede critical threshold")
        if self.load5_per_cpu_warn > self.load5_per_cpu_critical:
            raise ValueError("Load thresholds are reversed")
        for suffix in ("disk_free", "inode_free"):
            if getattr(self, suffix + "_warn_pct") < getattr(self, suffix + "_critical_pct"):
                raise ValueError("Free-space thresholds are reversed")
        if self.disk_free_warn_gb < self.disk_free_critical_gb:
            raise ValueError("Free-space thresholds are reversed")
        return self


class HostMetrics(Model):
    enabled: bool = True
    cpu_sample_seconds: float = Field(1, ge=0.1, le=5)
    thresholds: Thresholds = Field(default_factory=Thresholds)


class SSHDefaults(Model):
    connect_timeout_seconds: Positive = 5
    command_timeout_seconds: Positive = 20
    snapshot_timeout_seconds: Positive = 45
    python_path: str = "/usr/bin/python3"
    use_sudo: bool = False

    _path = field_validator("python_path")(absolute_path)


class SSH(SSHDefaults):
    host: str = Field(min_length=1)
    port: int = Field(22, ge=1, le=65535)
    user: str = Field(min_length=1)
    auth_method: Literal["password"] = "password"
    password: SecretStr
    known_hosts_file: str = "/run/secrets/known_hosts"


class Host(Model):
    title: str
    ssh: SSH
    host_metrics: HostMetrics = Field(default_factory=HostMetrics)


class Recovery(Model):
    mode: Literal["observe", "safe_restart"] = "observe"
    cooldown_seconds: int = Field(1800, ge=60)
    max_actions_per_6h: int = Field(2, ge=1, le=10)
    max_parallel_actions_per_host: Literal[1] = 1
    native_restart_wait_seconds: int = Field(120, ge=0)
    verify_timeout_seconds: int = Field(180, ge=10, le=600)
    stop_timeout_seconds: int = Field(30, ge=10, le=600)
    allow_automatic_start: Literal[False] = False
    allow_create_missing: Literal[False] = False
    automatic_restart_services: list[Name] = Field(default_factory=list)
    manual_restart_services: list[Name] = Field(default_factory=list)
    manual_start_services: list[Name] = Field(default_factory=list)


class LogDefaults(Model):
    enabled: bool = True
    levels: list[Literal["WARNING", "ERROR", "CRITICAL", "FATAL"]] = [
        "WARNING",
        "ERROR",
        "CRITICAL",
        "FATAL",
    ]
    scan_timeout_seconds: Positive = 60


class Logs(LogDefaults):
    directory: str
    source_timezone: str = "UTC"
    legacy_timestamps: bool = True
    components: dict[Name, str]

    _directory = field_validator("directory")(absolute_path)

    @field_validator("components")
    @classmethod
    def filenames(cls, values):
        for value in values.values():
            if not re.fullmatch(r"[a-zA-Z0-9_.-]+", value) or value in {".", ".."}:
                raise ValueError("Log names must be plain filenames")
        return values

    @field_validator("source_timezone")
    @classmethod
    def timezone_exists(cls, value):
        ZoneInfo(value)
        return value


class Check(Model):
    id: Name
    url: str | None = None
    path: str | None = None
    expected_service: str
    expected_checks: dict[str, str] = Field(default_factory=dict)
    enabled: bool = True
    required: bool = True

    @model_validator(mode="after")
    def address(self):
        if bool(self.url) == bool(self.path):
            raise ValueError("Specify exactly one of url or path")
        if self.url:
            http_url(self.url)
        if self.path and (not self.path.startswith("/") or self.path.startswith("//")):
            raise ValueError("Check path must start with one slash")
        return self

    def resolved_url(self, base: str | None) -> str:
        return self.url or (str(base).rstrip("/") + "/" + str(self.path).lstrip("/"))


class Compose(Model):
    directory: str
    files: list[str] = ["docker-compose.yml"]
    project_name: Name
    profiles: list[Name] = Field(default_factory=list)
    required_services: list[Name]
    optional_services: list[Name] = Field(default_factory=list)
    expected_replicas: dict[Name, int] = Field(default_factory=dict)

    _directory = field_validator("directory")(absolute_path)

    @model_validator(mode="after")
    def safe_files(self):
        for value in self.files:
            if PurePosixPath(value).is_absolute() or ".." in PurePosixPath(value).parts:
                raise ValueError("Compose files must remain within the project directory")
        if not self.files or not self.required_services:
            raise ValueError("Compose files and required services cannot be empty")
        if len(set(self.required_services)) != len(self.required_services):
            raise ValueError("Duplicate required service")
        if set(self.required_services) & set(self.optional_services):
            raise ValueError("Required and optional services overlap")
        if any(n < 1 for n in self.expected_replicas.values()):
            raise ValueError("Expected replicas must be positive")
        return self


class Service(Model):
    title: str
    host: Name
    base_url: str | None = None
    checks: list[Check]
    compose: Compose
    diagnostics: dict[str, str] = Field(default_factory=dict)
    recovery: Recovery = Field(default_factory=Recovery)
    logs: Logs

    @model_validator(mode="after")
    def consistent(self):
        if self.base_url:
            http_url(self.base_url)
        if any(c.path for c in self.checks) and not self.base_url:
            raise ValueError("A check with path requires base_url")
        if len({c.id for c in self.checks}) != len(self.checks):
            raise ValueError("Duplicate check id")
        if not any(c.enabled and c.required for c in self.checks):
            raise ValueError("At least one enabled required check is needed")
        for value in self.diagnostics.values():
            http_url(value)
            if urlsplit(value).hostname not in {"127.0.0.1", "::1", "localhost"}:
                raise ValueError("Local diagnostics must use a loopback URL")
        allowed = set(self.compose.required_services + self.compose.optional_services)
        for values in (
            self.recovery.automatic_restart_services,
            self.recovery.manual_restart_services,
            self.recovery.manual_start_services,
        ):
            if set(values) - allowed:
                raise ValueError("Recovery references an unknown Compose service")
        if set(self.recovery.automatic_restart_services) & {"db", "redis", "celery-beat"}:
            raise ValueError("Automatic recovery of stateful services/Beat is disabled")
        if any(s.startswith("worker") for s in self.recovery.automatic_restart_services):
            raise ValueError("Automatic worker restart is disabled")
        if (
            any(s.startswith("worker") for s in self.recovery.manual_restart_services)
            and self.recovery.stop_timeout_seconds < 300
        ):
            raise ValueError("Manual worker restart requires at least 300 seconds to stop")
        if "celery-beat" in self.recovery.manual_restart_services and self.recovery.stop_timeout_seconds < 30:
            raise ValueError("Beat requires at least 30 seconds to stop")
        return self


class Defaults(Model):
    ssh: SSHDefaults = Field(default_factory=SSHDefaults)
    host_metrics: HostMetrics = Field(default_factory=HostMetrics)
    recovery: Recovery = Field(default_factory=Recovery)
    logs: LogDefaults = Field(default_factory=LogDefaults)


class Config(Model):
    version: Literal[1] = 1
    monitor: Monitor = Field(default_factory=Monitor)
    telegram: Telegram
    storage: Storage = Field(default_factory=Storage)
    defaults: Defaults = Field(default_factory=Defaults)
    hosts: dict[Name, Host]
    services: dict[Name, Service]

    @model_validator(mode="after")
    def references(self):
        if not self.hosts or not self.services:
            raise ValueError("At least one host and service are required")
        identities = set()
        for name, service in self.services.items():
            if service.host not in self.hosts:
                raise ValueError("Service references an unknown host")
            identity = (service.host, service.compose.project_name)
            if identity in identities:
                raise ValueError("Duplicate Compose project on the same host")
            identities.add(identity)
            for component in (
                service.recovery.manual_restart_services + service.recovery.manual_start_services
            ):
                if len(f"action:start_container:{name}:{component}") > 64:
                    raise ValueError("Service/component names are too long for Telegram buttons")
        return self

    def secret_values(self) -> list[str]:
        return [
            self.telegram.token.get_secret_value(),
            self.telegram.password_hash.get_secret_value(),
            *([self.telegram.proxy_url.get_secret_value()] if self.telegram.proxy_url else []),
            *(h.ssh.password.get_secret_value() for h in self.hosts.values()),
        ]

    def revision(self) -> str:
        # SecretStr values serialize as masked strings, never as original credentials.
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()[:16]


def merge(base: dict, override: dict) -> dict:
    result = copy.deepcopy(base)
    for key, value in override.items():
        result[key] = (
            merge(result[key], value)
            if isinstance(value, dict) and isinstance(result.get(key), dict)
            else copy.deepcopy(value)
        )
    return result


class UniqueLoader(yaml.SafeLoader):
    """Reject duplicate keys instead of silently changing recovery policies."""


def unique_mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in result:
            raise ConfigError("Повторяющийся ключ YAML")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)


def resolve_env(value, environ: dict[str, str], require_secrets: bool):
    if isinstance(value, list):
        return [resolve_env(item, environ, require_secrets) for item in value]
    if not isinstance(value, dict):
        return value
    result = {}
    for key, item in value.items():
        if key.endswith("_env"):
            target = key[:-4]
            if target in value:
                raise ConfigError(f"Заданы одновременно {target} и {key}")
            if not isinstance(item, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", item):
                raise ConfigError(f"Неверное имя переменной в {key}")
            resolved = environ.get(item, "")
            if not resolved:
                if not require_secrets and target in {"token", "password", "password_hash"}:
                    resolved = "not-required-for-offline-command"
                elif target == "admin_user_ids":
                    resolved = "[]"
                elif target == "proxy_url":
                    resolved = None
                else:
                    raise ConfigError(f"Заполните переменную {item}")
            if target == "admin_user_ids":
                try:
                    resolved = (
                        json.loads(resolved)
                        if resolved.strip().startswith("[")
                        else [int(part.strip()) for part in resolved.split(",") if part.strip()]
                    )
                except (ValueError, TypeError):
                    raise ConfigError(f"В {item} нужны числовые Telegram ID") from None
            result[target] = resolved
        else:
            result[key] = resolve_env(item, environ, require_secrets)
    return result


def load_config(
    path: str | Path = "config/services.yml",
    *,
    env_file: str | None = ".env",
    environ: dict[str, str] | None = None,
    require_secrets: bool = True,
) -> Config:
    if env_file and environ is None:
        load_dotenv(env_file, override=False, interpolate=False)
    try:
        raw = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=UniqueLoader)
        if not isinstance(raw, dict):
            raise ConfigError("Корень YAML должен быть словарём")
        raw = resolve_env(raw, dict(os.environ) if environ is None else environ, require_secrets)
        defaults = raw.get("defaults", {})
        for host in raw.get("hosts", {}).values():
            host["ssh"] = merge(defaults.get("ssh", {}), host.get("ssh", {}))
            host["host_metrics"] = merge(defaults.get("host_metrics", {}), host.get("host_metrics", {}))
        for service in raw.get("services", {}).values():
            for section in ("recovery", "logs"):
                service[section] = merge(defaults.get(section, {}), service.get(section, {}))
        return Config.model_validate(raw)
    except ConfigError:
        raise
    except Exception as exc:
        # Pydantic and YAML exceptions can include secret input values.
        from pydantic import ValidationError

        if isinstance(exc, ValidationError):
            locations = [".".join(map(str, e["loc"])) for e in exc.errors(include_input=False)]
            raise ConfigError("Проверьте поля: " + ", ".join(locations)) from None
        raise ConfigError(f"Не удалось прочитать конфигурацию ({type(exc).__name__})") from None
