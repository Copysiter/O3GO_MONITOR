"""Build commands and their input on the bot; the server needs no installed O3GO Monitor code."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

BOOTSTRAP = """
import json, sys, types
try:
    if sys.version_info < (3, 9):
        print(json.dumps({"ok": False, "error_type": "UnsupportedPython"}))
        raise SystemExit(1)
    raw = sys.stdin.buffer.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("Request too large")
    payload = json.loads(raw)
    if payload["version"] != 1:
        raise ValueError("Unsupported protocol")
    package_name = "_o3go_monitor_ssh"
    package = types.ModuleType(package_name)
    package.__path__ = []
    sys.modules[package_name] = package
    for name in ("security", "log_reader", "probe"):
        module = types.ModuleType(package_name + "." + name)
        module.__package__ = package_name
        sys.modules[module.__name__] = module
        exec(compile(payload["modules"][name], "<o3go_monitor/" + name + ">", "exec"), module.__dict__)
    result = module.dispatch(payload["policy"], payload["request"])
    print(json.dumps({"ok": True, "result": module.scrub(result)}, ensure_ascii=False))
except Exception as error:
    print(json.dumps({"ok": False, "error_type": type(error).__name__}))
    raise SystemExit(1)
""".strip()


def host_policy(config, name):
    host = config.hosts[name]
    projects = {}
    for service_id, service in config.services.items():
        if service.host != name:
            continue
        logs = service.logs.model_dump()
        logs["optional_components"] = service.compose.optional_services
        projects[service_id] = {
            "compose": service.compose.model_dump(),
            "diagnostics": service.diagnostics,
            "logs": logs,
            "recovery": service.recovery.model_dump(),
        }
    return {"host_metrics": host.host_metrics.model_dump(), "projects": projects}


@lru_cache(maxsize=1)
def remote_modules():
    root = Path(__file__).resolve().parent
    return {
        name: (root / f"{name}.py").read_text(encoding="utf-8")
        for name in ("security", "log_reader", "probe")
    }


def remote_input(config, host_id, operation, **payload):
    return json.dumps(
        {
            "version": 1,
            "modules": remote_modules(),
            "policy": host_policy(config, host_id),
            "request": {"operation": operation, **payload},
        },
        ensure_ascii=False,
    )
