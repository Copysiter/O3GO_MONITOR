import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from o3go_monitor.remote import BOOTSTRAP, remote_input
from o3go_monitor.ssh import RemoteError, parse_response


def test_remote_input_has_only_selected_host_settings_and_no_credentials(config):
    raw = remote_input(config, "stat", "snapshot")
    assert len(raw.encode()) < 1024 * 1024
    data = json.loads(raw)
    assert set(data["policy"]["projects"]) == {"o3go", "o3go_wa"}
    assert data["request"] == {"operation": "snapshot"}
    for secret in config.secret_values():
        assert secret not in raw
    assert "telegram" not in data["policy"]
    assert "ssh" not in data["policy"]


def test_remote_program_runs_in_memory_without_installation(config, tmp_path):
    data = json.loads(remote_input(config, "stat", "snapshot"))
    data["policy"] = {"host_metrics": {"enabled": False}, "projects": {}}
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", BOOTSTRAP],
        input=json.dumps(data),
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 0, result.stderr
    response = json.loads(result.stdout)
    assert response["ok"] is True
    assert response["result"]["projects"] == {}
    assert response["result"]["errors"] == []
    assert list(tmp_path.iterdir()) == []


def test_remote_command_error_is_json_and_does_not_expose_input(config, tmp_path):
    data = json.loads(remote_input(config, "stat", "diagnostics", service="private-secret"))
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", BOOTSTRAP],
        input=json.dumps(data),
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 1
    assert json.loads(result.stdout) == {"ok": False, "error_type": "PermissionError"}
    assert "private-secret" not in result.stdout + result.stderr
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("stdout", "stderr", "status", "expected"),
    [
        ("", "sh: python3: not found; private-secret", 127, "Python не найден"),
        ("", "sudo: a password is required; private-secret", 1, "sudo не разрешён"),
        ("", "sudo: /missing/python3: command not found", 1, "Python не найден"),
        ("", "sh: sudo: not found", 127, "sudo не найден"),
        ("", "private-secret", 126, "нет прав"),
        ("", "", 0, "ответ команды пуст"),
        ("private-secret", "", 0, "не является JSON"),
        ("[]", "", 0, "формат ответа"),
        ('{"ok":true,"result":[]}', "", 0, "данные в ответе"),
        ('{"ok":false,"error_type":"UnsupportedPython"}', "", 1, "Python 3.9+"),
        ('{"ok":false,"error_type":"PermissionError"}', "", 1, "Недостаточно прав"),
        ('{"ok":false,"error_type":"private-secret"}', "", 1, "UnknownError"),
        ('{"ok":true,"result":{}}', "", 1, "кодом 1"),
    ],
)
def test_ssh_failures_report_the_stage_without_exposing_remote_output(stdout, stderr, status, expected):
    result = SimpleNamespace(stdout=stdout, stderr=stderr, exit_status=status)
    with pytest.raises(RemoteError, match=expected) as error:
        parse_response(result)
    assert "SSH подключён" in str(error.value)
    assert "private-secret" not in str(error.value)
