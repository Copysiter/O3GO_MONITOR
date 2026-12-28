import asyncio
import json
import shlex
import sys

import asyncssh
import pytest
from pydantic import SecretStr

from o3go_monitor.remote import BOOTSTRAP
from o3go_monitor.ssh import RemoteError, SSHClient


class Server(asyncssh.SSHServer):
    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        return username == "monitor" and password == "test-ssh-password"


@pytest.mark.parametrize("use_sudo", [False, True])
async def test_real_password_ssh_and_host_verification(config, tmp_path, monkeypatch, use_sudo):
    # Functional SSH interoperability against an isolated loopback test server.
    key = asyncssh.generate_private_key("ssh-ed25519")
    seen = []

    async def process(connection):
        raw = await connection.stdin.read()
        seen.append((connection.command, json.loads(raw)))
        command = shlex.split(connection.command)
        if use_sudo:
            assert command[:2] == ["sudo", "-n"]
            command = command[2:]
        # Execute the transmitted code, using only Python's standard library.
        child = await asyncio.create_subprocess_exec(
            *command,
            cwd=tmp_path,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await child.communicate(raw.encode())
        connection.stdout.write(stdout.decode())
        connection.stderr.write(stderr.decode())
        connection.exit(child.returncode)

    server = await asyncssh.create_server(
        Server, "127.0.0.1", 0, server_host_keys=[key], process_factory=process
    )
    port = server.get_port()
    hosts = tmp_path / "known_hosts"
    hosts.write_text(f"[127.0.0.1]:{port} " + key.export_public_key().decode())
    cfg = config.hosts["stat"].ssh
    cfg.host, cfg.port, cfg.known_hosts_file = "127.0.0.1", port, str(hosts)
    cfg.user = "monitor"
    cfg.python_path = sys.executable
    cfg.use_sudo = use_sudo
    cfg.password = type(cfg.password)("test-ssh-password")
    config.services["o3go"].diagnostics = {}
    # Telegram's proxy (and ambient HTTP proxy settings) must not affect SSH.
    config.telegram.proxy_url = SecretStr("socks5://127.0.0.1:9")
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, config.telegram.proxy_url.get_secret_value())
    client = SSHClient(config)
    try:
        assert await client.call("stat", "diagnostics", service="o3go") == {}
        assert len(seen) == 1
        command, payload = seen[0]
        expected = (["sudo", "-n"] if use_sudo else []) + [sys.executable, "-I", "-B", "-c", BOOTSTRAP]
        assert shlex.split(command) == expected
        assert payload["request"] == {"operation": "diagnostics", "service": "o3go"}
        assert set(payload["modules"]) == {"probe", "log_reader", "security"}
        assert set(tmp_path.iterdir()) == {hosts}
        await client.close()
        hosts.write_text("")
        client = SSHClient(config)
        with pytest.raises(RemoteError):
            await client.call("stat", "snapshot")
    finally:
        await client.close()
        server.close()
        await server.wait_closed()
