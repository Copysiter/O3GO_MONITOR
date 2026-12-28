import pytest
import yaml

from o3go_monitor.config import ConfigError, Thresholds, load_config
from o3go_monitor.remote import host_policy


def test_template_password_auth_and_automatic_disks():
    cfg = load_config(require_secrets=False, env_file=None, environ={})
    assert cfg.hosts["stat"].ssh.auth_method == "password"
    assert cfg.services["o3go"].host == cfg.services["o3go_wa"].host
    assert cfg.services["o3go_campaigner"].host != cfg.services["o3go"].host
    assert [len(s.compose.required_services) for s in cfg.services.values()] == [6, 3, 12]
    assert "disk_paths" not in cfg.model_dump_json()
    assert cfg.hosts["stat"].ssh.python_path == "/usr/bin/python3"
    assert cfg.hosts["stat"].ssh.use_sudo is False


def test_decimal_disk_thresholds_accept_legacy_gib_names():
    thresholds = Thresholds.model_validate({"disk_free_warn_gib": 7, "disk_free_critical_gib": 2})
    assert thresholds.disk_free_warn_gb == 7
    assert thresholds.disk_free_critical_gb == 2


def test_display_names_and_api_web_health_urls(config):
    assert config.hosts["stat"].title == "stats_cloud"
    assert config.hosts["campaigner"].title == "camp_cloud"
    assert [service.title for service in config.services.values()] == [
        "o3go_stat",
        "o3go_wa",
        "o3go_camp",
    ]
    for name, url in (
        ("o3go", "https://stat.o3go.ru/health/nginx"),
        ("o3go_wa", "https://wastat.o3go.ru/health/nginx"),
        ("o3go_campaigner", "https://camp2.o3go.ru/health/web"),
    ):
        checks = config.services[name].checks
        assert [item.id for item in checks] == ["api", "web"]
        api = checks[0]
        assert api.path == "/health/ready"
        check = checks[1]
        assert check.url == url
        assert check.path is None
        assert check.expected_checks == ({"web": "ok"} if name == "o3go_campaigner" else {"nginx": "ok"})
    assert config.services["o3go"].diagnostics == {
        "local_api_url": "http://127.0.0.1:8000/health/ready",
        "local_web_url": "http://127.0.0.1:8888/health/nginx",
    }
    assert config.services["o3go_campaigner"].diagnostics == {
        "local_api_url": "http://127.0.0.1:5001/health/ready",
        "local_web_url": "http://127.0.0.1:3000/health/web",
    }


def test_no_secrets_in_repr_and_policy(config):
    output = str(config) + config.model_dump_json() + str(host_policy(config, "stat"))
    for secret in config.secret_values():
        assert secret not in output


@pytest.mark.parametrize(
    "mutation",
    [
        lambda raw: raw["services"]["o3go"].update(host="missing"),
        lambda raw: raw["hosts"]["stat"]["ssh"].update(auth_method="key"),
        lambda raw: raw["hosts"]["stat"].update(disk_paths=["/"]),
        lambda raw: raw["services"]["o3go"]["recovery"].update(automatic_restart_services=["redis"]),
        lambda raw: raw["services"]["o3go"]["compose"].update(files=["../other.yml"]),
        lambda raw: raw["services"]["o3go"]["logs"].update(components={"api": "../secret"}),
        lambda raw: raw["services"]["o3go"]["checks"][0].update(url="https://other.example.com/health"),
    ],
)
def test_invalid_registry_fails_without_exposing_values(tmp_path, mutation):
    raw = yaml.safe_load(open("config/services.yml"))
    mutation(raw)
    path = tmp_path / "bad.yml"
    path.write_text(yaml.safe_dump(raw))
    with pytest.raises(ConfigError) as error:
        load_config(path, require_secrets=False, env_file=None, environ={})
    assert "not-required-for-offline-command" not in str(error.value)


def test_duplicate_yaml_keys_rejected(tmp_path):
    path = tmp_path / "duplicate.yml"
    path.write_text("version: 1\nversion: 2\n")
    with pytest.raises(ConfigError, match="Повторяющийся"):
        load_config(path)


def test_url_prefix_is_preserved(config):
    service = config.services["o3go"]
    service.base_url = "https://example.test/prefix/"
    assert service.checks[0].resolved_url(service.base_url) == "https://example.test/prefix/health/ready"


@pytest.mark.parametrize(
    "value", [None, "", "http://user:proxy-password@127.0.0.1:3128", "socks5://127.0.0.1:1080"]
)
def test_optional_telegram_proxy_from_environment(value):
    cfg = load_config(
        require_secrets=False,
        env_file=None,
        environ={} if value is None else {"TELEGRAM_PROXY_URL": value},
    )
    if not value:
        assert cfg.telegram.proxy_url is None
    else:
        assert cfg.telegram.proxy_url.get_secret_value() == value
        assert value in cfg.secret_values()
        public = repr(cfg) + cfg.model_dump_json() + str(host_policy(cfg, "stat"))
        assert value not in public and "proxy-password" not in public
        assert "proxy_url" not in str(host_policy(cfg, "stat"))


@pytest.mark.parametrize(
    "url",
    [
        "https://secret:private@proxy.test:443",
        "socks5://proxy.test",
        "http://proxy.test:0",
        "http://proxy.test:70000",
        "http://proxy.test:invalid",
        "http://proxy.test:80/path",
        "http://proxy.test:80?password=private",
        "not-a-url",
    ],
)
def test_invalid_telegram_proxy_is_rejected_without_credentials(url):
    with pytest.raises(ConfigError) as error:
        load_config(require_secrets=False, env_file=None, environ={"TELEGRAM_PROXY_URL": url})
    assert "telegram.proxy_url" in str(error.value)
    assert url not in str(error.value)
    assert "private" not in str(error.value)


def test_direct_proxy_in_yaml_and_conflicting_environment_reference(tmp_path):
    raw = yaml.safe_load(open("config/services.yml"))
    raw["telegram"].pop("proxy_url_env")
    raw["telegram"]["proxy_url"] = "socks4://proxy.test:1080"
    path = tmp_path / "services.yml"
    path.write_text(yaml.safe_dump(raw))
    cfg = load_config(path, require_secrets=False, env_file=None, environ={})
    assert cfg.telegram.proxy_url.get_secret_value() == "socks4://proxy.test:1080"
    raw["telegram"]["proxy_url_env"] = "TELEGRAM_PROXY_URL"
    path.write_text(yaml.safe_dump(raw))
    with pytest.raises(ConfigError, match="одновременно"):
        load_config(path, require_secrets=False, env_file=None, environ={})
