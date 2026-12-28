from o3go_monitor.security import scrub


def test_structured_and_text_secrets_are_redacted():
    result = scrub(
        {
            "api_key": "unfamiliar-application-key",
            "nested": {"access_token": "private-value"},
            "text": "Bearer eyTest token=secret /login my-password https://a:secret@host.test",
            "known": "literal ssh-secret",
        },
        ["ssh-secret"],
    )
    rendered = str(result)
    for private in ("unfamiliar-application-key", "private-value", "eyTest", "my-password", "ssh-secret"):
        assert private not in rendered
    assert result["api_key"] == "[REDACTED]"
