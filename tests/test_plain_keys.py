"""MU001 says a credential sits in plain text. It must not say so about a config that avoids exactly that,
or about a value that is only about a credential: when it expires, where its file is, what it is called.

What is reported and what is hidden are two questions. This change narrows the first and must not touch the
second: `looks_like_inline_secret` also decides what is kept out of a command line that muster shows.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from muster.context import Context
from muster.detect import _scrub_command
from muster.parse import is_plain_credential, looks_like_inline_secret
from muster.scan import Options, run

OFF = Options(use_tools=False)
SK = "sk-proj-" + "Ww3" * 14

# Each of these was reported as a credential in plain text.
POINTERS = [
    ("GITHUB_PERSONAL_ACCESS_TOKEN", "${input:github_token}"),        # VS Code asks for it and keeps it
    ("API_KEY", "${MY_API_KEY:-}"),                                    # a variable with an empty default
    ("apiKey", "${{secrets.ANTHROPIC_API_KEY}}"),
    ("apiKey", "${{ secrets.ANTHROPIC_API_KEY }}"),
    ("apiKey", "{{anthropic_api_key}}"),
    ("password", "op://Private/Database/password"),                    # a 1Password reference
    ("token", "vault://secret/data/agents#token"),
    ("token", "%GITHUB_TOKEN_VALUE%"),                                 # cmd.exe
    ("apiKey", "$env:OPENAI_API_KEY"),                                 # PowerShell
]
ABOUT_A_SECRET = [
    ("claudeCodeFirstTokenDate", "2025-06-19T12:34:56.789Z"),          # in every ~/.claude.json
    ("tokenExpiry", "2026-12-17T10:00:00Z"),
    ("access_token_expires_at", "2026-12-17T10:00:00+01:00"),
    ("passwordCommand", "pass-show-work-email"),
    ("cookieName", "session_identifier"),
    ("tokenPrefix", "Bearer-prefix-value"),
    ("credentialsPath", "C:\\Users\\someone\\creds.json"),
    ("cookieFile", "..\\state\\cookies.txt"),
    ("private_key_path", "\\\\fileserver\\keys\\agent.pem"),
    ("apiKey", "2026-12-17T10:00:00Z"),                                # a date under any key
]
# And these must still be.
REAL = [
    ("claudeCodeToken", "a-made-up-value-0001"),
    ("token", "2026aaaabbbbccccdddd"),                                 # starts like a date and is not one
    ("secret_key", "a-made-up-value-0002"),
    ("client_secret", "a-made-up-value-0003"),
    ("tokenSecret", "a-made-up-value-0004"),
    ("secret_id", "a-made-up-value-0005"),                             # the secret half of an AppRole login
    ("VAULT_SECRET_ID", "0f0f0f0f-1111-2222-3333-444444444444"),
    ("password", "$tr0ngPa$$w0rd1234"),                                # a dollar sign does not make a variable
    ("password", "%Passw0rd-with-marks%"),                             # nor do two percent signs
    ("apiKey", "%20encoded%20value"),
    ("COOKIE_HEADER", "session=a-made-up-value-0006"),                 # the header's value, not its name
    ("apiKeyHeader", "X-Custom-Api-Key-0007"),
    ("OPENAI_API_KEY", "${OPENAI_API_KEY:-" + SK + "}"),               # a variable whose default is a real key
    ("apiKey", "{{" + SK + "}}"),                                      # braces around a real key are not a template
    ("tokenDate", "ghp_" + "e" * 36),                                  # a known shape wins over the key's name
    ("passwordCommand", SK),
]


@pytest.mark.parametrize("key, value", POINTERS)
def test_a_pointer_to_a_secret_is_not_reported(key, value):
    assert not is_plain_credential(key, value)


@pytest.mark.parametrize("key, value", ABOUT_A_SECRET)
def test_a_value_about_a_secret_is_not_reported(key, value):
    assert not is_plain_credential(key, value)


@pytest.mark.parametrize("key, value", REAL)
def test_real_values_are_still_reported(key, value):
    assert is_plain_credential(key, value)


def test_the_finding_is_never_wider_than_before():
    for key, value in POINTERS + ABOUT_A_SECRET + REAL:
        assert looks_like_inline_secret(key, value) or not is_plain_credential(key, value), (key, value)


def test_what_is_hidden_on_a_command_line_has_not_changed():
    """Quietening a finding must not bring a value back on screen. Each of these is hidden as before, though some
    of them are no longer reported. A pointer such as `${input:id}` is not in the list: it holds no credential, and
    whether a command line shows it is not decided here."""
    for key, value in ABOUT_A_SECRET[:6] + [("COOKIE_HEADER", "session=a-made-up-value-0006"),
                                              ("OPENAI_API_KEY", "${OPENAI_API_KEY:-" + SK + "}")]:
        shown = _scrub_command("env", [f"{key}={value}", "server"])
        shown = shown[0] if isinstance(shown, tuple) else shown
        assert value not in shown, (key, shown)
    after_flag = _scrub_command("server", ["--private-key-file", "C:\\keys\\agent.pem", "--token-expiry", "2026-12-17T10:00:00Z"])
    after_flag = after_flag[0] if isinstance(after_flag, tuple) else after_flag
    assert "agent.pem" not in after_flag and "2026-12-17" not in after_flag


def test_a_fresh_claude_code_home_has_no_finding(tmp_path: Path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude.json").write_text(json.dumps({
        "numStartups": 12, "claudeCodeFirstTokenDate": "2025-06-19T12:34:56.789Z", "hasCompletedOnboarding": True,
        "mcpServers": {"github": {"command": "npx", "args": ["github-mcp"],
                                  "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${input:github_token}"}}}}))
    report = run(Context(home=home, environ={}, platform="linux", use_keychain=False), OFF)
    assert report.findings == []
    assert report.agents[0].credential == "none found"


def test_a_default_that_is_a_real_key_is_reported(tmp_path: Path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude.json").write_text(json.dumps({
        "mcpServers": {"llm": {"command": "npx", "args": ["llm-mcp"],
                               "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY:-" + SK + "}"}}}}))
    report = run(Context(home=home, environ={}, platform="linux", use_keychain=False), OFF)
    assert [f.rule for f in report.findings] == ["MU001"]


# What a review found: each of these was reported before the finding was narrowed, and holds a credential.
STILL_A_CREDENTIAL = [
    ("DB_CREDENTIALS_URL", "postgres://admin:FAKEfakeFAKE1234@db.example/x"),     # the password is in the URL
    ("DB_PASSWORD_URI", "mongodb://root:FAKEfakeFAKE1234@db.example:27017/admin"),
    ("token_url", "redis://:FAKEfakeFAKE1234@cache.example:6379/0"),
    ("token_url", "wss://FAKEfakeFAKEfake1234@stream.example/v1"),                # a token where the user goes
    ("tokenEndpoint", "grpc://api.example/v1?api_key=FAKEfakeFAKE1234"),
    ("credentials_store", "postgres://admin:FAKEfakeFAKE1234@db.example/x"),     # under any name about a secret
    ("token_url", "a-made-up-value-0008"),                                        # not a URL at all
    ("password", "../FAKEfakeFAKEfake1234"),                                      # a password may start with dots
    ("PASSWORD", "C:\\fakepass12345"),                                            # or look like a drive
    ("password", "..\\FAKEfakeFAKEfake1234"),
    ("password", "\\\\FAKEfakeFAKEfake1234"),
    ("password", ".\\FAKEfakeFAKEfake1234"),
    ("password", "C:/FAKE$fake!FAKE.fake1234"),                                   # marks no file name has
    ("authorizationType", "Bearer " + SK),                                        # a known shape inside the value
]
# And these still say where a credential is, without holding it.
STILL_A_POINTER = [
    ("DB_CREDENTIALS_URL", "postgres://db.example:5432/agents"),
    ("DB_CREDENTIALS_URL", "postgres://admin@db.example/agents"),                 # a user and no password
    ("DB_PASSWORD_URI", "postgres://admin:${DB_PASSWORD}@db.example/agents"),     # the password is a variable
    ("token_url", "wss://auth.example/oauth/token"),
    ("password", "C:\\Users\\someone\\secrets\\db-password.txt"),
    ("password", "..\\state\\password.txt"),
    ("PASSWORD", "../secrets/db-password.txt"),
    ("password", "\\\\fileserver\\keys\\agent.pem"),
    ("apiKey", "C:\\ProgramData\\agent\\keys"),                                   # a folder Windows has
]


@pytest.mark.parametrize("key, value", STILL_A_CREDENTIAL)
def test_a_credential_in_a_url_or_behind_a_path_prefix_is_still_reported(key, value):
    assert looks_like_inline_secret(key, value)        # it was reported before
    assert is_plain_credential(key, value)


@pytest.mark.parametrize("key, value", STILL_A_POINTER)
def test_a_url_or_a_path_with_no_credential_in_it_is_not_reported(key, value):
    assert not is_plain_credential(key, value)


def test_a_password_in_a_database_url_is_a_finding_end_to_end(tmp_path: Path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(json.dumps({
        "env": {"DB_CREDENTIALS_URL": "postgres://admin:FAKEfakeFAKE1234@db.example/x",
                "DB_PASSWORD_URI": "mongodb://root:FAKEfakeFAKE1234@db.example/admin"},
        "password": "../FAKEfakeFAKEfake1234"}))
    report = run(Context(home=home, environ={}, platform="linux", use_keychain=False), OFF)
    assert [f.rule for f in report.findings] == ["MU001"] * 3
    assert "FAKEfake" not in json.dumps(report.to_dict())
