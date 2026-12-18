"""A key written into the field that names a provider must not reach a report.

SECURITY.md calls a secret value in any output a vulnerability. `model_provider` and `GOOSE_PROVIDER` name a
provider, and muster shows the name. When someone pastes a key there, muster reported MU001 for it and printed it
in the PROVIDER column, the verbose evidence, the page and the JSON.
"""

from __future__ import annotations

import json
from pathlib import Path

from muster.context import Context
from muster.page import render_html
from muster.report import render_text
from muster.scan import Options, run

SK = "sk-proj-" + "A1" * 20
GH = "ghp_" + "B" * 36
LONG = "0123456789abcdef" * 3


def read(home: Path):
    return run(Context(home=home, environ={}, platform="linux", use_keychain=False), Options(use_tools=False))


def test_a_key_in_a_provider_field_is_reported_and_not_shown(tmp_path):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text(f'model_provider = "{SK}"\n[model_providers."{LONG}"]\nname = "x"\n')
    (home / ".codex" / "auth.json").write_text("{}")
    (home / ".config" / "goose").mkdir(parents=True)
    (home / ".config" / "goose" / "config.yaml").write_text(f"GOOSE_PROVIDER: {GH}\n")
    (home / ".config" / "opencode").mkdir(parents=True)                 # a key as the name of a provider table
    (home / ".config" / "opencode" / "opencode.json").write_text(json.dumps({"provider": {LONG: {"options": {}}}}))
    (home / ".local" / "share" / "opencode").mkdir(parents=True)        # and as a key of the login file
    (home / ".local" / "share" / "opencode" / "auth.json").write_text(json.dumps({GH: {"type": "api", "key": "x"}}))
    report = read(home)
    outputs = render_text(report, verbose=True) + render_html(report) + json.dumps(report.to_dict())
    for secret in (SK, GH, LONG):
        assert secret not in outputs, secret
    assert {f.agent for f in report.findings if f.rule == "MU001"} >= {"Codex", "Goose"}
    names = [p.name for a in report.agents for p in a.providers]
    assert "<redacted>" in names


def test_ordinary_provider_names_are_shown_as_before(tmp_path):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text('model_provider = "openrouter"\n')
    (home / ".codex" / "auth.json").write_text("{}")
    (home / ".config" / "goose").mkdir(parents=True)
    (home / ".config" / "goose" / "config.yaml").write_text("GOOSE_PROVIDER: my-company-proxy\n")
    names = {p.name for a in read(home).agents for p in a.providers}
    assert "<redacted>" not in names and "my-company-proxy" in names


def test_a_key_anywhere_in_the_value_or_as_a_table_name_is_not_shown(tmp_path):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text(f'model_provider = "Bearer {SK}"\n'
                                                 f'[model_providers."{LONG}"]\nexperimental_bearer_token = "{SK}"\n')
    (home / ".codex" / "auth.json").write_text("{}")
    (home / ".config" / "opencode").mkdir(parents=True)
    (home / ".config" / "opencode" / "opencode.json").write_text(
        json.dumps({"provider": {LONG: {"options": {"apiKey": SK}}}}))
    report = read(home)
    outputs = render_text(report, verbose=True) + render_html(report) + json.dumps(report.to_dict())
    for secret in (SK, LONG):
        assert secret not in outputs, secret
    titles = [f.title for f in report.findings if f.rule == "MU001"]
    assert any("<redacted>" in title for title in titles), titles     # the key path names the place, not the key

