"""The findings muster takes from blackbox must show the home folder as ~, as the rest of the report does.

blackbox replaces the home folder only when it writes its own report. The findings muster takes from it name full
paths: `cat /home/<user>/.ssh/id_rsa`. So the user name reached muster's terminal report, page and JSON.
"""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from muster import tools
from muster.context import Context
from muster.page import render_html
from muster.report import render_text
from muster.scan import Options, run

B = chr(92)                        # a backslash, built here so that no tool on the way reads it as an escape
WIN = "C:" + B + "Users" + B + "Zqxuser"


@pytest.mark.parametrize("home, text, shown", [
    ("/home/zqxuser", "cat /home/zqxuser/.ssh/id_rsa", "cat ~/.ssh/id_rsa"),
    ("/home/zqxuser", "cd /home/zqxuser && ls", "cd ~ && ls"),
    ("/home/zqxuser", "a file in /home/zqxuser.", "a file in ~."),
    ("/home/zqxuser", "cat /home/zqxuser/a…", "cat ~/a…"),
    ("/home/zqxuser", "cat /home/zqxuser…", "cat ~…"),
    ("/home/zqxuser", "/home/zqxuser-old/a /home/zqxuser2/a /home/zqxuser.bak /srv/home/zqxuser/a",
     "/home/zqxuser-old/a /home/zqxuser2/a /home/zqxuser.bak /srv/home/zqxuser/a"),
    ("C:/Users/Zqxuser", "type " + WIN + B + ".ssh" + B + "id_rsa", "type ~" + B + ".ssh" + B + "id_rsa"),
    ("C:/Users/Zqxuser", "cat c:/users/zqxuser/.env && cat /mnt/c/Users/Zqxuser/x && cat /c/Users/Zqxuser/y",
     "cat ~/.env && cat ~/x && cat ~/y"),
    ("C:/Users/Zqxuser", '{"path": "C:' + B * 2 + "Users" + B * 2 + "Zqxuser" + B * 2 + 'x"}', '{"path": "~' + B * 2 + 'x"}'),
    ("C:/Users/Zqxuser", "", ""),
])
def test_the_home_folder_in_free_text_is_shown_as_a_tilde(home, text, shown):
    ctx = Context(home=Path(home), environ={}, platform="linux", use_keychain=False)
    ctx.home = Path(home)          # as given: a home of another system does not resolve on this one
    assert ctx.show_text(text) == shown


def test_a_blackbox_finding_does_not_carry_the_home_folder(tmp_path, monkeypatch):
    home = tmp_path / "zqxhome"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}")
    key_file = str(home.resolve() / ".ssh" / "id_rsa")
    finding = types.SimpleNamespace(rule="BB004", severity=types.SimpleNamespace(value="high"),
                                    title=f"Command touched a credential file (SSH private key): cat {key_file}",
                                    evidence=f"cat {key_file}")
    ref = types.SimpleNamespace(agent="Claude Code", id="0f0f0f0f-aaaa", paths=[])
    session = types.SimpleNamespace(events=[object()], problems=[], skipped_lines=0, unread_scripts=0)
    package = types.ModuleType("blackbox")
    package.__path__ = []
    package.__version__ = "9.9.9"
    monkeypatch.setitem(sys.modules, "blackbox", package)
    for sub, contents in {"sources": {"discover": lambda home, environ: [ref], "parse": lambda ref: session},
                          "analyse": {"analyse": lambda session: [finding]}}.items():
        module = types.ModuleType(f"blackbox.{sub}")
        vars(module).update(contents)
        monkeypatch.setitem(sys.modules, f"blackbox.{sub}", module)
        setattr(package, sub, module)
    monkeypatch.setattr(tools, "versions", lambda: {"blackbox": "9.9.9"})

    report = run(Context(home=home, environ={}, platform=sys.platform, use_keychain=False), Options(sessions=5))
    rows = [f for a in report.agents for t in a.tools if t.tool == "blackbox" for f in t.findings]
    assert rows and rows[0]["title"].endswith("cat ~" + key_file[len(str(home.resolve())):]), rows
    outputs = render_text(report, verbose=True) + render_html(report) + json.dumps(report.to_dict())
    assert "zqxhome" not in outputs
