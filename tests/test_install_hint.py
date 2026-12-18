"""The install hint muster prints must not send anyone to a package index.

None of the four packages is on PyPI. A hint that reads `pip install agent-muster` installs whatever is
registered under that name on the day it is typed, and today anyone can register it.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from muster.model import Report
from muster.page import render_html
from muster.report import INSTALL_TOOLS, render_text

ROOT = Path(__file__).resolve().parent.parent
REPOSITORY = "git+https://github.com/mhl42/"


def report(tools: dict[str, str]) -> Report:
    return Report(tool_version="0", generated_at="2026-12-17T00:00:00+00:00", host="test", project=None, tools=tools)


MISSING = {"shrapnel": "not installed", "blackbox": "not installed", "subtext": "not installed"}


def test_the_hint_names_the_repository_in_every_output():
    assert REPOSITORY + "muster" in INSTALL_TOOLS
    assert INSTALL_TOOLS.replace('"', "&quot;") in render_html(report(MISSING))
    for verbose in (False, True):
        assert INSTALL_TOOLS in render_text(report(MISSING), verbose=verbose)


def test_the_command_is_on_one_line_of_its_own():
    # The report wraps at 100 columns and the command is 71 characters long. Inside a sentence it broke after
    # "pip install", and half a command does not paste.
    for tools in (MISSING, {"shrapnel": "0.3.0", "blackbox": "not installed", "subtext": "0.2.0"}):
        assert "  " + INSTALL_TOOLS in render_text(report(tools)).splitlines()


def test_no_hint_when_nothing_is_missing():
    for tools in ({}, {"shrapnel": "0.3.0", "blackbox": "0.2.0", "subtext": "0.2.0"}):
        assert "pip install" not in render_text(report(tools))
        assert "pip install" not in render_html(report(tools))


def test_the_readme_installs_from_the_same_place():
    spec = INSTALL_TOOLS.removeprefix("pip install ")
    assert spec.startswith('"agent-muster[tools] @ ' + REPOSITORY)
    assert spec in (ROOT / "README.md").read_text(encoding="utf-8")


def test_no_install_line_names_a_package_without_saying_where_it_comes_from():
    names = r"(agent-muster|agent-blackbox|agent-subtext|shrapnel)"
    lines = []
    for path in [ROOT / "README.md", *sorted((ROOT / "src" / "muster").glob("*.py"))]:
        for line in path.read_text(encoding="utf-8").splitlines():
            if re.search(r"\bpipx? install\b", line) and re.search(names, line) and REPOSITORY not in line:
                lines.append(f"{path.name}: {line.strip()}")
    assert not lines, lines


def test_the_tools_extra_names_repositories_too():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    for requirement in project["optional-dependencies"]["tools"]:
        assert REPOSITORY in requirement, requirement
