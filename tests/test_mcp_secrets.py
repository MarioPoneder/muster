"""Credentials on the command line or in the URL of an MCP server.

An MCP server entry is shown as the command or URL it runs, and that is where people put keys:
`--header "Authorization: Bearer ..."` for mcp-remote, `KEY=value` in a `sh -c` script, a key in a query string.
None of these values may reach a report, and each real one is a credential in plain text that MU001 should name.

Three things are tested apart, as the code keeps them apart: what is hidden, what may be shown where a credential
belongs (a pointer and nothing else), and what is reported.
"""

from __future__ import annotations

import json
import random
import re
import string
import sys
import time
from pathlib import Path

import pytest

from muster.context import Context
from muster.page import render_html
from muster.parse import (INDIRECT, REDACTED, SECRET_NAME, SECRET_VALUE, is_pointer, looks_like_inline_secret,
                          scrub_endpoint, scrub_text,
                          scrub_argv, scrub_url, url_has_secret)
from muster.report import render_text
from muster.scan import Options, run

OFF = Options(use_tools=False)

GH = "ghp_" + "Z" * 36
SK = "sk-ant-api03-" + "Yy5" * 12
SP = "sk-proj-" + "Ww3" * 14
PAT = "github_pat_" + "d" * 30
PLAIN = "opaquevalue1234567"            # no known shape: only its place says it is a credential


def shown(argv: list[str]) -> str:
    return " ".join(scrub_argv(argv)[0])


# -- what is hidden ------------------------------------------------------------------------------------------------

# (command line, the value that must not be shown, whether MU001 should report it)
HIDDEN = [
    # after a flag whose name says credential
    (["srv", "--token", PLAIN], PLAIN, True),
    (["srv", "--api-key", "abc"], "abc", False),                                # too short to report, still hidden
    (["srv", "--password=hunter2"], "hunter2", False),
    (["srv", "--password", "48291"], "48291", False),                           # a number can be a password
    (["srv", "--token", "-Zq8secretDASHlead99x"], "-Zq8secretDASHlead99x", True),   # a value may start with a dash
    (["srv", f"--password={PLAIN},tailLEAK;moreLEAK"], "tailLEAK", True),      # hidden to the end of the argument
    (["srv", "--passphrase", PLAIN], PLAIN, True),
    (["srv", "--authorization-header", PLAIN], PLAIN, True),
    (["srv", "--api-key-header", f"X-Key: {PLAIN}"], PLAIN, False),
    (["srv", "--key", PLAIN], PLAIN, False),                                    # a common word: hidden, not reported
    (["srv", "--key", GH], GH, True),
    (["srv", "--auth", "Bearer opaqueval99"], "opaqueval99", True),
    # values that only look like a placeholder or a variable
    (["srv", "--api-key", "my-team-key-8842-xk"], "my-team-key-8842-xk", False),
    (["srv", "--password", "$uperS3cret"], "$uperS3cret", False),
    (["srv", "--password", "%Passw0rd%"], "%Passw0rd%", False),
    (["srv", "--password", "<Passw0rd>"], "<Passw0rd>", False),
    (["srv", "--token", "env:Hunter2"], "env:Hunter2", False),
    (["srv", "--api-key", "${OPENAI_API_KEY:-" + SP + "}"], SP, True),          # a variable with a real default
    # NAME=value
    (["docker", "run", "-e", f"MY_GITHUB_TOKEN={GH}", "img"], GH, True),
    (["env", f"COOKIE_HEADER={PLAIN}", "srv"], PLAIN, True),
    (["srv", f"DB_PASSWORD={PLAIN}|pipeLEAKtail99"], "pipeLEAKtail99", True),
    (["srv", "PGPASSWORD=pw123"], "pw123", False),
    (["docker", "run", "-e", "OPENAI_API_KEY=${OPENAI_API_KEY:-" + SP + "}", "img"], SP, True),
    (["srv", f"NOTE={GH}"], GH, True),                                          # a known shape under a dull name
    # headers
    (["npx", "mcp-remote", "https://mcp.example.com/sse", "--header", f"Authorization: Bearer {SK}"], SK, True),
    (["npx", "mcp-remote", "https://mcp.example.com/sse", f"--header=X-Api-Key:{PLAIN}"], PLAIN, True),
    (["curl", "-H", "Authorization: Basic dXNlcjpwYXNzd29yZHNlY3JldA==", "https://x.example.com"], "dXNlcjpwYXNz", True),
    (["curl", "-H", f"Authorization: ApiKey {PLAIN}", "https://x.example.com"], PLAIN, True),
    (["curl", "-H", f"Cookie: a=1; sess={PLAIN}", "https://x.example.com"], PLAIN, True),
    (["curl", "-H", f"X-Workspace: {PLAIN}", "https://x.example.com"], PLAIN, False),   # could be anything: hidden
    (["mcp-proxy", "--headers", "Authorization", f"Bearer {PLAIN}"], PLAIN, True),      # name and value apart
    (["curl", f"Authorization: Bearer {PLAIN}"], PLAIN, True),                           # no -H before it
    # user and password
    (["curl", "-u", f"admin:{PLAIN}", "https://x.example.com"], PLAIN, True),
    (["curl", f"--user=admin:{PLAIN}", "https://x.example.com"], PLAIN, True),
    (["curl", f"-uadmin:{PLAIN}", "https://x.example.com"], PLAIN, True),
    (["curl", "--proxy-user", f"admin:{PLAIN}", "https://x.example.com"], PLAIN, True),
    (["curl", "-u", f"{GH}:x-oauth-basic", "https://api.example.com"], GH, True),        # a token as the user
    # URLs
    (["db-mcp", f"postgresql://admin:{PLAIN}@db.example.com/app"], PLAIN, True),
    (["db-mcp", f"postgres://user@example.com:{PLAIN}@db.example.com/app"], PLAIN, True),   # an email as the user
    (["db-mcp", f"postgres://admin:{PLAIN[:8]}/{PLAIN[8:]}@db.example.com/app"], PLAIN[8:], True),  # a slash in it
    (["srv", "--servers", f"nats://app:PassOne11@n1:4222,nats://app:{PLAIN}@n2:4222"], PLAIN, True),
    (["srv", f"https://mcp.example.com/mcp?apiKey={PLAIN}"], PLAIN, True),
    (["srv", f"https://mcp.example.com/{GH}/mcp"], GH, True),
    # a whole command line or a script in one string
    ([f"npx -y gh-server --token {GH}"], GH, True),
    ([f"my-mcp-server --token {GH}"], GH, True),
    (["bash", "-c", f"API_TOKEN={PLAIN} exec my-mcp-server"], PLAIN, True),
    (["sh", "-c", f"MY_API_KEY={SK} exec npx server"], SK, True),
    (["sh", "-c", f"srv --token \\\n {GH}"], GH, True),                         # a line that goes on
    (["sh", "-c", f"srv --header='Authorization: Bearer {PLAIN}'"], PLAIN, True),
    (["sh", "-c", f"curl -H 'X-Api-Key: {PLAIN}' https://x.example.com"], PLAIN, True),
    (["docker", "run", "-e", f"AUTHORIZATION=Bearer {PLAIN}", "img"], PLAIN, True),
    # a credential named inside one argument
    (["srv", "--config", json.dumps({"apiKey": PLAIN, "region": "eu"})], PLAIN, True),
    (["srv", "--headers-json", json.dumps({"Authorization": f"Bearer {PLAIN}"})], PLAIN, True),
    (["pwsh", "-Command", f'Invoke-RestMethod -Headers @{{Authorization="Bearer {PLAIN}"}} https://x.example.com'], PLAIN, True),
    (["srv", "--dsn", f"Server=db;User Id=app;Password={PLAIN};"], PLAIN, True),
    (["srv", "--dsn", f"Server=db;Uid=app;Pwd={PLAIN};"], PLAIN, True),
    (["srv", "client_secret='two words here'"], "two words here", False),
    (["srv", '{"apiKey": "' + PLAIN], PLAIN, True),                             # a string that was cut off
    # a known shape anywhere
    (["srv", f"id={PAT}"], PAT, True),
    (["srv", f"prefix:{GH}"], GH, True),
]


@pytest.mark.parametrize("argv, secret, reported", HIDDEN, ids=[" ".join(a)[:60] for a, _, _ in HIDDEN])
def test_the_value_is_hidden(argv, secret, reported):
    out, hits = scrub_argv(argv)
    assert secret not in " ".join(out), out
    assert bool(hits) == reported, (out, hits)


# -- what is shown -------------------------------------------------------------------------------------------------

# Command lines with no credential in them. Each must come out as it went in, and raise nothing.
UNTOUCHED = [
    ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/projects"],
    ["C:\\Program Files\\nodejs\\node.exe", "C:\\tools\\mcp\\server.js"],
    ["python", "-u", "C:\\Users\\me\\mcp\\server.py"],                          # -u is "unbuffered" here
    ["docker", "run", "--user", "1000:1000", "img"],
    ["tool", "-u", "https://mcp.example.com/sse"],
    ["docker", "run", "secrets-mcp:latest"],                                    # an image and its tag
    ["docker", "run", "ghcr.io/org/secret-store:2024.11.05-alpine"],
    ["srv", "--upstream", "auth:8080"],
    ["docker", "-H", "tcp://10.0.0.5:2375", "ps"],                              # -H is "host" here
    ["srv", "-H", "localhost:8080"],
    ["srv", "--header", "Accept: application/json"],
    ["srv", "--token-refresh=true"],
    ["srv", "--name", "my-sk-learn-pipeline-config-v2"],
    ["srv", "--description", "Basic authentication is required"],
    ["srv", "https://unpkg.com/react@18/umd/react.js"],                         # an @ in a path is not a login
    ["srv", "https://registry.npmjs.org/@scope/pkg"],
    ["srv", "http://localhost:3000/@fs/app.js"],
    ["srv", "ssh://build.example.com:2222/repo@v2"],
    ["srv", "say \"unclosed"],
    ['srv', '{"tokenizer":"cl100k_base","max_tokens":"4096","apiKey":"${OPENAI_API_KEY}"}'],
]


@pytest.mark.parametrize("argv", UNTOUCHED, ids=[" ".join(a)[:60] for a in UNTOUCHED])
def test_a_command_line_with_no_credential_is_left_alone(argv):
    assert scrub_argv(argv) == (argv, [])


# Pointers to a credential kept somewhere else. They are the only values shown where a credential belongs.
POINTERS = ["${GH_TOKEN}", "${env:GH_TOKEN}", "${input:github_token}", "{env:GH_TOKEN}", "$env:GH_TOKEN",
            "${{ secrets.GH_TOKEN }}", "{{ gh_token }}", "op://Private/GitHub/token", "${GH_TOKEN:-}"]
# `$NAME` and `%NAME%` are most likely variables, and a password can look just like them. Hidden, not reported.
NOT_POINTERS = ["$GH_TOKEN", "%GH_TOKEN%", "$uperS3cret", "%Passw0rd%", "<Passw0rd>", "env:Hunter2", "my-team-key",
                "your_key_here", "${GH_TOKEN:-" + GH + "}", "${GH_TOKEN} and more", "xxxx", "changeme", "op://" + "a b"]


@pytest.mark.parametrize("value", POINTERS)
def test_a_pointer_is_shown_and_not_reported(value):
    assert is_pointer(value)
    for argv in (["srv", "--token", value], ["srv", f"--token={value}"], ["srv", f"API_TOKEN={value}"],
                 ["srv", "--header", f"Authorization: Bearer {value}"], ["curl", "-u", f"admin:{value}"]):
        assert scrub_argv(argv) == (argv, []), argv


@pytest.mark.parametrize("value", NOT_POINTERS)
def test_nothing_else_is_shown_where_a_credential_belongs(value):
    assert not is_pointer(value)
    for argv in (["srv", "--token", value], ["srv", f"--token={value}"], ["srv", f"API_TOKEN={value}"]):
        out, _ = scrub_argv(argv)
        assert value not in " ".join(out), argv


# -- what is reported ----------------------------------------------------------------------------------------------

# Hidden, because the place says credential, and not reported, because the value or the flag says otherwise.
NOT_REPORTED = [
    ["srv", "--key", "/etc/ssl/server.key"],                                    # a path
    ["srv", "--auth", "oauth"],
    ["srv", "--pass", "3"],
    ["docker", "login", "--password-stdin", "registry.example.com"],           # the flag takes no value
    ["srv", "--no-token-cache", "positional-argument-here"],
    ["srv", "--token-file", "C:\\Users\\me\\token.txt"],
    ["srv", "--token-expiry", "2026-12-17T10:00:00Z"],
    ["srv", "--api-key", "<your key here>"],
    ["srv", "--api-key", "changeme"],
    ["srv", "--token", "$GITHUB_PERSONAL_ACCESS_TOKEN"],                        # most likely a variable
    ["srv", "--token", "%GITHUB_PERSONAL_ACCESS_TOKEN%"],
    ["sh", "-c", "grep -r password: config/"],
]


@pytest.mark.parametrize("argv", NOT_REPORTED, ids=[" ".join(a)[:60] for a in NOT_REPORTED])
def test_a_hidden_value_that_is_no_credential_is_not_reported(argv):
    assert scrub_argv(argv)[1] == []


# -- the old scrubber as a floor -----------------------------------------------------------------------------------

_OLD_TOKEN_LIKE = re.compile(r"^(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{32,}$")
_OLD_NOT_SECRET = re.compile(r"(max|min|num|count|limit|budget|usage|input|output|cache|thinking|reasoning)[_-]?tokens?$"
                             r"|token[_-]?(limit|count|budget|usage|type)s?$|_env$|envvar$|env[_-]?(key|var)$"
                             r"|api[_-]?key[_-]?(helper|env|name|source|command)$|tokenizer", re.IGNORECASE)
_OLD_INDIRECT = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{env:[^}]+\}$|^\{(env|file):[^}]+\}$|^env:[A-Za-z_]\w*$"
                           r"|^<[^>]*>$|^(your|my)[-_ ]|^x{4,}$|^\*+$|^(changeme|todo|none|null)$", re.IGNORECASE)


def _old_inline_secret(key: str, value: str) -> bool:
    v = value.strip()
    if not v or _OLD_INDIRECT.match(v):
        return False
    if SECRET_VALUE.match(v):
        return True
    return bool(SECRET_NAME.search(key) and not _OLD_NOT_SECRET.search(key) and len(v) >= 12 and " " not in v
                and not v.startswith(("http://", "https://", "/", "~", "./")))


def old_scrub(parts: list[str]) -> str:
    """The scrubber as it was before this change, kept here as the floor: what it hid stays hidden."""
    out: list[str] = []
    hide = False
    for p in parts[:12]:
        if hide:
            out.append(REDACTED)
            hide = False
        elif SECRET_VALUE.match(p) or _OLD_TOKEN_LIKE.match(p):
            out.append(REDACTED)
        elif "=" in p and _old_inline_secret(*p.split("=", 1)):
            out.append(p.split("=", 1)[0] + "=" + REDACTED)
        elif "://" in p:
            url = re.sub(r"//[^/@\s]+@", "//", p.strip()).split("?", 1)[0].split("#", 1)[0]
            head, sep, path = url.partition("://")
            bits = path.split("/")
            out.append(head + sep + "/".join([bits[0]] + [REDACTED if _OLD_TOKEN_LIKE.match(x) else x for x in bits[1:]]))
        else:
            out.append(p)
            hide = p.startswith("-") and bool(SECRET_NAME.search(p))
    return " ".join(out)


def test_nothing_the_old_scrubber_hid_is_shown():
    """Sixty thousand made-up command lines, each with one value planted in it. Wherever the scrubber of the last
    release kept that value out of the report, this one must too. The one exception is a value that is, as a whole,
    a pointer: `--token ${NAME}` is shown on purpose."""
    rng = random.Random(20261218)
    letters = string.ascii_letters + string.digits
    flags = ["--token", "--api-key", "--apikey", "--password", "--secret", "--client-secret", "--access-key",
             "--private-key", "--auth-token", "--bearer", "--cookie", "--authorization", "--credential", "-p",
             "--key", "--auth", "--pass", "--name", "--url", "--config", "--max-tokens", "--token-file",
             "--password-stdin", "--no-token-cache", "--authorization-header", "--api-key-env", "--token-type",
             "--tokenizer", "--auth-mode", "--author", "--authority", "--secret-name", "--token-fd", "--password-file",
             "--cookie-jar", "--no-auth", "--use-auth", "--passphrase", "--pwd", "-H", "--header", "-u", "-e"]
    names = ["API_KEY", "MY_GITHUB_TOKEN", "TOKEN", "DB_PASSWORD", "SECRET", "CLIENT_SECRET", "COOKIE_HEADER",
             "AUTHORIZATION", "NOTE", "REGION", "MAX_TOKENS", "API_KEY_ENV", "TOKEN_TYPE", "PRIVATE_KEY_FILE",
             "AUTHOR", "auth", "bearer", "cookie", "tokenizer", "apiKey", "password"]
    wraps = [lambda s: s, lambda s: "my-" + s, lambda s: "your_" + s, lambda s: "$" + s, lambda s: "%" + s + "%",
             lambda s: "<" + s + ">", lambda s: "env:" + s, lambda s: "${X:-" + s + "}", lambda s: "sk-" + s,
             lambda s: "ghp_" + s, lambda s: "-" + s, lambda s: s + ",tail", lambda s: "Bearer " + s,
             lambda s: "x" * 4 + s, lambda s: s + "==", lambda s: "${" + s + "}", lambda s: "{{" + s + "}}",
             lambda s: "$env:" + s, lambda s: "op://" + s, lambda s: "{env:" + s + "}", lambda s: "/" + s,
             lambda s: "~" + s, lambda s: "https://" + s, lambda s: "'" + s + "'", lambda s: "$(" + s + ")"]
    weaker = []
    for _ in range(60_000):
        core = "".join(rng.choice(letters) for _ in range(rng.choice((6, 9, 13, 20, 33, 40)))) + "Q7"
        if rng.random() < 0.2:
            cut = rng.randrange(1, len(core))
            core = core[:cut] + rng.choice("-_.~+/=:@%$!#*") + core[cut:]
        secret = rng.choice(wraps)(core)
        flag, other, name = rng.choice(flags), rng.choice(flags), rng.choice(names)
        argv = rng.choice([
            ["srv", flag, secret], ["srv", f"{flag}={secret}"], ["srv", f"{name}={secret}"],
            ["docker", "run", "-e", f"{name}={secret}", "img"], ["srv", "a", flag, secret, "b"],
            ["srv", secret], ["srv", f"https://u:{secret}@h.example.com/x"],
            ["srv", f"https://h.example.com/x?{name.lower()}={secret}"], ["srv", f"https://h.example.com/{secret}/x"],
            ["srv", other, flag, secret], ["srv", flag, flag, secret], ["srv", other, f"{flag}={secret}"], [flag, secret],
            ["srv", f"https:///{secret}@h.example.com/x"], ["srv", f"https://h.example.com//{secret}/x"],
            ["srv", flag, f"{name}: {secret}"], ["srv", f"{flag}={name}: {secret}"], ["sh", "-c", f"{name}={secret} run"],
            ["srv", flag, f"user:{secret}"], ["srv", "--config", json.dumps({name: secret})],
        ])
        shown = " ".join(scrub_argv(argv)[0])
        if core not in old_scrub(argv) and core in shown and not (is_pointer(secret) and secret in shown):
            weaker.append(argv)
    assert not weaker, weaker[:5]


FLAGS_THE_OLD_SCRUBBER_HID_AFTER = ["--token", "--password", "--api-key", "--secret", "--cookie", "--bearer", "--credential",
                                   "--access-key", "--private-key", "--authorization", "--max-tokens", "--max_tokens",
                                   "--tokens", "--token-limit", "--tokenizer", "--no-token-cache", "--password-stdin"]
PLAIN_VALUES = ["true", "false", "yes", "no", "on", "off", "TRUE", "0", "1", "4096", "3.5", "", "''", '""', "none", "null",
                "auto", "x", "hunter2", "cl100k_base", "2026-12-18", "/etc/key", "~/key", "C:\\key", "https://h.example.com"]


@pytest.mark.parametrize("flag", FLAGS_THE_OLD_SCRUBBER_HID_AFTER)
def test_no_plain_value_the_old_scrubber_hid_after_a_flag_is_shown(flag):
    """The random values of the comparison above never look like a word or a number. These do. After a flag with a
    secret-sounding name the first release hid whatever came next, and so does this one, unless it is a pointer."""
    for value in PLAIN_VALUES:
        argv = ["srv", flag, value]
        assert old_scrub(argv).split()[2:] == [REDACTED], (argv, old_scrub(argv))
        assert scrub_argv(argv)[0][2].strip("'\"") == REDACTED, (argv, scrub_argv(argv)[0])   # quotes may stay


def test_a_plain_value_is_still_shown_where_the_old_scrubber_showed_it():
    # Inside one argument and inside a script, the first release showed everything. A switch or a count stays shown.
    assert scrub_argv(["srv", "--verbose=true", "--max-tokens=4096"])[0] == ["srv", "--verbose=true", "--max-tokens=4096"]
    # The first release hid whatever followed an argument with a secret-sounding word in it, `=` or not. So does this.
    assert scrub_argv(["srv", "--max-tokens=4096", "--verbose=true"])[0] == ["srv", "--max-tokens=4096", REDACTED]
    assert scrub_argv(["sh", "-c", "srv --max-tokens 4096 --stream true"])[0] == ["sh", "-c", "srv --max-tokens 4096 --stream true"]


@pytest.mark.parametrize("argv", [["srv", "-H", "API_KEY: 12"], ["srv", "-H", "CLIENT_SECRET: 1"], ["srv", "API_KEY: 0"],
                                  ["srv", "--header=DB_PASSWORD: 3.5"], ["srv", "--no-auth=AUTHORIZATION: 1"],
                                  ["srv", "-H", "API_KEY:12"]])
def test_a_number_as_the_value_of_a_secret_header_is_hidden(argv):
    # A number after `-H` is usually a port (`localhost:8080`). Under a secret-sounding header name it is the
    # value, and an early version of this scrubber went round in circles over it until Python gave up.
    shown, _ = scrub_argv(argv)
    assert shown[-1].endswith(REDACTED) and not any(ch.isdigit() for ch in shown[-1].rpartition(":")[2]), shown


def test_a_url_query_goes_whole_whatever_its_values_look_like():
    # The first release dropped everything from `?` on. A short or plain value under a secret-sounding key in the
    # query went through the `name=value` rule for a while, and `?token=yes` was shown.
    for query in ("token=yes", "client_secret=no", "apikey=0", "secret=off&x=1", "a=1&token=true"):
        assert scrub_argv(["srv", f"https://h.example.com/x?{query}"])[0][1] == "https://h.example.com/x", query


def test_what_shrapnel_0_3_0_hid_stays_hidden():
    """For the agents shrapnel reads, muster used to show shrapnel's target, and shrapnel 0.3.0 hid what followed a
    name with AUTH in it, and a long value under TOKEN with no exception for counts. Its rules are part of the floor."""
    for argv in (["srv", "--github-auth", "LEAKq7Zx9Wm2Rt5Yp"], ["srv", "--proxy-auth", "LEAKq7Zx9Wm2Rt5Yp"],
                 ["srv", "GITHUB_AUTH=LEAKq7Zx9Wm2Rt5Yp"], ["run", "-e", "BASIC_AUTH=admin:LEAKq7Zx9Wm2Rt5Yp", "img"],
                 ["srv", "--auth-code", "LEAKq7Zx9Wm2Rt5Yp"], ["srv", "MAX_TOKENS=4096000000000"]):
        shown = " ".join(scrub_argv(argv)[0])
        assert "LEAK" not in shown and "4096000000000" not in shown, shown


def test_the_floor_compares_letters_of_any_script_and_marks():
    for value in ("прстуфхцчшщъыьэю", "!@#$%^&*()+=~", "\u00e9t\u00e9"):
        argv = ["srv", "--token=abc", value]
        assert scrub_argv(argv)[0][2] == REDACTED, (argv, scrub_argv(argv)[0])


def test_a_vault_address_is_not_a_pointer():
    assert scrub_argv(["srv", "--token", "vault://hvs.CAESIJq8x7Zs3Wm2Rt5Yp"])[0][2] == REDACTED
    assert scrub_argv(["srv", "--token", "op://hvs.CAESIJq8x7Zs3Wm2Rt5Yp"])[0][2] == REDACTED
    assert scrub_argv(["srv", "--token", "op://Private/GitHub/token"])[0][2] == "op://Private/GitHub/token"


def test_a_long_url_keeps_its_host_and_costs_little():
    began = time.monotonic()
    for url in ("https:///" + "@" * 640_000, "http://mcp.example.com/mcp/" + "a" * 2_000):
        shown, _ = scrub_endpoint(url)
        assert len(shown) < 100, shown
    assert time.monotonic() - began < 2
    assert scrub_endpoint("http://mcp.example.com/mcp/" + "a" * 2_000)[0].startswith("http://mcp.example.com/")
    shown, hits = scrub_argv(["srv", "--headers", "Accept", "x" * 320_000])
    assert shown[-1] == "<320000 characters>"


def test_a_word_quoted_in_pieces_is_read_as_the_shell_reads_it():
    # shlex.quote writes a quote inside a value as '"'"'. The shell joins the pieces into one word.
    import shlex
    joined = " ".join(shlex.quote(p) for p in ["sh", "-c", "API_KEY='first wordLEAKa' exec srv"])
    shown, _ = scrub_text(joined)
    assert "LEAK" not in shown, shown                   # hidden; a value with a space in it is not reported
    shown, _ = scrub_text("sh -c 'API_KEY='\\''first wordLEAKa'\\'' exec srv'")
    assert "LEAK" not in shown, shown


def test_smaller_shapes_from_the_third_review():
    for argv in (["curl", "-u", "CORP\\alice:pw1234567890"], ["curl", "--user=CORP\\alice:pw1234567890"],
                 ["curl", "-u", "alice:84736251"], ["srv", "--config", '{"bearer": "LEAKq7Zx9Wm2Rt5Yp"}'],
                 ["srv", "--sessionKey", "LEAKq7Zx9Wm2Rt5Yp"]):
        shown = " ".join(scrub_argv(argv)[0])
        assert "LEAK" not in shown and "84736251" not in shown and "pw1234567890" not in shown, shown
    assert scrub_argv(["srv --token", "LEAKq7Zx9Wm2Rt5Yp"])[0][1] == REDACTED          # the value in args
    assert scrub_argv(["docker", "run", "-u", "1000:1000", "img"])[0][3] == "1000:1000"
    assert scrub_argv(["srv", "--monkey", "banana"])[0][2] == "banana"


def test_one_agents_command_lines_are_read_in_full_up_to_a_budget():
    """Past the budget an argument is only searched for known token shapes."""
    budget = [10_000]
    slow = ("@ " * 1000)[:1990]
    shown, hits = scrub_argv(["srv", "--token", PLAIN] + [slow] * 100 + ["--token", PLAIN, SK], budget=budget)
    assert budget[0] < 1990                    # no room for another of the slow arguments
    assert shown[2] == REDACTED and PLAIN not in " ".join(shown) and SK not in " ".join(shown)
    assert hits == [2, 105]                    # the plain value after a flag far down is no longer seen; the key is
    began = time.monotonic()
    budget = [500_000]
    for _ in range(20):
        scrub_argv(["srv"] + [slow] * 2000, budget=budget)
    assert time.monotonic() - began < 15       # about 3 seconds here; 20 entries of 4 MB each


@pytest.mark.skipif(sys.platform == "win32", reason="making a symbolic link needs a privilege on Windows")
def test_a_config_file_behind_a_link_is_matched_with_shrapnels_name_for_it(tmp_path, monkeypatch):
    import types

    from muster import tools
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}")
    (home / "dotfiles").mkdir()
    entry = {"command": "sh", "args": ["-c", "API_KEY='first wordLEAKa' exec srv"], "env": {"GITHUB_TOKEN": SK}}
    (home / "dotfiles" / "claude.json").write_text(json.dumps({"mcpServers": {"wrapped": entry}}))
    (home / ".claude.json").symlink_to(home / "dotfiles" / "claude.json")
    server = types.SimpleNamespace(name="wrapped", source="~/.claude.json", transport="stdio", enabled=True,
                                   target="sh -c 'API_KEY='\"'\"'first wordLEAKa'\"'\"' exec srv'", inline_secret_keys=["GITHUB_TOKEN"])
    sh002 = types.SimpleNamespace(rule="SH002", severity=types.SimpleNamespace(value="high"), agent="Claude Code",
                                  title="MCP server 'wrapped' has a credential written into its config", detail="",
                                  source="~/.claude.json")
    profile = types.SimpleNamespace(agent="Claude Code", approval="", shell_sandbox="", config_files=[], mcp_servers=[server])
    report = types.SimpleNamespace(agents=[profile], findings=[sh002])
    package = types.ModuleType("shrapnel")
    package.__path__ = []
    for sub, contents in (("context", {"ScanContext": lambda **kw: object()}), ("scan", {"run": lambda ctx: report})):
        module = types.ModuleType(f"shrapnel.{sub}")
        vars(module).update(contents)
        monkeypatch.setitem(sys.modules, f"shrapnel.{sub}", module)
    monkeypatch.setitem(sys.modules, "shrapnel", package)
    monkeypatch.setattr(tools, "versions", lambda: {"shrapnel": "0.3.0"})
    result = run(Context(home=home, environ={}, platform="linux", use_keychain=False), Options(sessions=0))
    text = render_text(result, verbose=True) + render_html(result) + json.dumps(result.to_dict())
    assert "LEAK" not in text and SK not in text
    assert [f for f in result.findings if f.rule == "MU001"] == []      # shrapnel's SH002 is the report


def test_no_command_line_makes_the_scrubber_raise():
    rng = random.Random(7)
    names = ["API_KEY", "CLIENT_SECRET", "Authorization", "X-Count", "localhost", "tcp", "DB_PASSWORD", "cookie"]
    values = ["1", "0", "12", "3.5", "8080", "//h", "", "true", "Bearer 1", "a b", "${X}", "x:y", "@", "=", "-"]
    flags = ["-H", "--header", "--headers", "-u", "--token", "--no-auth", "-c", "--api-key", ""]
    for _ in range(20_000):
        name, value, flag = rng.choice(names), rng.choice(values), rng.choice(flags)
        sep = rng.choice([": ", ":", "=", " = "])
        argv = rng.choice([["srv", flag, name + sep + value], ["srv", f"{flag}={name}{sep}{value}"], ["srv", name + sep + value],
                           ["sh", "-c", f"srv {flag} '{name}{sep}{value}'"], [f"srv {flag} {name}{sep}{value}"]])
        scrub_argv([a for a in argv if a != ""])          # raises nothing, whatever it shows


# Spellings of a flag the comparison above does not generate. The first release hid the next argument after any
# argument that starts with `-` and holds a secret-sounding word, whatever came next.
FLAG_SPELLINGS = [["srv", "--token", "--Zq8secretLEAK99x"], ["srv", "--token", "-Q"], ["srv", "--api-key=", "opaqueLEAK1234567"],
                  ["srv", "--auth.token", "hunterLEAK2"], ["srv", "--token ", "hunterLEAK2"], ["srv", "--token:", "hunterLEAK2"],
                  ["srv", "---token", "hunterLEAK2"], ["srv", "-Dpassword=", "hunterLEAK2"], ["srv", "--2fa-token", "hunterLEAK2"],
                  ["srv", "--token=x", "hunterLEAK2"], ["srv", "--max-tokens=4096", "hunterLEAK2"]]


@pytest.mark.parametrize("argv", FLAG_SPELLINGS, ids=[" ".join(a) for a in FLAG_SPELLINGS])
def test_the_argument_after_any_spelling_of_a_secret_flag_is_hidden(argv):
    assert old_scrub(argv).split()[-1] == REDACTED
    assert scrub_argv(argv)[0][2] == REDACTED, scrub_argv(argv)[0]


def test_every_spelling_the_old_scrubber_hid_after_stays_hidden():
    words = ["token", "password", "secret", "api-key", "apikey", "access-key", "private-key", "auth-token", "bearer",
             "cookie", "authorization", "credential", "passwd", "api_key"]
    decor = [lambda w: "--" + w, lambda w: "-" + w, lambda w: "---" + w, lambda w: "--" + w + " ", lambda w: "--x." + w,
             lambda w: "--" + w + ":", lambda w: "--" + w + "=", lambda w: "--2" + w, lambda w: "-D" + w + "=",
             lambda w: "--" + w + "=x", lambda w: "--" + w.upper(), lambda w: "--my_" + w, lambda w: "--" + w + "!",
             lambda w: "--" + w + "/", lambda w: "--@" + w, lambda w: "--" + w + "=aaa"]
    values = [lambda c: c, lambda c: "--" + c, lambda c: "-" + c, lambda c: "-" + c[0], lambda c: c + " tail",
              lambda c: "'" + c, lambda c: c + '"', lambda c: "=" + c, lambda c: "true", lambda c: "4096"]
    weaker = []
    for word in words:
        for d in decor:
            for v in values:
                value = v("hunterQ7xyz")
                argv = ["srv", d(word), value]
                if value not in old_scrub(argv).split(" ", 2)[-1] and value in " ".join(scrub_argv(argv)[0][2:]):
                    weaker.append(argv)
    assert not weaker, weaker[:5]


def test_a_secret_flag_with_a_colon_hides_its_value():
    assert scrub_argv(["srv", "--token:hunterLEAK2xyz9"])[0] == ["srv", "--token:" + REDACTED]
    assert scrub_argv(["srv", "--endpoint:https://h.example.com"])[0] == ["srv", "--endpoint:https://h.example.com"]


def test_a_url_of_a_server_reached_over_http_is_read_as_an_argument_is():
    for url in (f"https://mcp.example.com/mcp;api_key={PLAIN}", f"https://mcp.example.com/sse/token={PLAIN}"):
        shown, hit = scrub_endpoint(url)
        assert PLAIN not in shown and hit, shown
    assert scrub_endpoint("https://mcp.example.com/sse") == ("https://mcp.example.com/sse", False)


def test_a_user_and_group_is_hidden_and_not_reported():
    for argv in (["docker", "run", "--user", "node:node", "img"], ["docker", "run", "-u", "root:root", "img"],
                 ["docker", "run", "-u", "www-data:www-data", "img"], ["srv", "--user", "alice:wonderland-group"]):
        shown, hits = scrub_argv(argv)
        assert hits == [] and shown[-1].endswith(":" + REDACTED) or shown[-1] == "img", (argv, shown, hits)
    shown, hits = scrub_argv(["curl", "-u", "admin:S3cretPassw0rd99abcdXYZ", "https://h.example.com"])
    assert "S3cretPassw0rd99" not in " ".join(shown) and hits == [2]


SMALLER_GAPS = [  # each was shown by the first release as well
    (["curl", "-u", f":{PLAIN}"], True), (["curl", "-u", f"admin:/{PLAIN}"], False), (["curl", "-u", f"admin:pass {PLAIN}"], False),
    (["srv", "--header", "X-Api-Key", PLAIN], True), (["srv", f"OPENAI_KEY={PLAIN}"], False), (["srv", "--signing-key", PLAIN], False),
    (["mysql", f"-p{PLAIN}", "db"], True), (["sh", "-c", f"mysql -u root -p{PLAIN} db"], True),
    (["srv", "https://api.telegram.org/bot123456789:AAH" + "x" * 33 + "/sendMessage"], True),
    (["sh", "-c", f"srv --token abc\\ {PLAIN}"], False),
    (["curl", "-u", f"alice/admin:{PLAIN}"], True), (["sh", "-c", f"srv;--token {PLAIN}"], True),
    (["powershell", "-Command", f"$env:OPENAI_KEY='{PLAIN}'; srv"], False), (["srv", "/token", PLAIN], True),
    (["srv", f"/token:{PLAIN}"], True), (["srv", "--github-pat", PLAIN], False), (["srv", "--jwt", PLAIN], False),
]


@pytest.mark.parametrize("argv,reported", SMALLER_GAPS, ids=[" ".join(a)[:50] for a, _ in SMALLER_GAPS])
def test_smaller_gaps_are_closed(argv, reported):
    shown, hits = scrub_argv(argv)
    planted = PLAIN if any(PLAIN in a for a in argv) else "x" * 33
    assert planted not in " ".join(shown), shown
    assert bool(hits) == reported, (shown, hits)


def test_what_the_smaller_gaps_leave_alone():
    # Names that end in a key word are hidden but reported only on the stricter test, and paths after -u stay.
    assert scrub_argv(["srv", "--sort-key", "created_at"]) == (["srv", "--sort-key", REDACTED], [])
    assert scrub_argv(["python", "-u", "C:\\Users\\me\\server.py"])[0] == ["python", "-u", "C:\\Users\\me\\server.py"]
    assert scrub_argv(["tool", "-u", "https://mcp.example.com/sse"])[0] == ["tool", "-u", "https://mcp.example.com/sse"]
    assert scrub_argv(["docker", "-H", "localhost", "ps"])[0] == ["docker", "-H", "localhost", "ps"]
    assert scrub_argv(["psql", "-p", "5432"])[0] == ["psql", "-p", "5432"]         # a port; -p is mysql's alone
    assert scrub_argv(["sh", "-c", r"cd C:\tools\mcp && run"])[0] == ["sh", "-c", r"cd C:\tools\mcp && run"]


def test_deep_or_odd_input_raises_nothing():
    for argv in (["srv", "-H=" * 600], ["srv", "--header=" * 600], ["srv", "-H", "-H=" * 600], ["sh", "-c", "-H=" * 600],
                 ["srv", "--token:" * 600], ["srv", "Authorization: //x"], ["srv", "-H", "Cookie: 1.5"]):
        scrub_argv(argv)
    rng = random.Random(11)
    pieces = ["-H=", "--header=", ": ", ":", "=", "//", "'", '"', " ", "sh -c ", "${", "}", "--token", "-u ", "@", "?",
              "Bearer ", "API_KEY", "x", "1", "https://", "\\", "\n"]
    for _ in range(5_000):
        scrub_argv(["srv"] + ["".join(rng.choice(pieces) for _ in range(rng.randint(1, 60))) for _ in range(3)])


def test_the_floor_sees_the_slashes_of_the_scheme():
    # `https:///login@host` is not a URL any client accepts, and the first release dropped the login all the same.
    assert scrub_url(f"https:///{PLAIN}@h.example.com/x") == "https:///h.example.com/x"
    assert scrub_url(f"https://proxy.example/https://user:{PLAIN}@h.example.com/x") == "https://proxy.example/https://h.example.com/x"


def test_a_password_with_an_at_sign_before_a_slash_is_read_as_a_url_parser_reads_it():
    """A limit, pinned. `u:p@ss/word@host` is read as every URL parser reads it: the login ends at the last `@`
    before the first slash, so the host is `ss` and the rest is a path. That part of the password is printed, as it
    was by the first release. The password must be percent-encoded for any client to connect."""
    assert scrub_url("https://u:p@ss/w:ord@db.example.com/app") == "https://ss/w:ord@db.example.com/app"


def test_a_password_with_a_space_or_a_quote_in_it():
    for joint in (" ", '"', "'"):
        url = f"postgres://admin:{PLAIN[:8]}{joint}{PLAIN[8:]}@db.example.com/app"
        assert scrub_argv(["db-mcp", url]) == (["db-mcp", "postgres://db.example.com/app"], [1])
        assert scrub_argv(["sh", "-c", f'psql "{url}"' if joint != '"' else f"psql '{url}'"])[1] == [2]
    # A limit, pinned: unquoted in a script, the space ends the URL, for the shell and for muster.
    script = f"psql postgres://admin:{PLAIN[:8]} {PLAIN[8:]}@db.example.com/app"
    assert scrub_argv(["sh", "-c", script]) == (["sh", "-c", script], [])


# -- bounds --------------------------------------------------------------------------------------------------------

def test_a_huge_argument_costs_nothing_and_is_not_shown():
    """A config file may hold megabytes in one argument. Reading it must stay quick, and nobody wants it in a report."""
    began = time.monotonic()
    out, hits = scrub_argv(["srv", "a" * 3_900_000, "x y " * 900_000, "token=" * 600_000,
                            "-H", "X-Pad: " + "b" * 3_900_000])
    assert time.monotonic() - began < 5                       # an early version of this change took minutes
    assert out[1:4] == ["<3900000 characters>", "<3600000 characters>", "<3600000 characters>"] and hits == []
    assert out[5] == "<3900007 characters>"
    long = "x" * 3000 + " " + SK
    assert scrub_argv(["srv", long]) == (["srv", f"<{len(long)} characters>"], [1])   # not shown, still reported


@pytest.mark.parametrize("unit", ["a", "token=", "://", "@", "Bearer ", "\"", "' ", "x:y@", "password: ", "-H "])
def test_no_pattern_slows_down_on_a_long_run(unit):
    for size in (500, 1000, 2000):
        text = (unit * size)[:size]
        began = time.monotonic()
        scrub_argv(["srv", text, "sh", "-c", text])
        assert time.monotonic() - began < 0.5, (unit, size)     # about 3 ms here; the margin is for a busy machine


# -- end to end ----------------------------------------------------------------------------------------------------

SERVERS = {
    "bearer": ({"command": "npx", "args": ["-y", "mcp-remote", "https://mcp.example.com/sse", "--header",
                                           f"Authorization: Bearer {SK}"]},
               f"npx -y mcp-remote https://mcp.example.com/sse --header Authorization: {REDACTED}", ["args[4]"]),
    "one_string": ({"command": f"npx -y gh-server --token {GH}"}, f"npx -y gh-server --token {REDACTED}", ["command"]),
    "query": ({"url": f"https://mcp.example.com/mcp?apiKey={PLAIN}"}, "https://mcp.example.com/mcp", ["url"]),
    "login": ({"url": f"https://ci:{PLAIN}@mcp.example.com/mcp"}, "https://mcp.example.com/mcp", ["url"]),
    "env_block": ({"command": "srv", "env": {"SERVICE_API_KEY": PLAIN}}, "srv", ["env.SERVICE_API_KEY"]),
    "pointer": ({"command": "srv", "args": ["--header", "Authorization: Bearer ${API_TOKEN}", "--token", "${GH_TOKEN}"]},
                "srv --header Authorization: Bearer ${API_TOKEN} --token ${GH_TOKEN}", []),
    "windows_path": ({"command": "C:\\Program Files\\nodejs\\node.exe", "args": ["C:\\tools\\mcp\\server.js"]},
                     "C:\\Program Files\\nodejs\\node.exe C:\\tools\\mcp\\server.js", []),
}


@pytest.fixture
def report(tmp_path: Path):
    home = tmp_path / "home"
    (home / ".pi" / "agent").mkdir(parents=True)
    (home / ".pi" / "agent" / "mcp.json").write_text(
        json.dumps({"mcpServers": {name: entry for name, (entry, _, _) in SERVERS.items()}}), encoding="utf-8")
    return run(Context(home=home, environ={}, platform="linux", use_keychain=False), OFF)


def test_no_planted_value_reaches_any_output(report):
    outputs = {"json": json.dumps(report.to_dict()), "text": render_text(report, verbose=True),
               "html": render_html(report)}
    for kind, text in outputs.items():
        for secret in (SK, GH, PLAIN):
            assert secret not in text, f"a planted value is in the {kind} output"


def test_targets_and_findings(report):
    servers = {s.name: s for s in report.agents[0].mcp_servers}
    assert {n: s.target for n, s in servers.items()} == {name: target for name, (_, target, _) in SERVERS.items()}
    assert {n: s.inline_secret_keys for n, s in servers.items()} == {name: keys for name, (_, _, keys) in SERVERS.items()}
    titles = [f.title for f in report.findings if f.rule == "MU001"]
    for name, (_, _, keys) in SERVERS.items():
        mine = [t for t in titles if f"'{name}'" in t or f".{name}." in t]
        assert len(mine) == len(keys), (name, mine)           # each one once, and none for a clean entry


def test_the_same_key_in_two_servers_is_reported_for_both(tmp_path):
    home = tmp_path / "home"
    (home / ".pi" / "agent").mkdir(parents=True)
    entry = {"command": "server", "args": ["--header", f"Authorization: Bearer {PLAIN}"]}
    (home / ".pi" / "agent" / "mcp.json").write_text(json.dumps({"mcpServers": {"one": entry, "two": entry}}),
                                                     encoding="utf-8")
    found = run(Context(home=home, environ={}, platform="linux", use_keychain=False), OFF)
    titles = sorted(f.title for f in found.findings if f.rule == "MU001")
    assert len(titles) == 2 and "'one'" in titles[0] and "'two'" in titles[1]


def test_a_long_command_line_is_read_to_the_end(tmp_path):
    home = tmp_path / "home"
    (home / ".pi" / "agent").mkdir(parents=True)
    args = ["server.js"] + [f"word{i}" for i in range(300)] + ["--header", f"Authorization: Bearer {PLAIN}"]
    (home / ".pi" / "agent" / "mcp.json").write_text(json.dumps({"mcpServers": {"late": {"command": "node", "args": args}}}),
                                                     encoding="utf-8")
    server = run(Context(home=home, environ={}, platform="linux", use_keychain=False), OFF).agents[0].mcp_servers[0]
    assert server.target.endswith(" ...") and server.inline_secret_keys == ["args[302]"]   # shown short, read in full


def test_urls():
    assert scrub_url("https://user:pw@mcp.example.com/a?key=1#frag") == "https://mcp.example.com/a"
    assert scrub_url("nats://a:one@h1:4222,nats://a:two@h2:4222") == "nats://h1:4222,nats://h2:4222"
    assert url_has_secret("https://user:longpassword@mcp.example.com/")
    assert url_has_secret("https://mcp.example.com/?exaApiKey=0123456789abcdef")
    assert url_has_secret(f"https://{GH}@github.com/org/repo.git")               # a token as the user
    in_path = "https://mcp.example.com/" + GH + "/mcp"
    assert url_has_secret(in_path) and scrub_url(in_path) == f"https://mcp.example.com/{REDACTED}/mcp"
    assert not url_has_secret("https://user@mcp.example.com/sse?session=1&page=2")
    assert not url_has_secret("https://${USER}:${PASS}@mcp.example.com/")
    assert not url_has_secret("https://unpkg.com/react@18/umd/react.js")


def test_a_known_token_shape_is_a_credential_wherever_it_sits_in_a_value():
    assert looks_like_inline_secret("note", f"Bearer {SK}")
    assert looks_like_inline_secret("apiKeyHelper", f"echo {GH}")
    assert not looks_like_inline_secret("name", "my-sk-learn-pipeline-config-v2")
    assert INDIRECT.match("<your key>")                         # still a placeholder for the config-key rule


def test_a_command_line_credential_is_reported_when_shrapnel_does_not_report_it(tmp_path, monkeypatch):
    """For the agents shrapnel reads, muster leaves credentials in MCP entries to shrapnel's SH002. shrapnel 0.3.0
    does not look at command lines, so the credential was hidden and reported by neither tool."""
    import sys
    import types

    from muster import tools

    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}")
    entry = {"command": "npx", "args": ["mcp-remote", "https://mcp.example.com/sse", "--header", f"Authorization: Bearer {SK}"]}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"remote": entry}}))

    def fake_shrapnel(findings):
        server = types.SimpleNamespace(name="remote", source="~/.claude.json", transport="stdio", enabled=True,
                                       target=f"npx mcp-remote https://mcp.example.com/sse --header Authorization: Bearer {SK}",
                                       inline_secret_keys=[])
        profile = types.SimpleNamespace(agent="Claude Code", approval="", shell_sandbox="", config_files=[],
                                        mcp_servers=[server])
        report = types.SimpleNamespace(agents=[profile], findings=findings)
        package = types.ModuleType("shrapnel")
        package.__path__ = []
        for sub, contents in (("context", {"ScanContext": lambda **kw: object()}), ("scan", {"run": lambda ctx: report})):
            module = types.ModuleType(f"shrapnel.{sub}")
            vars(module).update(contents)
            monkeypatch.setitem(sys.modules, f"shrapnel.{sub}", module)
        monkeypatch.setitem(sys.modules, "shrapnel", package)
        monkeypatch.setattr(tools, "versions", lambda: {"shrapnel": "0.3.0"})

    ctx = Context(home=home, environ={}, platform="linux", use_keychain=False)
    fake_shrapnel([])                                           # shrapnel says nothing about this server
    quiet = run(ctx, Options(sessions=0))
    assert [f.title for f in quiet.findings if f.rule == "MU001"] == [
        "Credential in plain text for MCP server 'remote' under `args[3]`"]
    text = render_text(quiet, verbose=True) + render_html(quiet) + json.dumps(quiet.to_dict())
    assert SK not in text                                       # and the target it handed over is scrubbed again

    sh002 = types.SimpleNamespace(rule="SH002", severity=types.SimpleNamespace(value="high"), agent="Claude Code",
                                  title="MCP server 'remote' has a credential written into its config", detail="",
                                  source="~/.claude.json")
    fake_shrapnel([sh002])                                      # shrapnel reports it: muster does not say it twice
    assert not [f for f in run(ctx, Options(sessions=0)).findings if f.rule == "MU001"]
    # The same name in another file is another entry.
    sh002.source = "~/.other.json"
    fake_shrapnel([sh002])
    assert [f.title for f in run(ctx, Options(sessions=0)).findings if f.rule == "MU001"] == [
        "Credential in plain text for MCP server 'remote' under `args[3]`"]


def test_muster_shows_its_own_target_for_a_server_it_read(tmp_path, monkeypatch):
    """shrapnel 0.3.0 joins an entry with shlex.quote, which writes a quote inside a value as `'"'"'`. No scrubber
    reads that well, so for a server muster read itself it shows its own target."""
    import shlex
    import sys
    import types

    from muster import tools

    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}")
    entry = {"command": "sh", "args": ["-c", "API_KEY='first wordLEAKa' exec srv"]}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"wrapped": entry, }}))
    joined = " ".join(shlex.quote(p) for p in ["sh", "-c", "API_KEY='first wordLEAKa' exec srv"])
    servers = [types.SimpleNamespace(name="wrapped", source="~/.claude.json", transport="stdio", enabled=True,
                                     target=joined, inline_secret_keys=[]),
               types.SimpleNamespace(name="managed", source="managed-mcp.json", transport="stdio", enabled=True,
                                     target=f"srv --token {SK}", inline_secret_keys=[])]
    profile = types.SimpleNamespace(agent="Claude Code", approval="", shell_sandbox="", config_files=[], mcp_servers=servers)
    report = types.SimpleNamespace(agents=[profile], findings=[])
    package = types.ModuleType("shrapnel")
    package.__path__ = []
    for sub, contents in (("context", {"ScanContext": lambda **kw: object()}), ("scan", {"run": lambda ctx: report})):
        module = types.ModuleType(f"shrapnel.{sub}")
        vars(module).update(contents)
        monkeypatch.setitem(sys.modules, f"shrapnel.{sub}", module)
    monkeypatch.setitem(sys.modules, "shrapnel", package)
    monkeypatch.setattr(tools, "versions", lambda: {"shrapnel": "0.3.0"})
    result = run(Context(home=home, environ={}, platform="linux", use_keychain=False), Options(sessions=0))
    text = render_text(result, verbose=True) + render_html(result) + json.dumps(result.to_dict())
    assert "wordLEAKa" not in text and SK not in text
    names = [s.name for a in result.agents for s in a.mcp_servers]
    assert sorted(names) == ["managed", "wrapped"]              # a server only shrapnel read is still listed
