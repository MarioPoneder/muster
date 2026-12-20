"""What a review of the command-line scrubber found by running it: values hidden that are no credential, values
shown that are one, and a claim about time that did not hold. One test for each, and one that says how far the
new exceptions to "nothing an earlier release hid is shown" reach."""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

import pytest

from muster import detect, parse
from muster.context import Context
from muster.parse import REDACTED, scrub_argv, scrub_endpoint
from muster.scan import Options, run

V = "Zq7hunterPw9xK"                       # no known shape, and short: only its place says it is a credential
T = "tok_9f8e7d6c5b4a3f2e1d0c"             # long, with letters and digits: reported after a common word


# -- 1: `author` is not `auth` ---------------------------------------------------------------------------------------

def test_what_follows_author_and_authority_is_shown():
    argv = ["srv", "--author", "Alice", "--authority", "https://login.example.com/t", "--authors", "A,B"]
    assert scrub_argv(argv) == (argv, [])
    assert scrub_argv(["srv", "--author=Alice"]) == (["srv", "--author=Alice"], [])


@pytest.mark.parametrize("flag", ["--auth", "--auth-token", "--authorization", "--authorize", "--authorized-key",
                                  "--author-token", "--github-auth", "--authority-secret", "--authorisation"])
def test_what_follows_other_names_with_auth_in_them_stays_hidden(flag):
    assert scrub_argv(["srv", flag, V])[0] == ["srv", flag, REDACTED]


# -- 2: a switch does not take the next argument -------------------------------------------------------------------

@pytest.mark.parametrize("argv", [
    ["srv", "--no-auth", "--port", "8080", "--verbose", "/data"],
    ["srv", "--token", "--verbose", "--port", "80"],
    ["srv", "--disable-auth", "/data"], ["srv", "--skip-auth", "/data"], ["srv", "--without-auth", "/data"],
    ["srv", "--auth=false", "/data"], ["srv", "--token=no", "--port", "80"], ["srv --no-auth", "/data"],
    ["sh", "-c", "srv --no-auth --port 8080 /data"], ["srv --token --verbose --port 80"],
    ["srv", "--password-stdin", "--read-only", "/data"],
], ids=lambda a: " ".join(a))
def test_a_switch_does_not_hide_what_comes_after_it(argv):
    assert scrub_argv(argv) == (argv, [])


@pytest.mark.parametrize("argv, hidden", [
    (["srv", "--no-auth", "--token", V], [3]),                  # the flag is shown, its own value is not
    (["srv", "--token", "--api-key", V], [3]),
    (["srv", "--token", "--api-key=" + V], [2]),                # not a flag and nothing else: hidden whole
    (["srv", "--token", "-Q", "x"], [2, 3]),                    # one dash: it may be the value
    (["srv", "--token", "--Zq8secretLEAK99x"], [2]),            # a digit in it
    (["srv", "--token", "--verbose=1", "x"], [2, 3]),
    (["srv", "--no-token-cache", V], [2]), (["srv", "--no-token", V], [2]), (["srv", "--disable-auth-token", V], [2]),
    (["srv", "--auth=abc", V], [1, 2]), (["srv", "--max-tokens=4096", "--verbose=true"], [2]),
    (["srv", "--token", "--verbose", "--token", V], [4]),
], ids=lambda a: " ".join(map(str, a)))
def test_what_may_be_a_value_after_a_secret_flag_stays_hidden(argv, hidden):
    shown = scrub_argv(argv)[0]
    assert [k for k, word in enumerate(shown) if REDACTED in word] == hidden, shown
    assert V not in " ".join(shown)


def test_a_flag_after_a_secret_flag_is_read_as_if_the_line_began_there():
    """How far the exception reaches. With a flag and nothing else where its value should be, a secret flag is a
    switch, and the rest of the line is shown exactly as it would be without that switch. Nothing else changes."""
    rng = random.Random(20261220)
    secret = ["--token", "--api-key", "--password", "--auth", "--github-auth", "--key", "--max-tokens", "--pw"]
    plain = ["--verbose", "--port", "--read-only", "--header", "--user", "--token", "--api-key", "--url"]
    rest = [V, "8080", "-x", "--x=1", "admin:" + V, "Authorization: Bearer " + V, "API_KEY=" + V, "/data", "--token",
            "https://u:" + V + "@h.example.com/x", "--verbose", "-p" + V, "X-Thing: 1", "--no-auth", "true"]
    for _ in range(4000):
        tail = [rng.choice(plain)] + [rng.choice(rest) for _ in range(rng.randrange(4))]
        with_switch, hits = scrub_argv(["srv", rng.choice(secret)] + tail)
        without, expected = scrub_argv(["srv"] + tail)
        assert with_switch[2:] == without[1:] and hits == [k + 1 for k in expected], tail


def test_a_token_where_the_name_of_a_header_should_be_is_hidden():
    key = "ghp_" + "aB3" * 12
    for argv in (["srv --header " + key], ["srv", "--header", key, "x"], ["sh", "-c", "srv --token --header " + key]):
        shown, hits = scrub_argv(argv)
        assert key not in " ".join(shown) and hits, shown


# -- 3: a pointer to a secret is not a secret -----------------------------------------------------------------------

@pytest.mark.parametrize("argv", [
    ["srv", "--secret-id", "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db"],
    ["srv", "--secret-id", "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-db-AbCdEf"],
    ["srv", "--key-id", "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"],
    ["srv", "--key-id", "1234abcd-12ab-34cd-56ef-1234567890ab"],
    ["srv", "--secret-id=1234abcd-12ab-34cd-56ef-1234567890ab"],
    ["srv", "--secret-name", "prod-database-password-2"], ["srv", "--key-vault-name", "contoso-prod-keyvault-01"],
], ids=lambda a: " ".join(a))
def test_the_name_of_a_secret_kept_elsewhere_is_not_reported(argv):
    shown, hits = scrub_argv(argv)
    assert hits == []
    if "secret" in argv[1]:
        assert REDACTED in shown[-1]                        # still not shown: only a pointer in a known form is


@pytest.mark.parametrize("argv", [
    ["srv", "--secret-id", "Zq7hunterPw9xKabcdefgh1"], ["srv", "--secret-id", "sk-ant-api03-" + "Yy5" * 12],
    ["srv", "--secret", "1234abcd-12ab-34cd-56ef-1234567890ab"], ["srv", "--token", "arn:" + T],
    ["srv", "--access-key-id", "AKIA" + "A1" * 8],
], ids=lambda a: " ".join(a))
def test_a_value_that_may_be_the_secret_is_still_reported(argv):
    assert scrub_argv(argv)[1] == [2]


# -- 4: JSON keeps its brackets ---------------------------------------------------------------------------------------

def test_a_number_in_a_json_argument_keeps_what_closes_it():
    for blob in ('{"tokens": 5}', '{"a": [1,2,{"b":null}], "tokens": 5}', '{"max_tokens": 4096, "x": [{"tokens": 12}]}'):
        assert scrub_argv(["srv", "--json", blob]) == (["srv", "--json", blob], [])
    shown, hits = scrub_argv(["srv", "--json", '{"a": [{"token": 12345678901234}], "password": hunter2hunter2}'])
    assert shown[2] == '{"a": [{"token": <redacted>}], "password": <redacted>}' and hits == [2]


# -- 5: time ----------------------------------------------------------------------------------------------------------

SLOW = ("x " + "//a@,http://a" * 200)[:2000]       # the slowest shape the review found: about 7 ms for one argument


def test_the_first_arguments_of_an_entry_count_against_the_budget_too():
    """They were read in full whatever the budget said, so 1,900 entries of one slow argument took 13 seconds."""
    budget = [10_000]
    for _ in range(50):
        shown, hits = scrub_argv(["srv", SLOW], budget=budget)
    assert shown == ["srv", "<2000 characters>"] and hits == [] and budget[0] < 2000
    assert scrub_argv(["srv", "x " + "sk-ant-api03-" + "Yy5" * 12], budget=[0]) == (["<3 characters>", "<51 characters>"], [1])
    assert scrub_endpoint("https://u:pw@h.example.com/" + "a/" * 50, budget=[10]) == ("https://h.example.com/<127 characters>", True)


def test_a_config_file_of_slow_entries_is_read_in_bounded_time(tmp_path):
    home = tmp_path / "home"
    (home / ".pi" / "agent").mkdir(parents=True)
    servers = {f"s{i}": {"command": "srv", "args": [SLOW]} for i in range(950)}
    servers.update({f"u{i}": {"url": "http://h/" + SLOW[2:]} for i in range(900)})
    servers["last"] = {"command": "srv", "args": ["--header", "Authorization: Bearer sk-ant-api03-" + "Yy5" * 12]}
    (home / ".pi" / "agent" / "mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    began = time.monotonic()
    found = run(Context(home=home, environ={}, platform="linux", use_keychain=False), Options(use_tools=False))
    assert time.monotonic() - began < 6             # about 2 seconds here, and 9 before
    last = [s for s in found.agents[0].mcp_servers if s.name == "last"][0]
    assert "sk-ant" not in last.target and last.inline_secret_keys == ["args[1]"]       # past the budget, still reported


# -- 6: more names, and an address with a password in it ------------------------------------------------------------

@pytest.mark.parametrize("argv, reported", [
    (["srv", "--pw", V], False), (["srv", "--pw", T], True), (["srv", "--db-pw=" + V], False), (["srv", "DB_PW=" + V], False),
    (["srv", "--creds", V], False), (["srv", "--cred", T], True), (["srv", "--license", T], True),
    (["srv", "--license-key", V], False), (["srv", "--licence", T], True), (["sh", "-c", f"srv --pw {V} --port 80"], False),
    (["srv", "--dsn", f"user:{V}@tcp(db:3306)/app"], True), (["srv", f"--dsn=root:{V}@tcp(127.0.0.1:3306)/app?parseTime=true"], True),
    (["sh", "-c", f"srv --dsn 'root:{V}@unix(/tmp/mysql.sock)/app'"], True),
    (["srv", "--config", json.dumps({"pw": V})], False), (["srv", "--config", json.dumps({"key": T})], True),
    (["srv", "--config", '{"apiKey":"%s","pw":"%s"}' % (T, V)], True), (["srv", "--config", "{'signingKey': '%s'}" % T], True),
    (["srv", "--config", json.dumps({"auth": V, "license": V, "creds": V})], False),
], ids=lambda a: " ".join(a) if isinstance(a, list) else None)
def test_more_places_where_a_credential_is_hidden(argv, reported):
    shown, hits = scrub_argv(argv)
    assert V not in " ".join(shown) and T not in " ".join(shown), shown
    assert bool(hits) == reported


def test_what_the_new_names_leave_alone():
    for argv in (["srv", "--dsn", "user:${DB_PASSWORD}@tcp(db:3306)/app"], ["srv", "--config", '{"author":"Alice","keyboard":"us"}'],
                 ["srv", "--config", '{"key":"${API_KEY}"}'], ["srv", "--show-pwd-hint=false"], ["srv", "user@tcp(db:3306)/app"],
                 ["srv", "--license-file", "/opt/app/license.txt"], ["srv", "--cpw", "x"], ["srv", "--screeds", "x"]):
        assert scrub_argv(argv) == (argv, []), argv


# -- 7: one number for how much of an entry a report shows -----------------------------------------------------------

def test_the_report_and_the_scrubber_agree_on_how_many_arguments_are_shown():
    assert not hasattr(detect, "_SHOWN_PARTS") and detect.SHOWN_PARTS is parse.SHOWN_PARTS
    target, _ = detect._scrub_command("srv", [f"a{i}" for i in range(parse.SHOWN_PARTS + 3)])
    assert target.split() == ["srv"] + [f"a{i}" for i in range(parse.SHOWN_PARTS - 1)] + ["..."]
