# Limits

muster reads files and file names. It does not talk to a provider, start an agent, or watch one run. This page lists what that leaves out. Each numbered limit below is pinned by a test in `tests/test_limits.py`, which asserts the miss, so this page cannot drift from the code without a test failing.

Version 0.1.0.

## What each column means, and does not

| Column | It means | It does not mean |
| --- | --- | --- |
| Found | A program on PATH, a config folder, an application bundle or an editor extension is on this machine | The agent is in use, or that every copy was found |
| Version | A version number was read from package metadata on disk | That it is current. That needs `--check-updates`, which is off by default |
| Credential: present | Something that looks like a login is stored here: a file, a keychain item, an environment variable, a key in a config file | The provider still accepts it. muster never asks |
| Credential: expired | The file's own timestamp is in the past and no refresh token sits beside it | The agent cannot log in again on its own by some other route |
| Credential: none found | muster looked in the places it knows and found nothing | There is no credential. See limit 3 |
| Credential: unknown | The agent keeps its login somewhere muster does not look | Anything about whether a login exists |
| Provider | What config, environment and stored credentials say about where prompts go | Where prompts actually went. Session logs are blackbox's job |
| Config | Count of muster and shrapnel findings | The agent is safe when the count is zero |

## How well it has been tested

| Claim | Evidence | Strength |
| --- | --- | --- |
| The detectors work on the layouts in the registry | A made-up home folder with ten agents, built by the test suite | Weak on its own: we wrote both sides |
| Claude Code, Codex, Gemini CLI and Cursor paths are right | The same paths are read by shrapnel and blackbox | Fair. Those tools have seen a little real data |
| The 24 "layout from docs" agents have the right config and MCP paths | Vendor documentation read in December 2026 | Fair. No real install was read |
| Their credential and session paths are right | The same pages, which often do not say. Each agent's note lists what was left to memory | Weak where the note says so |
| Roo Code and Zed paths are right | Memory. Their docs name the file and not its folder | Weak |
| No secret value reaches a report | Twelve planted secrets in the test home, checked against text, HTML and JSON output. 60 command lines and URLs with a value that must stay hidden, and a comparison with the scrubber of version 0.1.0 over 60,000 made-up command lines (`tests/test_mcp_secrets.py`) | Good for the shapes we planted. See limits 5 and 6 |
| The local page cannot be reached or scripted from outside | Tests for the token, the Host check, read-only methods and the content policy | Fair. No outside review yet |
| It works on macOS | Path logic only, with a faked keychain and application bundle | Weak. Version 0.1.0 was built and run on Linux |
| It works on Windows | Nothing | Untested |

## Pinned limits

| # | Limit | What you see | Pinned by |
| --- | --- | --- | --- |
| 1 | A revoked or rotated credential still reads as present | `present` | `test_a_dead_credential_still_reads_as_present` |
| 2 | An agent run from a folder that is not on PATH, with no config folder yet, is not found | It is in the "not found" list | `test_a_program_outside_path_is_missed` |
| 3 | Editors keep extension logins in their own secret storage, which muster does not open | `unknown` for Cline, Roo Code, Kilo Code, Copilot in VS Code | `test_editor_logins_are_unknown` |
| 4 | YAML in flow style (`{a: 1}`), with anchors or with multi-line strings is skipped, so an MCP server or key written that way is missed | Fewer MCP servers than the agent has | `test_flow_style_yaml_is_skipped` |
| 5 | A credential under an ordinary key name, in a shape muster does not know, is not reported by MU001 | No finding | `test_a_secret_under_a_dull_name_is_not_flagged` |
| 6 | A short secret passed as a bare argument to an MCP server command is shown as part of that command | The value is in the report | `test_a_short_bare_argument_is_shown` |
| 7 | A version that is not in package metadata, an install path or an extension folder name is not found | `unknown`, unless you pass `--run-version` | `test_a_bare_binary_has_no_version` |
| 8 | With `--home`, environment variables are left out, so a key or endpoint set only in the shell is not seen | `none found`, default provider | `test_another_home_knows_nothing_of_the_shell` |
| 9 | An agent pointed at a local proxy shows the proxy, not the provider behind it | `local (localhost)` | `test_a_local_proxy_hides_the_provider` |
| 10 | Project-level config is not read by muster for inventory-depth agents | Servers set in a repository's own config are missing | `test_project_config_is_not_read_for_inventory_agents` |

## Not pinned, and still true

- An agent that is not in the registry is invisible. `muster agents` lists what is looked for.
- Settings given on the command line (`--dangerously-skip-permissions`, `--yolo`), by a managed policy server, or stored in an application database are not seen.
- A variable set in a shell profile and not in the shell muster runs from is not seen.
- MU005 needs shrapnel, and only fires for the agents shrapnel reads.
- For agents blackbox cannot read, the History column is a count of session files. Nothing in them is analysed.
- The session count is a count of files. Sub-agent transcripts count as files, so it can exceed the number of sessions.
- Crush now keeps its settings in `crushrc`, a command file muster does not parse. Only the older `crush.json` is read.
- OpenClaw's config is JSON5. muster reads it when it is also valid JSON with comments, and reports it unread otherwise.
- Copilot CLI: the config keys muster uses to spot a sign-in come from memory, so a signed-in Copilot CLI may read as "none found".
- Antigravity has two MCP config paths in circulation. muster reads both, and has not confirmed which one current builds use.
- Path segments and bare arguments of 32 or more letters and digits are redacted as likely tokens. A long hash that is not a secret is redacted too.
- Where a credential belongs on a command line, the value is hidden whatever it looks like: after a flag with a secret-sounding name in any spelling (`--token`, `--api-key`, `---token`, `--auth.token`, `--token:` or `--api-key=` with the value in the next argument, a Windows-style `/token VALUE` or `/token:VALUE`, also `--key`, `--auth`, names with `auth` in them such as `--github-auth` or `GITHUB_AUTH` (not `--author` or `--authority`, whose value is shown), names that end in a key word such as `--signing-key`, `OPENAI_KEY` or `--sessionKey`, and names that end in `pw`, `cred`, `creds`, `license` or `license-key`), in `NAME=value` under such a name, in `--token:VALUE`, after `-u` when it reads `user:password` (a user with a backslash, `CORP\alice`, included; `1000:1000`, a user and a group by number, is shown), after `-p` for mysql, in the next argument when a command kept in one string ends with such a flag, and as a header value after `-H` or `--header`. A header keeps its name; its value is shown only for a few headers that never carry a credential (`Accept`, `Content-Type` and the like). So a harmless custom header reads `<redacted>` too, and so do `--tokenizer cl100k_base`, `--sort-key created_at`, `--license MIT` and the number after `--max-tokens`.
- A secret-sounding flag is read as a switch, and what comes after it is read as if the flag were not there, in three cases only. The next argument is a flag and nothing else: two dashes and words of letters, as in `--token --verbose --port 80`. The flag turns logging in off: `--no-auth`, `--disable-auth`, `--skip-auth`, `--without-auth`, and the same with `authentication`, `authorization` or `login`. Or it carries its own `=true`, `=false`, `=yes`, `=no`, `=on` or `=off`. Everything else keeps hiding the next argument: `--no-token VALUE`, `--no-token-cache VALUE`, `--token=abc VALUE`, and a next argument with one dash, a digit, a mark or an `=` in it (`-Q`, `--x9`, `--verbose=1`), because a credential can look like any of those. So a program that takes `--token --hunter` with `--hunter` as the token has it shown.
- The one thing shown in such a place is a pointer to a credential kept somewhere else, as the whole value, in a form that cannot be mistaken: `${NAME}`, `${NAME:-}`, `${env:NAME}`, `${input:id}`, `${file:path}`, `{env:NAME}`, `{file:path}`, `$env:NAME`, `{{ name }}`, `${{ secrets.NAME }}`, and `op://vault/item/field`. `$NAME`, `%NAME%` and `vault://...` are hidden, because a credential can look like any of them. Neither is reported.
- Being hidden and being reported are decided apart. A hidden value is reported as MU001 when it has a known token shape, follows `Bearer` or `Basic`, or is twelve or more characters with no space and is not a date, a number, a path or a URL with a scheme. So `--password hunter2` is hidden and not reported, as limit 5 says of short values in config keys. An AWS resource name (`arn:aws:...`) says where a secret is kept and is not reported, nor is a UUID under a name that ends in `id` (`--secret-id`); both stay hidden where a credential belongs, and any other value under `--secret-id` is reported as usual. After a common word such as `--key` or `--signing-key`, and after a flag that takes no value such as `--password-stdin`, only a known shape or a long value of letters and digits is reported. After `-u`, a password is reported only when it would be by the rule above and has a digit in it, because `node:node` and `alice:wonderland-group` are a user and a group.
- A command line kept in one string, or a script given to `sh -c`, is cut into words as a shell cuts it, quotes and backslashes included, and a word quoted in pieces the way `shlex.quote` writes it (`'a'"'"'b'`) is read as one word. A value built from pieces, encoded, or fed in through a here-document is not recognised. Nor is a URL with no slashes after its scheme (`https:user:password@host`), or a value after a one-letter flag whose letter says nothing about it, such as `redis-cli -a PASSWORD` or `-k VALUE`. Version 0.1.0 showed both; limit 6 covers the second.
- Inside one argument, `name: value` and `name=value` under a secret-sounding name (`bearer` included) lose the value: a JSON blob, a PowerShell hash table, a connection string. `name:value` with no space after the colon and no quotes is left alone, because an image and its tag, and a host and its port, are written the same way. What closes a JSON object or list after such a value stays, and so does a number under a name that counts tokens (`{"tokens": 5}`). In a JSON blob a value in quotes also goes under a key in quotes that is a common word: `"key"`, `"pw"`, `"pass"`, `"auth"`, `"creds"`, `"license"`, `"signingKey"`; so `{"key": "ctrl+k"}` reads `<redacted>` too. Under such a key a value without quotes is shown, and so is `key: value` in other text. The password in `user:password@tcp(host:3306)/db`, as Go's database drivers write an address, is hidden when `tcp(`, `udp(` or `unix(` follows the `@`; in `user:password@host/db` with no scheme and no brackets it is shown, unless a secret-sounding flag stands before it. A credential under a dull name inside such a string is shown, as limit 5 says of config keys.
- In a URL the login before the host and everything from `?` on are dropped, and a path segment that looks like a token, or a Telegram bot token, is hidden. The URL of a server reached over HTTP is read as an argument is, so `;api_key=...` in its path goes too. A password with a slash in it is found, unless an `@` stands before that slash: then the login ends there, as a URL parser reads it, and the rest is printed as a path. A password with a space or a quote in it is found when the URL is an argument of its own or stands in quotes. In a script where the URL stands unquoted, a space ends it, as it does for the shell, and the login is printed.
- An argument of more than 2,000 characters is shown as its length only; a URL that long keeps its scheme and host in front. A known token shape inside it is still reported. Up to 2,000 arguments of one entry are read. The command lines and server URLs of one agent are read in full up to half a million characters. Past that, an argument is only searched for known token shapes and is shown as its length, the first twelve of an entry included, and a URL is shown as its scheme, its host and its length; so a plain value after `--token` in a later entry is not shown and not reported.
- Reading command lines takes time in proportion to their length, and the budget above caps the slow part. On the machine this was measured on, a config file of the largest size muster reads (4 MB), made of the slowest shape found (1,900 entries, each with one argument of 2,000 characters that is a run of short URLs), took about two seconds, where version 0.1.0 took a quarter of a second; four megabytes in a single argument took less than a tenth of a second; fifty such files for one agent took about ten seconds, nearly all of it the search for known token shapes. A test holds the first of these under six seconds.
- Nothing the scrubber of version 0.1.0 hid is shown by this one, pointers in the forms above and what follows a switch as described above excepted, and nothing shrapnel 0.3.0 hid either, with the same exceptions and what follows `--author` and `--authority`: for the agents shrapnel reads, muster used to show shrapnel's target. The rules of both are kept in the code, word for word, and applied beside the new ones to every argument and URL, and the strictest answer is shown. Tests compare the new scrubber with the one of version 0.1.0 on 60,000 generated command lines, on every spelling of a secret flag above, and on plain words, numbers, marks and other alphabets after such a flag, and check the shapes shrapnel 0.3.0 hid.
- `--check-updates` compares against the newest published version. It does not know about release channels, and an agent installed by another route than npm or PyPI is compared against the wrong thing or not at all.
