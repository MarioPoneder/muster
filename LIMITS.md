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
| No secret value reaches a report | Twelve planted secrets in the test home, checked against text, HTML and JSON output | Good for the shapes we planted. See limits 5 and 6 |
| The local page cannot be reached or scripted from outside | Tests for the token, the Host check, read-only methods and the content policy | Fair. No outside review yet |
| It works on macOS | Path logic only, with a faked keychain and application bundle | Weak. Version 0.1.0 was built and run on Linux |
| It works on Windows | The test suite runs on Windows in CI. Claude Code, Codex, Cursor, VS Code with Copilot and opencode were read on one real Windows 11 machine: found, version, credential, MCP servers, session count | Fair for those five. For the rest, see "On Windows" below |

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

## On Windows

- MU002 never fires. muster reads POSIX file modes, and Windows keeps access lists, which it does not read. A credential file another account on the machine can read is not reported.
- Agents are looked for where they keep their files on Linux and macOS: under the home folder, `~/.config` and `~/.local/share`. `%APPDATA%` is read for the editors and Claude Desktop. An agent that follows Windows conventions for its own config folder (`%APPDATA%` or `%LOCALAPPDATA%`) and is not one of the five above may be missed or read only in part.
- Applications are found by their config folder or a program on PATH. Installed application folders, the Start menu and the Microsoft Store are not searched.
- Claude Code's version comes from its `versions` folder. The program on PATH is a copy of one entry, and muster names the entry of the same size. When no single entry matches, it names the newest and says so.

## Not pinned, and still true

- A package.json counts as a program's own only when it is the npm package the registry names, is named after the program, or lists the command in its `bin` table. An Electron application whose package.json has another name shows no version.
- A version read from an editor extension's folder is the extension's own. `--check-updates` does not compare it with the npm or PyPI package, whose numbers mean something else.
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
- `--check-updates` compares against the newest published version. It does not know about release channels, and an agent installed by another route than npm or PyPI is compared against the wrong thing or not at all.
