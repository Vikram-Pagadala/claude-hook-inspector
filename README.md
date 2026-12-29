# Claude Hook Inspector

**Review Claude Code hook configuration before enabling automation.**

An independent, offline utility for inspecting explicitly selected JSON settings files. Discover command, HTTP, MCP tool, prompt and agent hooks; find malformed fields, review unrecognized handlers and see conservative command-risk indicators without executing commands or contacting services.

This tool is community-maintained and is not affiliated with or endorsed by Anthropic.

## Quickstart

Python 3.10+. Clone this project and run:

```bash
python inspect_hooks.py examples/settings.json
```

The included fixture intentionally suggests three review findings (exit 1):

```text
Handlers: 2 | Findings: 3
review: unreviewed_handler at hooks.PostToolUse[0].hooks[0]
review: event_data_sent_to_http_endpoint at hooks.PreToolUse[0].hooks[0]
review: unreviewed_handler at hooks.PreToolUse[0].hooks[0]
```

The CLI also lists handler fingerprints. The fixture has a harmless hypothetical format check and an example-only HTTP endpoint; nothing is run or sent.

Inspect a selected project file, rather than letting an inspector scan your home directory:

```bash
python inspect_hooks.py /path/to/project/.claude/settings.json --json
```

To focus on particular findings, optionally combine `--type` (command, http,
mcp_tool, prompt, agent) and `--severity` (error, review):

```bash
python inspect_hooks.py examples/settings.json --type http --severity review --json
```

Filters affect displayed findings only. A type filter selects findings attached
to recognized handlers of that type; global structural findings or unsupported
types are not selected. The handler inventory and its counts remain complete.
Filtered text reports show the displayed and total finding counts; filtered JSON
includes `total_findings`. Exit status always reflects the whole file, even
when the selected findings are empty.

## Review workflow

1. Inspect the actual local file manually, including any referenced executable/script, arguments, permissions, matcher, environment and remote destination.
2. If you have reviewed a specific proposed handler, copy its fingerprint into a private local JSON array. A file containing `[]` is a valid empty baseline.
3. Pass that file using `--reviewed /path/to/reviewed.json`. It suppresses only the unreviewed-handler finding for an exact matched configuration; risk or malformed-input findings remain. Changing the event, matcher or any handler field changes the fingerprint.

Review fingerprints are SHA-256 identifiers for canonical JSON, **not signatures or execution permissions**. They do not account for changes to external scripts, executable paths, settings merged from elsewhere, environment variables, or runtime behavior. Keep your review baseline and reports local when they concern private settings.

## What the inspector recognizes

| Check | What it reports |
| --- | --- |
| Structure | Invalid settings, hooks, matcher-group and handler shapes; missing required type-specific values |
| Command | Unreviewed command, selected shell-composition and privileged/mutating/download/evaluation patterns |
| HTTP | Missing/invalid URL, cleartext HTTP, malformed headers or allowed-env list, event-data transfer |
| Other hook types | Basic MCP server/tool/input or prompt checks; unreviewed handler fingerprint |
| Common | Matcher type, timeout, selected common fields, unknown event or unsupported handler type |

The [official Claude Code hooks reference](https://code.claude.com/docs/en/hooks) documents handler types and their supported settings. This implementation checks a subset of the settings structure for local review; it is not an official schema, full shell parser, event compatibility matrix, or security guarantee. A flagged pattern could be benign and a malicious command could evade every pattern. The utility never executes a handler, evaluates a matcher, interpolates variables, contacts a server, or reads referenced scripts.

Input is strict UTF-8 JSON up to 1 MiB; duplicate keys, non-finite JSON constants, final symlinks and nonregular inputs are rejected. Use stable authorized inputs. Reports show only handler locations, type, fingerprint and generic findings (not raw commands, prompts, URLs, HTTP header content or environment values). No automatic discovery or merged settings inspection is performed.

| Exit code | Meaning |
| --- | --- |
| 0 | No structural errors or review findings |
| 1 | Review findings present |
| 2 | Invalid input or structural error |

## Tests and contribution

```bash
python -m unittest discover -s tests -v
```

See [CONTRIBUTING](CONTRIBUTING.md), [ROADMAP](ROADMAP.md) and [SECURITY](SECURITY.md). We welcome synthetic examples, clearer reporting and test coverage. Please never share real private hooks or credentials with an issue.

MIT licensed.
