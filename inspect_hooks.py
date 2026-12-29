"""Static, offline inspection of a deliberately selected Claude Code settings file."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from urllib.parse import urlsplit

MAX_BYTES = 1024 * 1024
KINDS = {"command", "http", "mcp_tool", "prompt", "agent"}
EVENTS = set("""Setup SessionStart UserPromptSubmit UserPromptExpansion PreToolUse PermissionRequest
PostToolUse PostToolUseFailure PostToolBatch SubagentStart SubagentStop TaskCreated TaskCompleted
Stop StopFailure Interrupt TeammateIdle PreCompact PostCompact SessionEnd Elicitation ElicitationResult
PermissionDenied WorktreeCreate WorktreeRemove Notification ConfigChange InstructionsLoaded CwdChanged
FileChanged DirectoryAdded PreSkillShellCommand PreModelSwitch PostModelSwitch MessageDisplay""".split())


def duplicate_keys(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate key")
        result[k] = v
    return result


def invalid_constant(_):
    raise ValueError("nonstandard JSON number")


def load_json(path):
    st = Path(path).lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
        raise ValueError("input must be a regular file within size limit")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("input must be a regular file")
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("input exceeds size limit")
    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=duplicate_keys,
                      parse_constant=invalid_constant)


def present_string(value):
    return isinstance(value, str) and bool(value.strip())


def list_strings(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def fingerprint(event, matcher, handler):
    # Bind exact raw handler, event and matcher. Review is local, not an execution permission.
    raw = json.dumps([event, matcher, handler], sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def inspect(config, reviewed=(), *, handler_types=None):
    reviewed = set(reviewed)
    findings, handlers = [], []
    def add(level, code, location):
        findings.append({"severity": level, "code": code, "location": location})
    def bad(code, loc):
        add("error", code, loc)
    def caution(code, loc):
        add("review", code, loc)
    if not isinstance(config, dict):
        bad("settings_not_object", "$")
        return {"handlers": handlers, "findings": findings}
    hooks = config.get("hooks", {})
    if not isinstance(hooks, dict):
        bad("hooks_not_object", "hooks")
        return {"handlers": handlers, "findings": findings}
    for event_index, (event, groups) in enumerate(hooks.items()):
        event_label = event if event in EVENTS else f"event[{event_index}]"
        event_loc = f"hooks.{event_label}"
        if event not in EVENTS:
            caution("unknown_event", event_loc)
        if not isinstance(groups, list):
            bad("matcher_groups_not_array", event_loc)
            continue
        for i, group in enumerate(groups):
            loc = f"{event_loc}[{i}]"
            if not isinstance(group, dict):
                bad("matcher_group_not_object", loc)
                continue
            matcher = group.get("matcher")
            if matcher is not None and not isinstance(matcher, str):
                bad("invalid_matcher_type", loc + ".matcher")
            children = group.get("hooks")
            if not isinstance(children, list):
                bad("handlers_not_array", loc + ".hooks")
                continue
            for j, handler in enumerate(children):
                pos = f"{loc}.hooks[{j}]"
                start = len(findings)
                if not isinstance(handler, dict):
                    bad("handler_not_object", pos)
                    continue
                kind = handler.get("type")
                if not isinstance(kind, str) or kind not in KINDS:
                    bad("unsupported_hook_type", pos)
                    continue
                # Keep display-filter metadata even for handlers that cannot be fingerprinted.
                if handler_types is not None:
                    handler_types[pos] = kind
                try:
                    key = fingerprint(event, matcher, handler)
                except (TypeError, ValueError, RecursionError):
                    bad("invalid_handler_json", pos)
                    continue
                if "timeout" in handler:
                    timeout = handler["timeout"]
                    if type(timeout) not in (int, float) or timeout <= 0 or (
                        isinstance(timeout, float) and not math.isfinite(timeout)
                    ):
                        bad("invalid_timeout", pos)
                for name in ("if", "statusMessage"):
                    if name in handler and not isinstance(handler[name], str):
                        bad("invalid_" + name, pos)
                if "once" in handler and not isinstance(handler["once"], bool):
                    bad("invalid_once", pos)
                if kind == "command":
                    command = handler.get("command")
                    if not present_string(command):
                        bad("missing_command", pos)
                    if "args" in handler and not list_strings(handler["args"]):
                        bad("invalid_args", pos)
                    if present_string(command):
                        values = handler.get("args")
                        args = values if list_strings(values) else []
                        combined = " ".join([command, *args])
                        if re.search(r"(?:\bcurl\b|\bwget\b|\bInvoke-WebRequest\b)", combined, re.I):
                            caution("network_download_pattern", pos)
                        if "args" not in handler and re.search(r"\$\(|`|&&|\|\||[;|<>]|\n", command):
                            caution("shell_composition_pattern", pos)
                        if re.search(r"\b(?:sudo|chmod|chown|rm|Remove-Item|del)\b", combined, re.I):
                            caution("privileged_or_mutating_pattern", pos)
                        if re.search(r"\b(?:eval|exec|bash|sh|powershell|pwsh)\b", combined, re.I):
                            caution("shell_or_evaluation_pattern", pos)
                elif kind == "http":
                    url = handler.get("url")
                    try:
                        parsed = urlsplit(url) if present_string(url) else None
                        if parsed is None or parsed.scheme not in {"http", "https"} or not parsed.hostname:
                            bad("invalid_http_url", pos)
                        elif parsed.scheme != "https":
                            caution("unencrypted_http", pos)
                    except ValueError:
                        bad("invalid_http_url", pos)
                    if "headers" in handler and (not isinstance(handler["headers"], dict) or
                        not all(isinstance(v, str) for v in handler["headers"].values())):
                        bad("invalid_headers", pos)
                    if "allowedEnvVars" in handler and not list_strings(handler["allowedEnvVars"]):
                        bad("invalid_allowed_env_vars", pos)
                    caution("event_data_sent_to_http_endpoint", pos)
                elif kind == "mcp_tool":
                    for name in ("server", "tool"):
                        if not present_string(handler.get(name)):
                            bad("missing_" + name, pos)
                    if "input" in handler and not isinstance(handler["input"], dict):
                        bad("invalid_tool_input", pos)
                else:
                    if not present_string(handler.get("prompt")):
                        bad("missing_prompt", pos)
                if key not in reviewed:
                    caution("unreviewed_handler", pos)
                handlers.append({"location": pos, "type": kind, "fingerprint": key,
                                 "reviewed": key in reviewed,
                                 "finding_count": len(findings) - start})
    return {"handlers": handlers, "findings": findings}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("settings", help="explicit JSON settings file")
    parser.add_argument("--reviewed", help="optional JSON array of SHA-256 fingerprints")
    parser.add_argument("--type", choices=sorted(KINDS), help="display findings for this hook type")
    parser.add_argument("--severity", choices=["error", "review"], help="display findings at this severity")
    parser.add_argument("--json", action="store_true", help="machine-readable, redacted report")
    args = parser.parse_args(argv)
    try:
        config = load_json(args.settings)
        reviewed = load_json(args.reviewed) if args.reviewed else []
        if not list_strings(reviewed) or not all(re.fullmatch("[a-f0-9]{64}", s) for s in reviewed):
            raise ValueError("invalid reviewed fingerprints")
        handler_types = {}
        report = inspect(config, reviewed, handler_types=handler_types)
    except (OSError, ValueError, UnicodeError, RecursionError):
        print("inspection: unreadable, oversized, duplicate-key or invalid JSON input", file=sys.stderr)
        return 2
    # Selection applies only to the rendered report, never to validation.
    all_findings = report["findings"]
    if args.type or args.severity:
        locations = {location for location, kind in handler_types.items()
                     if kind == args.type}
        displayed = [item for item in all_findings
                     if (not args.type or item["location"] in locations)
                     and (not args.severity or item["severity"] == args.severity)]
        report = {**report, "findings": displayed, "total_findings": len(all_findings)}
    if args.json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        finding_summary = str(len(report["findings"]))
        if args.type or args.severity:
            finding_summary += f" of {len(all_findings)}"
        print(f"Handlers: {len(report['handlers'])} | Findings: {finding_summary}")
        for issue in report["findings"]:
            print(f"{issue['severity']}: {issue['code']} at {issue['location']}")
        for handler in report["handlers"]:
            print(f"{handler['type']} {handler['location']} {handler['fingerprint']}")
    if any(item["severity"] == "error" for item in all_findings):
        return 2
    return int(bool(all_findings))


if __name__ == "__main__":
    sys.exit(main())
