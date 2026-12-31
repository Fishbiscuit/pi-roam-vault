"""Read the upstream activity journal and project safe, bounded owner telemetry."""
import json
import os
import re
import stat
from collections import deque
from contextlib import closing
from itertools import islice


LOG_NAME = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}\.jsonl")
HEAD_BYTES = 8 * 1024
TAIL_BYTES = 96 * 1024
MAX_LOGS = 30
MAX_CHECKED_FILES = 120
MAX_DIRECTORY_ENTRIES = 4096
DETAILS_PER_KIND = 12
PROVIDERS = {
    "anthropic": "Anthropic", "openai": "OpenAI", "gemini": "Gemini",
    "openrouter": "OpenRouter", "ollama": "Ollama", "github": "GitHub",
}
METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
STATIC_SEGMENTS = frozenset(PROVIDERS) | {
    "v1", "v1beta", "messages", "count_tokens", "chat", "completions", "responses",
    "models", "repos", "issues", "pulls", "comments", "contents", "commits",
    "branches", "tags", "languages", "git", "trees", "blobs", "allowed", "denied",
}
DENIALS = {
    "route_not_allowed": "Route not allowed",
    "unauthorized": "Capability rejected",
    "unknown_provider": "Unknown provider",
    "proxy_busy": "Proxy capacity reached",
    "too_many_connections": "Too many connections",
    "body_too_large": "Request body too large",
    "incomplete_body": "Incomplete request body",
    "invalid_chunk": "Invalid message framing",
    "invalid_trailers": "Invalid message framing",
    "invalid_transfer_encoding": "Invalid message framing",
    "invalid_content_length": "Invalid content length",
}
TOOLS = {
    "bash": "Bash", "shell": "Shell", "exec_command": "Run command", "terminal": "Terminal",
    "read": "Read", "read_file": "Read file", "ls": "List", "list_directory": "List directory",
    "glob": "Glob", "find": "Find", "grep": "Grep", "search": "Search", "edit": "Edit",
    "write": "Write", "write_file": "Write file", "apply_patch": "Apply patch", "patch": "Patch",
    "web_fetch": "Fetch", "webfetch": "Fetch", "web_search": "Web search",
}
TOOL_TYPES = {"command": "Command", "read": "Read", "edit": "Edit", "web": "Web", "other": "Tool"}
FILE_CHANGES = {
    "added": "File added", "changed": "File changed", "touched": "File touched", "deleted": "File deleted",
}
LOG_LIMIT_KINDS = {
    "blocked": "blocked requests", "tool": "tool requests", "result": "tool results",
    "model": "model requests", "api": "service requests", "file": "file changes",
}


def label(mapping, value, default=None):
    return mapping.get(value, default) if isinstance(value, str) else default


def bounded_int(value, low, high, default=None):
    return value if type(value) is int and low <= value <= high else default


def timestamp(row):
    return bounded_int(row.get("t"), 1, 8_640_000_000_000_000)


def decode_record(line):
    try:
        row = json.loads(line)
    except (ValueError, UnicodeError, RecursionError):
        return None
    return row if isinstance(row, dict) else None


def route_shape(row):
    """Render method and known route components only. All other segments are private."""
    method = row.get("method")
    path = row.get("path")
    pieces = [method] if isinstance(method, str) and method in METHODS else []
    if isinstance(path, str) and path.startswith("/") and not path.startswith("//"):
        path = re.split(r"[?#]", path, maxsplit=1)[0]
        if len(path) > 512 or any(ord(char) < 32 or ord(char) == 127 or char in "\\;" for char in path):
            return " ".join(pieces)
        components = path[1:].split("/", 8)
        prefix = 1 if components[0] in PROVIDERS else 0
        namespace = components[prefix:prefix + 2]
        repository = namespace[:1] == ["repos"]
        model = namespace == ["v1beta", "models"]
        route = []
        for index, component in enumerate(components):
            if repository and index in (prefix + 1, prefix + 2):
                route.append("*")
            elif repository and index > prefix + 3:
                route.append("*")
            elif model and index == prefix + 2:
                suffix = component.rpartition(":")[2]
                route.append("*:" + suffix if suffix in ("generateContent", "streamGenerateContent") else "*")
            elif component in STATIC_SEGMENTS:
                route.append(component)
            elif component:
                route.append("*")
        pieces.append("/" + "/".join(route))
    return " ".join(pieces)


def detail_for(row, tool_names):
    when = timestamp(row)
    if when is None:
        return None
    kind = row.get("k")
    detail = ""
    if kind == "blocked":
        reason = row.get("reason")
        title = label(DENIALS, reason, "Request blocked")
        if isinstance(reason, str) and reason.startswith("provider_not_configured:"):
            title = "Provider not configured"
        detail = route_shape(row)
    elif kind in ("model", "api", "proxy"):
        event_type = {"model": "Model response", "api": "Service response", "proxy": "Proxy ready"}
        title = event_type[kind]
        values = []
        provider = row.get("provider" if kind == "model" else "service")
        if kind == "proxy" and isinstance(row.get("providers"), list):
            values = list(dict.fromkeys(name for raw in row["providers"][:32] if (name := label(PROVIDERS, raw))))
        elif kind != "proxy":
            values.append(label(PROVIDERS, provider, "Provider" if kind == "model" else "Configured service"))
            route = route_shape(row)
            if route:
                values.append(route)
        status = bounded_int(row.get("status"), 100, 599)
        elapsed = bounded_int(row.get("ms"), 0, 86_400_000)
        if status is not None:
            values.append(f"HTTP {status}")
        if elapsed is not None:
            values.append(f"{elapsed} ms")
        if kind == "model":
            for key, name in (("in", "input"), ("out", "output"), ("cached", "cached input")):
                total = bounded_int(row.get(key), 0, 10**12)
                if total is not None:
                    values.append(f"{total:,} {name} tokens")
            if row.get("unread") is True:
                values.append("Response details unavailable")
        detail = " · ".join(values)
        kind = "proxy"
    elif kind in ("tool", "result"):
        number = bounded_int(row.get("n"), 1, 1_000_000)
        if kind == "tool":
            title = label(TOOLS, row.get("name"), label(TOOL_TYPES, row.get("type"), "Tool"))
            if number is not None:
                # The tail is limited. Keep only safe labels for the recent result pairs.
                tool_names[number] = title
            detail = "Tool requested"
        else:
            title = tool_names.get(number, "Tool")
            ok = row.get("ok")
            detail = "Tool reported success" if ok is True else "Tool reported failure" if ok is False else "Tool result observed"
        kind = "tool"
    elif kind == "file":
        title = label(FILE_CHANGES, row.get("change"), "File change recorded")
    elif kind == "git":
        title = "Git control files changed"
        count = bounded_int(row.get("total"), 1, 10**9)
        if count is not None:
            detail = f"{count:,} affected paths"
        kind = "file"
    elif kind == "limit":
        title = "Activity limit reached"
        detail = label(LOG_LIMIT_KINDS, row.get("what"), "events")
        missing = bounded_int(row.get("missing"), 1, 10**9)
        if missing is not None:
            detail = f"{missing:,} {detail} omitted"
    else:
        return None
    return {"time": when, "kind": kind, "title": title, "detail": detail}


def read_summary(log_dir_fd, filename, vm):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    handle = os.open(filename, flags, dir_fd=log_dir_fd)
    with os.fdopen(handle, "rb") as log:
        entry = os.fstat(log.fileno())
        if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1 or entry.st_uid != os.getuid():
            return None
        first = log.readline(HEAD_BYTES)
        if not first.endswith(b"\n"):
            return None
        start = decode_record(first)
        if start is None or start.get("k") != "start" or start.get("vm") != vm:
            return None
        when = timestamp(start)
        if when is None:
            return None

        tail_start = max(len(first), entry.st_size - TAIL_BYTES)
        log.seek(tail_start)
        tail = log.read(TAIL_BYTES)
        if tail_start != len(first):
            # Seek can land mid-record. Discard that fragment and report truncated coverage.
            _, _, tail = tail.partition(b"\n")
        partial = tail_start != len(first)
        end = None
        denials = 0
        detail_group = {}
        tool_names = {}
        for line in tail.splitlines(keepends=True):
            if not line.endswith(b"\n"):
                # Another process may still be writing the most recent record.
                break
            row = decode_record(line)
            if row is None:
                continue
            if row.get("k") == "end":
                ended_at = timestamp(row)
                code = bounded_int(row.get("status"), -255, 255)
                if ended_at is not None and code is not None:
                    end = (ended_at, code)
                continue
            item = detail_for(row, tool_names)
            if item is not None:
                if item["kind"] == "blocked":
                    denials += 1
                detail_group.setdefault(item["kind"], deque(maxlen=DETAILS_PER_KIND)).append(item)

        details = sorted((event for group in detail_group.values() for event in group),
                         key=lambda event: event["time"], reverse=True)
        return {
            # Keep the fields the existing summary consumers use.
            "time": when, "where": "pull" if start.get("where") == "pull" else "VM",
            "proxy": start.get("proxy") is True, "status": end[1] if end else -1,
            "blocked": denials, "state": "ended" if end else "open",
            "endedAt": end[0] if end else None, "partial": partial, "details": details,
        }


def read_activity(directory, vm):
    """Return recent logs of this exact named guest. Reconsider the newest append each time."""
    try:
        log_dir_fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return []
    try:
        info = os.fstat(log_dir_fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            return []
        with closing(os.scandir(log_dir_fd)) as entries:
            filenames = sorted(
                (entry.name for entry in islice(entries, MAX_DIRECTORY_ENTRIES) if LOG_NAME.fullmatch(entry.name)),
                reverse=True,
            )
        activity = []
        for filename in filenames[:MAX_CHECKED_FILES]:
            try:
                summary = read_summary(log_dir_fd, filename, vm)
            except OSError:
                continue
            if summary is not None:
                activity.append(summary)
            if len(activity) >= MAX_LOGS:
                break
        return sorted(activity, key=lambda event: event["time"], reverse=True)
    except OSError:
        return []
    finally:
        os.close(log_dir_fd)
