# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Dual-UX formatter: ultra-compact human output, byte-capped minified JSON, and --quiet-ok."""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from typing import Any

from myapt.errors import ExitCode, redact_mapping, redact_secrets
from myapt.models import CommandEnvelope, GlobalOptions

QUIET_OK_MAX_BYTES = 512
_QUIET_PRESERVED_LIST_KEYS: frozenset[str] = frozenset(
    {"services_to_restart", "active_locks", "changed", "already_in_state"}
)
_COUNT_SYNC_KEYS: frozenset[str] = frozenset({"items", "sources", "ppas"})
_TRUNCATABLE_KEYS: tuple[str, ...] = (
    "items",
    "packages",
    "subcommands",
    "sources",
    "ppas",
    "checks",
    "active_locks",
    "services_to_restart",
    "errors_extra",
    "to_install",
    "to_upgrade",
    "to_remove",
    "kept_back",
    "guarded_removals",
    "conflicts",
    "missing",
    "protected_packages",
    "changed",
    "already_in_state",
)


def is_json_mode(
    cli_json: bool,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True when --json flag or MYAPT_JSON=1 is active."""
    if cli_json:
        return True
    active_env = os.environ if env is None else env
    raw = active_env.get("MYAPT_JSON", "").strip().lower()
    return raw in {"1", "true", "yes"}


def is_color_disabled(
    no_color_flag: bool,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True when --no-color or NO_COLOR environment variable is set."""
    if no_color_flag:
        return True
    active_env = os.environ if env is None else env
    return "NO_COLOR" in active_env


def _redact_tuple(items: tuple[str, ...]) -> list[str]:
    return [redact_secrets(item) for item in items]


def _attach_optional_fields(
    payload: dict[str, Any],
    envelope: CommandEnvelope,
    *,
    pretty: bool,
) -> None:
    errors = _redact_tuple(envelope.errors)
    hints = _redact_tuple(envelope.hints)
    if pretty or errors:
        payload["errors"] = errors
    if pretty or hints:
        payload["hints"] = hints


def envelope_to_dict(
    envelope: CommandEnvelope,
    *,
    pretty: bool = False,
) -> dict[str, Any]:
    """Convert envelope to canonical redacted JSON dictionary."""
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "command": envelope.command,
        "ok": envelope.ok,
        "exit_code": int(envelope.exit_code),
        "data": redact_mapping(dict(envelope.data)),
    }
    _attach_optional_fields(payload, envelope, pretty=pretty)
    return payload


def _dump_minified(payload: dict[str, Any]) -> str:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def _find_largest_list_key(data: dict[str, Any]) -> tuple[str | None, int]:
    candidates = [
        (len(val), key)
        for key in _TRUNCATABLE_KEYS
        if isinstance((val := data.get(key)), list) and len(val) > 0
    ]
    if not candidates:
        return None, 0
    best_len, best_key = max(candidates)
    return best_key, best_len


def _sync_truncated_count(data: dict[str, Any], key: str) -> None:
    if key in _COUNT_SYNC_KEYS and isinstance(data.get("count"), int):
        data["count"] = len(data[key])


def _trim_largest_list(data: dict[str, Any]) -> bool:
    best_key, best_len = _find_largest_list_key(data)
    if best_key is None:
        return False
    data[best_key] = list(data[best_key])[: best_len // 2]
    _sync_truncated_count(data, best_key)
    data["truncated"] = True
    return True


def _find_largest_str_key(data: dict[str, Any]) -> tuple[str | None, int]:
    candidates = [
        (len(val.encode("utf-8")), key)
        for key, val in data.items()
        if isinstance(val, str) and len(val.encode("utf-8")) > 64
    ]
    if not candidates:
        return None, 0
    best_len, best_key = max(candidates)
    return best_key, best_len


def _trim_largest_string(data: dict[str, Any]) -> bool:
    best_key, _best_bytes = _find_largest_str_key(data)
    if best_key is None:
        return False
    text = str(data[best_key])
    data[best_key] = text[: max(8, len(text) // 2)] + "..."
    data["truncated"] = True
    return True


def _trim_error_list(payload: dict[str, Any]) -> bool:
    errors = payload.get("errors")
    if not isinstance(errors, list) or not errors:
        return False
    if len(errors) > 1:
        payload["errors"] = errors[:-1]
        return True
    first = str(errors[0])
    if len(first.encode("utf-8")) > 24:
        payload["errors"] = [first[: max(3, len(first) // 2)] + "..."]
        return True
    return False


def _trim_payload_messages(payload: dict[str, Any]) -> bool:
    hints = payload.get("hints")
    if isinstance(hints, list) and hints:
        payload["hints"] = hints[:-1]
        return True
    return _trim_error_list(payload)


def _trim_once(payload: dict[str, Any]) -> bool:
    data = payload.get("data")
    if isinstance(data, dict) and (
        _trim_largest_list(data) or _trim_largest_string(data)
    ):
        return True
    return _trim_payload_messages(payload)


_MAX_TRIM_ITERATIONS = 64


def _enforce_max_bytes(payload: dict[str, Any], max_bytes: int) -> str:
    encoded = _dump_minified(payload)
    for _ in range(_MAX_TRIM_ITERATIONS):
        if len(encoded.encode("utf-8")) <= max_bytes:
            return encoded
        if _trim_once(payload):
            encoded = _dump_minified(payload)
            continue
        if payload.get("data") != {"truncated": True}:
            payload["data"] = {"truncated": True}
            encoded = _dump_minified(payload)
            continue
        return encoded
    return encoded


def _is_quiet_scalar(val: Any) -> bool:
    return isinstance(val, (bool, int, float, str)) or val is None or val == []


def _is_quiet_kept(key: str, val: Any) -> bool:
    if key in _QUIET_PRESERVED_LIST_KEYS and isinstance(val, list):
        return True
    return _is_quiet_scalar(val)


def _extract_quiet_scalars(data: dict[str, Any]) -> dict[str, Any]:
    return {
        k: list(v) if isinstance(v, list) else v
        for k, v in data.items()
        if _is_quiet_kept(k, v)
    }


def _fit_quiet_lists(
    command: str,
    data: dict[str, Any],
) -> CommandEnvelope | None:
    candidate = CommandEnvelope(command, True, ExitCode.OK, data)
    payload = envelope_to_dict(candidate, pretty=False)
    for _ in range(_MAX_TRIM_ITERATIONS):
        if len(_dump_minified(payload).encode("utf-8")) <= QUIET_OK_MAX_BYTES:
            return candidate
        if not _trim_largest_list(data):
            return None
        candidate = CommandEnvelope(command, True, ExitCode.OK, data)
        payload = envelope_to_dict(candidate, pretty=False)
    return None


def build_quiet_ok_envelope(envelope: CommandEnvelope) -> CommandEnvelope:
    """Compact a successful envelope to stay strictly <= 512 bytes when minified."""
    if not (envelope.ok and envelope.exit_code == ExitCode.OK):
        return envelope
    compact_data = _extract_quiet_scalars(envelope.data)
    fitted = _fit_quiet_lists(envelope.command, compact_data)
    if fitted is not None:
        return fitted
    return CommandEnvelope(
        command=envelope.command,
        ok=True,
        exit_code=ExitCode.OK,
        data={"ok": True, "truncated": True},
    )


def _dump_pretty(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _binary_fit_prefix(
    payload: dict[str, Any],
    key: str,
    dump_fn: Callable[[dict[str, Any]], str],
    limit: int,
) -> bool:
    data = payload["data"]
    orig = list(data[key])
    data["truncated"] = True
    lo, hi, best = 0, len(orig) - 1, 0
    for _ in range(len(orig).bit_length() + 1):
        if lo > hi:
            break
        mid = (lo + hi) // 2
        data[key] = orig[:mid]
        _sync_truncated_count(data, key)
        if len(dump_fn(payload).encode("utf-8")) <= limit:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    data[key] = orig[:best]
    _sync_truncated_count(data, key)
    return best < len(orig)


def _trim_pretty_once(payload: dict[str, Any], limit: int) -> bool:
    data = payload.get("data")
    if isinstance(data, dict):
        best_key, _ = _find_largest_list_key(data)
        if best_key is not None and _binary_fit_prefix(
            payload, best_key, _dump_pretty, limit
        ):
            return True
        if _trim_largest_string(data):
            return True
    return _trim_payload_messages(payload)


def _clone_payload(payload: dict[str, Any]) -> dict[str, Any]:
    cloned = dict(payload)
    if isinstance(cloned.get("data"), dict):
        cloned["data"] = dict(cloned["data"])
    if isinstance(cloned.get("errors"), list):
        cloned["errors"] = list(cloned["errors"])
    if isinstance(cloned.get("hints"), list):
        cloned["hints"] = list(cloned["hints"])
    return cloned


def _format_pretty_if_allowed(
    payload: dict[str, Any],
    *,
    limit: int,
) -> str | None:
    candidate = _clone_payload(payload)
    pretty_text = _dump_pretty(candidate)
    for _ in range(_MAX_TRIM_ITERATIONS):
        if len(pretty_text.encode("utf-8")) <= limit:
            return pretty_text
        if not _trim_pretty_once(candidate, limit):
            break
        pretty_text = _dump_pretty(candidate)
    return pretty_text if len(pretty_text.encode("utf-8")) <= limit else None


def _serialize_payload(
    payload: dict[str, Any],
    *,
    pretty: bool,
    limit: int,
) -> str:
    if pretty:
        formatted = _format_pretty_if_allowed(payload, limit=limit)
        if formatted is not None:
            return formatted
    return _enforce_max_bytes(payload, limit)


def serialize_json(envelope: CommandEnvelope, options: GlobalOptions) -> str:
    """Serialize envelope as minified (or pretty) JSON honoring --quiet-ok and --max-bytes."""
    use_quiet = options.quiet_ok and envelope.ok
    effective = build_quiet_ok_envelope(envelope) if use_quiet else envelope
    payload = envelope_to_dict(effective, pretty=options.pretty)
    limit = (
        min(QUIET_OK_MAX_BYTES, options.max_bytes) if use_quiet else options.max_bytes
    )
    return _serialize_payload(payload, pretty=options.pretty, limit=limit)


def _format_human_dict(val: dict[Any, Any]) -> str:
    pairs = list(val.items())[:4]
    return ", ".join(f"{k}={v}" for k, v in pairs)


def _format_human_scalar(val: Any) -> str:
    if isinstance(val, bool):
        return "yes" if val else "no"
    if isinstance(val, list):
        return f"{len(val)} item(s)"
    if isinstance(val, dict):
        return _format_human_dict(val)
    return str(val)


def _render_human_failure(envelope: CommandEnvelope) -> str:
    lines = [f"[FAIL] myapt {envelope.command} (exit {int(envelope.exit_code)})"]
    for err in envelope.errors[:4]:
        lines.append(f"  error: {redact_secrets(err)}")
    for hint in envelope.hints[:2]:
        lines.append(f"  hint: {redact_secrets(hint)}")
    return "\n".join(lines)


def render_human(envelope: CommandEnvelope, *, no_color: bool = False) -> str:
    """Render ultra-compact human-readable output (3-6 lines, 0 ANSI by default)."""
    _ = is_color_disabled(no_color)
    if not envelope.ok:
        return _render_human_failure(envelope)
    redacted = redact_mapping(envelope.data)
    lines = [f"[OK] myapt {envelope.command}"]
    for key, val in list(redacted.items())[:5]:
        lines.append(f"  {key}: {_format_human_scalar(val)}")
    return "\n".join(lines)


def format_output(envelope: CommandEnvelope, options: GlobalOptions) -> str:
    """Format command envelope according to Dual-UX options."""
    if options.json_output or (options.quiet_ok and envelope.ok):
        return serialize_json(envelope, options)
    return render_human(envelope, no_color=options.no_color)
