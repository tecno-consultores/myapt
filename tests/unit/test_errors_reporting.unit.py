# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for errors, secret redaction, and Dual-UX reporting (REQ-003, REQ-022)."""

from __future__ import annotations

import json

import pytest

from myapt.errors import ExitCode, MyAptError, redact_mapping, redact_secrets
from myapt.models import CommandEnvelope, GlobalOptions
from myapt.reporting import (
    QUIET_OK_MAX_BYTES,
    build_quiet_ok_envelope,
    envelope_to_dict,
    format_output,
    is_color_disabled,
    is_json_mode,
    render_human,
    serialize_json,
)


def test_req022_redact_secrets_urls_and_headers() -> None:
    """REQ-022: Proxy URL credentials and Authorization headers are redacted."""
    raw = (
        "Using http://proxyuser:fake-secret-val@10.0.0.5:3142 and "
        "socks5h://u:p@ssword@10.0.0.6:1080 and "
        "https://api.example.com/v1?token=dummy-tok-999&ok=1 and "
        "https://example.com/user@domain and "
        "Proxy-Authorization: Basic ZmFrZTp0b2tlbg==\n"
        "Cookie: sid=dummy-cookie-123\n"
        "Authorization: Bearer fake-bearer-token-123456"
    )
    cleaned = redact_secrets(raw)
    assert "proxyuser" not in cleaned
    assert "fake-secret-val" not in cleaned
    assert "p@ssword" not in cleaned
    assert "dummy-tok-999" not in cleaned
    assert "dummy-cookie-123" not in cleaned
    assert "ZmFrZTp0b2tlbg==" not in cleaned
    assert "fake-bearer-token-123456" not in cleaned
    assert "http://***:***@10.0.0.5:3142" in cleaned
    assert "socks5h://***:***@10.0.0.6:1080" in cleaned
    assert "https://example.com/user@domain" in cleaned
    assert "Proxy-Authorization: [REDACTED]" in cleaned
    assert "Cookie: [REDACTED]" in cleaned
    assert "Authorization: [REDACTED]" in cleaned


def test_req022_redact_mapping_and_error() -> None:
    """REQ-022: Nested dicts, lists, tuples, and MyAptError redact credentials."""
    nested = {
        "proxy": "https://svc:dummy-pass-99999@proxy.example.com:8080",
        "items": ["http://u:dummy-pw-12345678@10.1.1.2:3142", 42],
        "pair": ("Authorization: Bearer dummy-tok-99999999", True),
    }
    redacted = redact_mapping(nested)
    assert redacted["proxy"] == "https://***:***@proxy.example.com:8080"
    assert redacted["items"] == ["http://***:***@10.1.1.2:3142", 42]
    assert redacted["pair"] == ("Authorization: [REDACTED]", True)

    err = MyAptError(
        ExitCode.NETWORK_INTEGRITY_ERROR,
        "Failed via http://alice:dummy-secret-pass@10.0.0.9:3142",
        hints=("Check http://alice:dummy-secret-pass@10.0.0.9:3142",),
        data={"url": "http://alice:dummy-secret-pass@10.0.0.9:3142"},
    )
    assert "dummy-secret-pass" not in err.message
    assert "dummy-secret-pass" not in err.hints[0]
    assert "dummy-secret-pass" not in err.data["url"]


def test_req003_json_and_color_env_detection() -> None:
    """REQ-003 / REQ-001: MYAPT_JSON=1 and NO_COLOR flags are honored."""
    assert QUIET_OK_MAX_BYTES == 512
    assert is_json_mode(True, {}) is True
    assert is_json_mode(False, {"MYAPT_JSON": "1"}) is True
    assert is_json_mode(False, {"MYAPT_JSON": "true"}) is True
    assert is_json_mode(False, {"MYAPT_JSON": "  YES  "}) is True
    assert is_json_mode(False, {"MYAPT_JSON": "0"}) is False
    assert is_color_disabled(True, {}) is True
    assert is_color_disabled(False, {"NO_COLOR": ""}) is True
    assert is_color_disabled(False, {}) is False


def test_req003_minified_vs_pretty_savings_and_empty_omission() -> None:
    """REQ-003: Minified JSON omits empty errors/hints and is >=25% smaller than --pretty."""
    env = CommandEnvelope(
        command="context",
        ok=True,
        exit_code=ExitCode.OK,
        data={
            "distro": "ubuntu",
            "codename": "noble",
            "arch": "amd64",
            "dpkg_healthy": True,
            "active_locks": [],
            "disk_free_mb": {"root": 10000, "apt_cache": 10000},
        },
    )
    minified = serialize_json(env, GlobalOptions(json_output=True, pretty=False))
    pretty = serialize_json(env, GlobalOptions(json_output=True, pretty=True))
    parsed_min = json.loads(minified)
    parsed_pretty = json.loads(pretty)
    assert "errors" not in parsed_min
    assert "hints" not in parsed_min
    assert parsed_pretty["errors"] == []
    assert parsed_pretty["hints"] == []
    assert len(minified) <= len(pretty) * 0.75


def test_req003_quiet_ok_under_512_bytes_and_failure_preserved() -> None:
    """REQ-003: --quiet-ok emits <=512B on exit 0 and keeps diagnostics on error."""
    big_ok = CommandEnvelope(
        command="install",
        ok=True,
        exit_code=ExitCode.OK,
        data={
            "installed": 14,
            "upgraded": 0,
            "removed": 0,
            "download_bytes": 6842110,
            "services_to_restart": [],
            "packages": [f"pkg-{i}" for i in range(100)],
        },
    )
    out = serialize_json(big_ok, GlobalOptions(json_output=True, quiet_ok=True))
    assert len(out.encode("utf-8")) <= QUIET_OK_MAX_BYTES
    parsed = json.loads(out)
    assert parsed["data"]["installed"] == 14
    assert "packages" not in parsed["data"]

    huge_scalar_ok = CommandEnvelope(
        command="install",
        ok=True,
        exit_code=ExitCode.OK,
        data={"huge": "x" * 700},
    )
    compact = build_quiet_ok_envelope(huge_scalar_ok)
    assert compact.data == {"ok": True, "truncated": True}

    failure = CommandEnvelope(
        command="install",
        ok=False,
        exit_code=ExitCode.GENERIC_ERROR,
        data={"stage": "dpkg"},
        errors=("dpkg: error processing package nginx",),
        hints=("Run myapt fix --json",),
    )
    assert build_quiet_ok_envelope(failure) == failure
    fail_json = json.loads(
        serialize_json(failure, GlobalOptions(json_output=True, quiet_ok=True))
    )
    assert fail_json["errors"] == ["dpkg: error processing package nginx"]


def test_req003_max_bytes_truncation_lists_strings_and_fallback() -> None:
    """REQ-003: --max-bytes caps JSON payload via list trim, string trim, and fallback."""
    env_list = CommandEnvelope(
        command="search",
        ok=True,
        exit_code=ExitCode.OK,
        data={"items": [{"name": f"pkg-{i}", "summary": "desc"} for i in range(60)]},
    )
    out_list = serialize_json(env_list, GlobalOptions(json_output=True, max_bytes=300))
    assert len(out_list.encode("utf-8")) <= 300
    assert json.loads(out_list)["data"]["truncated"] is True

    env_str = CommandEnvelope(
        command="doctor",
        ok=True,
        exit_code=ExitCode.OK,
        data={"detail": "A" * 500},
    )
    out_str = serialize_json(env_str, GlobalOptions(json_output=True, max_bytes=200))
    assert len(out_str.encode("utf-8")) <= 200
    assert json.loads(out_str)["data"]["truncated"] is True

    env_untrim = CommandEnvelope(
        command="context",
        ok=True,
        exit_code=ExitCode.OK,
        data={f"k{i}": i for i in range(40)},
    )
    out_tiny = serialize_json(
        env_untrim, GlobalOptions(json_output=True, max_bytes=120)
    )
    assert json.loads(out_tiny)["data"] == {"truncated": True}

    # E-09: Long errors[] and hints[] are also trimmed to stay within max_bytes
    big_err_env = CommandEnvelope(
        command="upgrade",
        ok=False,
        exit_code=ExitCode.GUARDRAIL_BLOCKED,
        data={"guardrail": "unexpected_removals"},
        errors=("Operation would remove 300 packages: " + ("pkg-name, " * 60),),
        hints=("Hint one " + ("H" * 120), "Hint two"),
    )
    capped_err = serialize_json(
        big_err_env, GlobalOptions(json_output=True, max_bytes=260)
    )
    assert len(capped_err.encode("utf-8")) <= 260
    assert json.loads(capped_err)["ok"] is False

    # C-14: --quiet-ok + --pretty stays <= 512 bytes
    qp = serialize_json(
        CommandEnvelope(
            command="install",
            ok=True,
            exit_code=ExitCode.OK,
            data={"installed": 3, "note": "x" * 350},
        ),
        GlobalOptions(json_output=True, quiet_ok=True, pretty=True),
    )
    assert len(qp.encode("utf-8")) <= QUIET_OK_MAX_BYTES


def test_req003_human_ultra_compact_and_format_dispatch() -> None:
    """REQ-003: Default human output is compact, redacted, and free of ANSI codes."""
    ok_env = CommandEnvelope(
        command="context",
        ok=True,
        exit_code=ExitCode.OK,
        data={
            "distro": "debian",
            "healthy": True,
            "reboot": False,
            "locks": [],
            "disk": {"root": 1000, "apt": 500},
        },
    )
    human = render_human(ok_env, no_color=True)
    assert "\x1b[" not in human
    assert "[OK] myapt context" in human
    assert "healthy: yes" in human
    assert "reboot: no" in human
    assert "locks: 0 item(s)" in human
    assert len(human.splitlines()) <= 6

    fail_env = CommandEnvelope(
        command="upgrade",
        ok=False,
        exit_code=ExitCode.GUARDRAIL_BLOCKED,
        errors=("Blocked via http://u:dummy-pass-123456@10.0.0.2:3142",),
        hints=("Use hostgrid-mcp",),
    )
    fail_human = format_output(fail_env, GlobalOptions(json_output=False))
    assert "[FAIL] myapt upgrade (exit 6)" in fail_human
    assert "dummy-pass-123456" not in fail_human
    assert "hint: Use hostgrid-mcp" in fail_human

    as_json = format_output(ok_env, GlobalOptions(json_output=True))
    assert json.loads(as_json)["schema_version"] == "1.0"
    assert envelope_to_dict(fail_env)["exit_code"] == 6


def test_req003_pretty_enforces_max_bytes_and_compact_fallback() -> None:
    """REQ-003: --pretty never bypasses --max-bytes and falls back to compact when needed."""
    env_list = CommandEnvelope(
        command="search",
        ok=True,
        exit_code=ExitCode.OK,
        data={"items": [{"name": f"pkg-{i}", "summary": "desc"} for i in range(60)]},
    )
    pretty_capped = serialize_json(
        env_list, GlobalOptions(json_output=True, pretty=True, max_bytes=300)
    )
    assert len(pretty_capped.encode("utf-8")) <= 300
    assert "\n  " in pretty_capped
    parsed = json.loads(pretty_capped)
    assert parsed["data"]["truncated"] is True
    assert len(parsed["data"]["items"]) >= 1

    env_untrim = CommandEnvelope(
        command="context",
        ok=True,
        exit_code=ExitCode.OK,
        data={f"k{i}": i for i in range(40)},
    )
    fallback = serialize_json(
        env_untrim, GlobalOptions(json_output=True, pretty=True, max_bytes=160)
    )
    assert len(fallback.encode("utf-8")) <= 160
    assert "\n" not in fallback
    assert json.loads(fallback)["data"] == {"truncated": True}

    multi_err = CommandEnvelope(
        command="install",
        ok=False,
        exit_code=ExitCode.GENERIC_ERROR,
        data={"stage": "dpkg"},
        errors=("primary error message", "secondary overflow " + ("E" * 160)),
    )
    trimmed_err = serialize_json(
        multi_err, GlobalOptions(json_output=True, max_bytes=160)
    )
    assert len(trimmed_err.encode("utf-8")) <= 160
    err_doc = json.loads(trimmed_err)
    assert err_doc["errors"] == ["primary error message"]
    assert "hints" not in err_doc


@pytest.mark.parametrize(
    "key",
    ["missing", "guarded_removals", "protected_packages", "services_to_restart"],
)
def test_req003_truncatable_keys_trim_without_wiping_data(key: str) -> None:
    """REQ-003 / REQ-013 / REQ-014 / REQ-015: New list keys trim cleanly under --max-bytes."""
    env = CommandEnvelope(
        command="plan",
        ok=True,
        exit_code=ExitCode.OK,
        data={"keep": 1, key: [f"entry-{i:03d}" for i in range(60)]},
    )
    out = serialize_json(env, GlobalOptions(json_output=True, max_bytes=260))
    assert len(out.encode("utf-8")) <= 260
    doc = json.loads(out)
    assert doc["data"]["keep"] == 1
    assert doc["data"]["truncated"] is True
    assert key in doc["data"]


def test_req003_quiet_ok_preserves_services_locks_and_honors_max_bytes() -> None:
    """REQ-003 / REQ-014: --quiet-ok preserves non-empty services_to_restart/active_locks and respects --max-bytes."""
    orig_svcs = ["nginx.service"]
    svc_env = CommandEnvelope(
        command="install",
        ok=True,
        exit_code=ExitCode.OK,
        data={
            "installed": 2,
            "ratio": 1.5,
            "opt": None,
            "services_to_restart": orig_svcs,
            "packages": [f"pkg-{i}" for i in range(50)],
        },
    )
    svc_out = serialize_json(svc_env, GlobalOptions(json_output=True, quiet_ok=True))
    assert len(svc_out.encode("utf-8")) <= QUIET_OK_MAX_BYTES
    svc_doc = json.loads(svc_out)
    assert svc_doc["data"]["installed"] == 2
    assert svc_doc["data"]["ratio"] == 1.5
    assert svc_doc["data"]["opt"] is None
    assert svc_doc["data"]["services_to_restart"] == ["nginx.service"]
    assert "packages" not in svc_doc["data"]

    lock_item = {"path": "/var/lib/dpkg/lock", "pid": 42, "process": "apt-get"}
    lock_env = CommandEnvelope(
        command="context",
        ok=True,
        exit_code=ExitCode.OK,
        data={
            "distro": "ubuntu",
            "active_locks": [lock_item],
            "disk_free_mb": {"root": 999},
        },
    )
    lock_out = serialize_json(lock_env, GlobalOptions(json_output=True, quiet_ok=True))
    assert len(lock_out.encode("utf-8")) <= QUIET_OK_MAX_BYTES
    lock_doc = json.loads(lock_out)
    assert lock_doc["data"]["active_locks"] == [lock_item]
    assert "disk_free_mb" not in lock_doc["data"]

    many_list = [f"svc-{i:02d}.service" for i in range(40)]
    many_svc = CommandEnvelope(
        command="upgrade",
        ok=True,
        exit_code=ExitCode.OK,
        data={"upgraded": 5, "services_to_restart": many_list},
    )
    many_out = serialize_json(many_svc, GlobalOptions(json_output=True, quiet_ok=True))
    assert len(many_out.encode("utf-8")) <= QUIET_OK_MAX_BYTES
    many_doc = json.loads(many_out)
    assert many_doc["data"]["upgraded"] == 5
    assert many_doc["data"]["truncated"] is True
    assert len(many_doc["data"]["services_to_restart"]) > 0
    assert len(many_list) == 40

    capped_min = serialize_json(
        many_svc, GlobalOptions(json_output=True, quiet_ok=True, max_bytes=300)
    )
    assert len(capped_min.encode("utf-8")) <= 300
    assert json.loads(capped_min)["ok"] is True

    capped_pretty = serialize_json(
        many_svc,
        GlobalOptions(json_output=True, quiet_ok=True, pretty=True, max_bytes=300),
    )
    assert len(capped_pretty.encode("utf-8")) <= 300
    assert json.loads(capped_pretty)["ok"] is True

    quiet_ok_only = format_output(
        svc_env, GlobalOptions(json_output=False, quiet_ok=True)
    )
    assert json.loads(quiet_ok_only)["ok"] is True
    quiet_fail = format_output(
        CommandEnvelope("install", False, ExitCode.GENERIC_ERROR, errors=("boom",)),
        GlobalOptions(json_output=False, quiet_ok=True),
    )
    assert "[FAIL] myapt install (exit 1)" in quiet_fail


def test_req003_reporting_utf8_string_trim_and_quiet_ok_boundaries() -> None:
    """REQ-003: Exact UTF-8 serialization, string/list trim boundaries, and quiet-ok fallback invariants."""
    from myapt.reporting import (
        _find_largest_list_key,
        _find_largest_str_key,
        _trim_largest_list,
        _trim_largest_string,
        build_quiet_ok_envelope,
    )

    utf_env = CommandEnvelope("context", True, ExitCode.OK, {"note": "café"})
    min_raw = serialize_json(utf_env, GlobalOptions(json_output=True))
    pretty_raw = serialize_json(utf_env, GlobalOptions(json_output=True, pretty=True))
    assert "café" in min_raw
    assert ", " not in min_raw
    assert ": " not in min_raw
    assert "café" in pretty_raw
    assert '\n  "schema_version": "1.0"' in pretty_raw
    assert '\n   "' not in pretty_raw
    assert "errors" not in envelope_to_dict(utf_env)

    assert _find_largest_list_key({"items": []}) == (None, 0)
    assert _find_largest_list_key({"items": ["one"]}) == ("items", 1)
    list_data: dict[str, object] = {"items": ["a", "b", "c", "d", "e", "f"]}
    assert _trim_largest_list(list_data) is True
    assert list_data["items"] == ["a", "b", "c"]

    assert _find_largest_str_key({"note": "a" * 64}) == (None, 0)
    assert _find_largest_str_key({"note": "a" * 65}) == ("note", 65)
    str_data: dict[str, object] = {"note": "X" * 65}
    assert _trim_largest_string(str_data) is True
    assert str_data["note"] == ("X" * 32) + "..."
    str_data_big: dict[str, object] = {"note": "Y" * 100}
    assert _trim_largest_string(str_data_big) is True
    assert str_data_big["note"] == ("Y" * 50) + "..."

    partial_ok = CommandEnvelope(
        "doctor", True, ExitCode.PARTIAL_OR_MISSING, {"checks": [{"id": "a"}]}
    )
    assert build_quiet_ok_envelope(partial_ok) is partial_ok

    oversized_scalar = CommandEnvelope("install", True, ExitCode.OK, {"big": "Z" * 600})
    fb_env = build_quiet_ok_envelope(oversized_scalar)
    assert fb_env.command == "install"
    assert fb_env.ok is True
    assert fb_env.exit_code == ExitCode.OK
    assert fb_env.data == {"ok": True, "truncated": True}

    fit_env = CommandEnvelope(
        "upgrade",
        True,
        ExitCode.OK,
        {
            "upgraded": 1,
            "services_to_restart": [f"s{i:02d}.service" for i in range(45)],
        },
    )
    fitted = build_quiet_ok_envelope(fit_env)
    assert fitted.command == "upgrade"
    assert fitted.ok is True
    assert fitted.exit_code == ExitCode.OK
    assert fitted.data["truncated"] is True

    # Exact 512-byte quiet-ok boundary fits without falling back to truncated stub
    base_len = len(
        serialize_json(
            CommandEnvelope("install", True, ExitCode.OK, {"msg": ""}),
            GlobalOptions(json_output=True),
        ).encode("utf-8")
    )
    exact_512 = CommandEnvelope(
        "install",
        True,
        ExitCode.OK,
        {"msg": "M" * (QUIET_OK_MAX_BYTES - base_len)},
    )
    exact_built = build_quiet_ok_envelope(exact_512)
    assert exact_built.command == "install"
    assert "msg" in exact_built.data
    assert (
        len(
            serialize_json(
                exact_built, GlobalOptions(json_output=True, quiet_ok=True)
            ).encode("utf-8")
        )
        == QUIET_OK_MAX_BYTES
    )

    long_err = CommandEnvelope(
        "install",
        False,
        ExitCode.GENERIC_ERROR,
        data={},
        errors=("E" * 90,),
    )
    err_capped = serialize_json(
        long_err, GlobalOptions(json_output=True, max_bytes=155)
    )
    assert len(err_capped.encode("utf-8")) <= 155
    assert json.loads(err_capped)["errors"][0] == ("E" * 45) + "..."


@pytest.mark.parametrize("key", ["items", "sources", "ppas"])
def test_req003_truncated_count_synced_minified_and_pretty(key: str) -> None:
    """REQ-003: data['count'] matches truncated list length in minified and --pretty JSON."""
    entries = [{"name": f"entry-{i:03d}", "detail": "payload-text"} for i in range(60)]
    env = CommandEnvelope(
        command="search",
        ok=True,
        exit_code=ExitCode.OK,
        data={"count": 60, "total": 60, key: entries},
    )

    out_min = serialize_json(
        env, GlobalOptions(json_output=True, pretty=False, max_bytes=350)
    )
    assert len(out_min.encode("utf-8")) <= 350
    doc_min = json.loads(out_min)
    assert doc_min["data"]["truncated"] is True
    assert doc_min["data"]["count"] == len(doc_min["data"][key])
    assert doc_min["data"]["count"] < 60

    out_pretty = serialize_json(
        env, GlobalOptions(json_output=True, pretty=True, max_bytes=450)
    )
    assert len(out_pretty.encode("utf-8")) <= 450
    assert "\n  " in out_pretty
    doc_pretty = json.loads(out_pretty)
    assert doc_pretty["data"]["truncated"] is True
    assert doc_pretty["data"]["count"] == len(doc_pretty["data"][key])
    assert doc_pretty["data"]["count"] < 60
    assert doc_pretty["data"]["count"] >= 1


def test_req003_truncated_count_unchanged_for_non_synced_keys() -> None:
    """REQ-003: Non-counted list keys leave unrelated data['count'] untouched."""
    env = CommandEnvelope(
        command="install",
        ok=True,
        exit_code=ExitCode.OK,
        data={"count": 99, "packages": [f"pkg-{i:03d}" for i in range(60)]},
    )
    out_min = serialize_json(
        env, GlobalOptions(json_output=True, pretty=False, max_bytes=260)
    )
    assert len(out_min.encode("utf-8")) <= 260
    doc_min = json.loads(out_min)
    assert doc_min["data"]["truncated"] is True
    assert doc_min["data"]["count"] == 99

    out_pretty = serialize_json(
        env, GlobalOptions(json_output=True, pretty=True, max_bytes=360)
    )
    assert len(out_pretty.encode("utf-8")) <= 360
    doc_pretty = json.loads(out_pretty)
    assert doc_pretty["data"]["truncated"] is True
    assert doc_pretty["data"]["count"] == 99


@pytest.mark.parametrize(
    ("envelope", "budget"),
    [
        (
            CommandEnvelope(
                "agent-init --write",
                False,
                ExitCode.GUARDRAIL_BLOCKED,
                data={"guardrail": "read_only"},
                errors=("\U0001f525" * 48,),
            ),
            256,
        ),
        (
            CommandEnvelope(
                "install",
                True,
                ExitCode.OK,
                data={"detail": "\U0001f680" * 60},
            ),
            256,
        ),
    ],
)
def test_req003_utf8_multibyte_max_bytes_strictly_bounded(
    envelope: CommandEnvelope,
    budget: int,
) -> None:
    """REQ-003: serialize_json strictly respects --max-bytes even on 4-byte UTF-8 payloads."""
    raw = serialize_json(envelope, GlobalOptions(json_output=True, max_bytes=budget))
    assert len(raw.encode("utf-8")) <= budget
    parsed = json.loads(raw)
    assert parsed["schema_version"] == "1.0"


def test_req024_quiet_ok_preserves_hold_changed_and_already_in_state() -> None:
    """REQ-024: --quiet-ok preserves non-empty changed/already_in_state and trims within 512 B."""
    env = CommandEnvelope(
        "hold",
        True,
        ExitCode.OK,
        data={
            "action": "hold",
            "changed": ["nginx", "curl"],
            "already_in_state": ["openssl"],
            "held_count": 3,
            "dry_run": False,
            "log_path": "/var/log/myapt/hold.log",
        },
    )
    raw = serialize_json(env, GlobalOptions(json_output=True, quiet_ok=True))
    assert len(raw.encode("utf-8")) <= QUIET_OK_MAX_BYTES
    doc = json.loads(raw)
    assert doc["data"]["changed"] == ["nginx", "curl"]
    assert doc["data"]["already_in_state"] == ["openssl"]
    assert doc["data"]["held_count"] == 3
    assert doc["data"]["dry_run"] is False
    assert doc["data"]["log_path"] == "/var/log/myapt/hold.log"

    huge = CommandEnvelope(
        "hold",
        True,
        ExitCode.OK,
        data={
            "action": "hold",
            "changed": [f"pkg-long-name-{i:03d}" for i in range(60)],
            "already_in_state": [],
            "held_count": 60,
            "dry_run": False,
            "log_path": "/var/log/myapt/hold.log",
        },
    )
    raw_huge = serialize_json(huge, GlobalOptions(json_output=True, quiet_ok=True))
    assert len(raw_huge.encode("utf-8")) <= QUIET_OK_MAX_BYTES
    doc_huge = json.loads(raw_huge)
    assert doc_huge["data"]["truncated"] is True
    assert doc_huge["data"]["held_count"] == 60
