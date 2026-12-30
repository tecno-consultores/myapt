# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for pure-stdlib RFC 4880 OpenPGP ASCII Armor, CRC-24, and v4 fingerprint (REQ-010..012)."""

from __future__ import annotations

import base64
import hashlib

import pytest

from myapt.errors import ExitCode, MyAptError
from myapt.openpgp import (
    compute_crc24,
    compute_v4_fingerprint_from_body,
    decode_ascii_armor,
    extract_v4_fingerprint,
    normalize_fingerprint,
    verify_armored_key_fingerprint,
)


def _encode_old_packet(tag: int, body: bytes, length_type: int) -> bytes:
    header = bytes([0x80 | ((tag & 0x0F) << 2) | (length_type & 0x03)])
    if length_type == 0:
        return header + len(body).to_bytes(1, "big") + body
    if length_type == 1:
        return header + len(body).to_bytes(2, "big") + body
    if length_type == 2:
        return header + len(body).to_bytes(4, "big") + body
    return header + body


def _encode_new_packet(tag: int, body: bytes) -> bytes:
    header = bytes([0xC0 | (tag & 0x3F)])
    n = len(body)
    if n < 192:
        length_bytes = bytes([n])
    elif n <= 8383:
        adjusted = n - 192
        length_bytes = bytes([(adjusted >> 8) + 192, adjusted & 0xFF])
    else:
        length_bytes = b"\xff" + n.to_bytes(4, "big")
    return header + length_bytes + body


def _armor_packets(raw: bytes, *, crc_override: bytes | None = None) -> str:
    b64_body = base64.b64encode(raw).decode("ascii")
    wrapped = "\n".join(b64_body[i : i + 24] for i in range(0, len(b64_body), 24))
    crc_bytes = (
        compute_crc24(raw).to_bytes(3, "big") if crc_override is None else crc_override
    )
    crc_b64 = base64.b64encode(crc_bytes).decode("ascii")
    return (
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        "Comment: Synthetic OpenPGP v4 test key\n\n"
        f"{wrapped}\n"
        f"={crc_b64}\n"
        "-----END PGP PUBLIC KEY BLOCK-----\n"
    )


def _sample_v4_body(size: int = 32, seed: int = 0x42) -> bytes:
    # version=4, creation_time=4B, algo=1(RSA), key material
    prefix = bytes([4, 0x65, 0x00, 0x00, 0x01, 1])
    return prefix + bytes([seed]) * max(0, size - len(prefix))


def _expected_v4_fpr(body: bytes) -> str:
    return (
        hashlib.sha1(
            b"\x99" + len(body).to_bytes(2, "big") + body, usedforsecurity=False
        )
        .hexdigest()
        .upper()
    )


def test_req010_crc24_and_fingerprint_normalization() -> None:
    """REQ-010: RFC 4880 CRC-24 matches exact polynomial and normalizes 40-hex fingerprints."""
    assert compute_crc24(b"") == 0xB704CE
    assert compute_crc24(b"123456789") == 0x21CF02  # RFC 4880 canonical test vector

    raw_fpr = "0x" + "ab cd " * 10
    assert normalize_fingerprint(raw_fpr) == "ABCD" * 10
    with pytest.raises(MyAptError) as exc:
        normalize_fingerprint("short-hex")
    assert exc.value.exit_code == ExitCode.USAGE_ERROR


@pytest.mark.parametrize("length_type", [0, 1, 2])
def test_req010_old_format_packets_and_multikey_primary_selection(
    length_type: int,
) -> None:
    """REQ-010: Parses old-format packets and selects FIRST Tag 6 primary key over Tag 14 subkey."""
    primary_body = _sample_v4_body(40, seed=0x11)
    subkey_body = _sample_v4_body(40, seed=0x22)
    uid_pkt = _encode_old_packet(13, b"Test Maintainer <test@example.com>", 0)
    primary_pkt = _encode_old_packet(6, primary_body, length_type)
    raw = primary_pkt + uid_pkt + _encode_old_packet(14, subkey_body, 0)
    armored = _armor_packets(raw)
    expected = _expected_v4_fpr(primary_body)
    assert verify_armored_key_fingerprint(armored, expected) == expected
    assert extract_v4_fingerprint(armored) != _expected_v4_fpr(subkey_body)


@pytest.mark.parametrize("body_len", [6, 32, 191, 192, 193, 300, 9000, 65535])
def test_req010_new_format_packet_lengths(body_len: int) -> None:
    """REQ-010: Parses exact boundary 1-octet (<=191), 2-octet (>=192), 5-octet, and max 65535."""
    body = _sample_v4_body(body_len, seed=0x33)
    armored = _armor_packets(_encode_new_packet(6, body))
    expected = _expected_v4_fpr(body)
    assert verify_armored_key_fingerprint(armored, expected) == expected
    assert compute_v4_fingerprint_from_body(body) == expected


def test_req011_fail_closed_on_crc_fingerprint_armor_and_version_errors() -> None:
    """REQ-011: Corrupt CRC-24, wrong fingerprint, malformed armor, or v3 key exits 4."""
    body = _sample_v4_body(32, seed=0x55)
    valid_raw = _encode_new_packet(6, body)
    valid_armored = _armor_packets(valid_raw)

    # Wrong expected fingerprint
    with pytest.raises(MyAptError) as exc_fpr:
        verify_armored_key_fingerprint(valid_armored, "0" * 40)
    assert exc_fpr.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "mismatch" in exc_fpr.value.message.lower()
    assert exc_fpr.value.data["expected_fingerprint"] == "0" * 40
    assert exc_fpr.value.data["actual_fingerprint"] == _expected_v4_fpr(body)
    assert exc_fpr.value.hints

    # Corrupted CRC-24
    bad_crc = _armor_packets(valid_raw, crc_override=b"\x00\x00\x00")
    with pytest.raises(MyAptError) as exc_crc:
        decode_ascii_armor(bad_crc)
    assert exc_crc.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "OpenPGP CRC-24 mismatch:" in exc_crc.value.message

    # Wrong CRC length (2 bytes instead of 3)
    short_crc = _armor_packets(valid_raw, crc_override=b"\x01\x02")
    with pytest.raises(MyAptError) as exc_crc_len:
        decode_ascii_armor(short_crc)
    assert exc_crc_len.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert (
        exc_crc_len.value.message
        == "Invalid OpenPGP CRC-24 checksum length (expected 3 decoded bytes)."
    )

    # Missing markers / missing checksum / invalid strict base64 (would pass if validate=False)
    armor_cases = [
        (
            "not armored",
            "Invalid OpenPGP ASCII armor: missing BEGIN/END PGP PUBLIC KEY BLOCK markers.",
        ),
        (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n",
            "Invalid OpenPGP ASCII armor: missing Base64 payload or '=XXXX' CRC-24 line.",
        ),
        (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n",
            "Invalid OpenPGP ASCII armor: missing Base64 payload or '=XXXX' CRC-24 line.",
        ),
        (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAA!AA===\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n",
            "Invalid Base64 in OpenPGP key payload.",
        ),
        (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n=AA!AA\n-----END PGP PUBLIC KEY BLOCK-----\n",
            "Invalid Base64 in OpenPGP CRC-24 checksum.",
        ),
    ]
    for bad_text, expected_msg in armor_cases:
        with pytest.raises(MyAptError) as exc_armor:
            decode_ascii_armor(bad_text)
        assert exc_armor.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert exc_armor.value.message == expected_msg

    # Packet header/body/version faults with exact error messages
    pkt_cases = [
        (b"\x00\x01\x02", "Invalid OpenPGP packet header bit (MSB must be 1)."),
        (b"\xc6", "Truncated OpenPGP packet length."),
        (b"\xc6\xc0", "Truncated 2-octet OpenPGP length."),
        (b"\xc6\xff\x00", "Truncated 5-octet OpenPGP length."),
        (
            b"\xc6\xe0\x01",
            "Unsupported OpenPGP partial-body length on public key packet.",
        ),
        (b"\x99\x00", "Truncated OpenPGP old-format packet length."),
        (b"\xc6\x10\x04\x01", "Truncated OpenPGP packet body."),
        (
            _encode_new_packet(13, b"only-uid-no-tag-6"),
            "OpenPGP key block must start with a primary Public-Key packet (Tag 6).",
        ),
        (
            _encode_new_packet(6, b"\x03" + b"\x01" * 20),
            "Unsupported OpenPGP key version 3 (expected v4).",
        ),
        (
            _encode_new_packet(6, b"\x04\x01"),
            "Invalid OpenPGP v4 Public-Key body length: 2.",
        ),
    ]
    for bad_packets, expected_msg in pkt_cases:
        with pytest.raises(MyAptError) as exc_pkt:
            extract_v4_fingerprint(_armor_packets(bad_packets))
        assert exc_pkt.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert exc_pkt.value.message == expected_msg

    # Direct body length check
    with pytest.raises(MyAptError) as exc_body:
        compute_v4_fingerprint_from_body(b"\x04" + b"\x00" * 65536)
    assert exc_body.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert exc_body.value.message == "Invalid OpenPGP v4 Public-Key body length: 65537."

    # H-02: Multiple primary Tag 6 keys in one armor block MUST be rejected (exit 4)
    rogue_body = _sample_v4_body(32, seed=0x99)
    dual_raw = _encode_new_packet(6, body) + _encode_new_packet(6, rogue_body)
    with pytest.raises(MyAptError) as exc_dual:
        extract_v4_fingerprint(_armor_packets(dual_raw))
    assert exc_dual.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "multiple primary" in exc_dual.value.message.lower()

    # H-02: Appended second armored key block or trailing garbage MUST be rejected
    rogue_armor = _armor_packets(_encode_new_packet(6, rogue_body))
    for bad_multi in (valid_armored + rogue_armor, valid_armored + "extra-trailing\n"):
        with pytest.raises(MyAptError) as exc_multi:
            decode_ascii_armor(bad_multi)
        assert exc_multi.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    from myapt.openpgp import extract_canonical_armor

    canon = extract_canonical_armor("\n\n" + valid_armored + "\n\n")
    assert canon.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----\n")
    assert "\n\n" in canon
    assert canon.endswith("-----END PGP PUBLIC KEY BLOCK-----\n")
    assert canon.count("-----END PGP PUBLIC KEY BLOCK-----") == 1
    assert extract_v4_fingerprint(canon) == _expected_v4_fpr(body)


def test_req011_strict_rfc4880_armor_headers_and_blank_lines() -> None:
    """REQ-010 / REQ-011: Enforce RFC 4880 blank separator, Key: Value headers, and no garbage."""
    from myapt.openpgp import extract_canonical_armor

    body = _sample_v4_body(32, seed=0x56)
    valid_raw = _encode_new_packet(6, body)
    valid_armored = _armor_packets(valid_raw)
    b64_full = base64.b64encode(valid_raw).decode("ascii")
    crc_raw = compute_crc24(valid_raw).to_bytes(3, "big")
    crc_line = "=" + base64.b64encode(crc_raw).decode("ascii")

    # Missing blank line after BEGIN MUST be rejected by both decode and canonicalize
    no_blank_armor = (
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        f"{b64_full}\n{crc_line}\n"
        "-----END PGP PUBLIC KEY BLOCK-----\n"
    )
    for fn in (extract_v4_fingerprint, extract_canonical_armor):
        with pytest.raises(MyAptError) as exc_noblank:
            fn(no_blank_armor)
        assert exc_noblank.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert "missing blank line separator" in exc_noblank.value.message

    # Leading non-blank garbage (including stray END marker) before BEGIN MUST be rejected
    for bad_prefix in (
        "-----END PGP PUBLIC KEY BLOCK-----\n" + valid_armored,
        "leading-garbage\n" + valid_armored,
    ):
        with pytest.raises(MyAptError) as exc_pref:
            extract_v4_fingerprint(bad_prefix)
        assert exc_pref.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert "leading data" in exc_pref.value.message

    # Malformed armor headers MUST be rejected (RFC 4880 Key: Value)
    bad_headers = (
        "NOT A HEADER",
        "Comment:no-space",
        "Bad Header: val",
        "Comment: ",
    )
    for bad_header in bad_headers:
        bad_hdr_armor = (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
            f"{bad_header}\n\n"
            f"{b64_full}\n{crc_line}\n"
            "-----END PGP PUBLIC KEY BLOCK-----\n"
        )
        with pytest.raises(MyAptError) as exc_hdr:
            decode_ascii_armor(bad_hdr_armor)
        assert exc_hdr.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert "armor header" in exc_hdr.value.message

    # Embedded blank lines inside Base64 payload or before END MUST be rejected
    for bad_body in (
        f"{b64_full[:12]}\n\n{b64_full[12:]}\n{crc_line}\n",
        f"{b64_full}\n\n{crc_line}\n",
        f"{b64_full}\n{crc_line}\n\n",
    ):
        bad_blank_armor = (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"
            f"{bad_body}"
            "-----END PGP PUBLIC KEY BLOCK-----\n"
        )
        with pytest.raises(MyAptError) as exc_eb:
            decode_ascii_armor(bad_blank_armor)
        assert exc_eb.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert "unexpected blank line" in exc_eb.value.message

    # Valid headerless RFC 4880 armor (BEGIN + blank line) and CRLF endings decode cleanly
    headerless_crlf = (
        "\r\n-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n"
        "\r\n"
        f"{b64_full}\r\n"
        f"{crc_line}\r\n"
        "-----END PGP PUBLIC KEY BLOCK-----\r\n\r\n"
    )
    assert extract_v4_fingerprint(headerless_crlf) == _expected_v4_fpr(body)


def test_req011_rejects_tag0_and_non_first_primary_key() -> None:
    """REQ-010 / REQ-011: Reject RFC 4880 reserved Tag 0, non-first Tag 6, and empty blocks."""
    from myapt.openpgp import _find_primary_public_key_body

    body = _sample_v4_body(32, seed=0x71)
    cases = [
        (
            _encode_new_packet(0, b"reserved"),
            "Invalid OpenPGP packet tag 0 (reserved by RFC 4880).",
        ),
        (
            _encode_old_packet(0, b"reserved", 0),
            "Invalid OpenPGP packet tag 0 (reserved by RFC 4880).",
        ),
        (
            _encode_old_packet(13, b"uid-before-primary", 0)
            + _encode_new_packet(6, body),
            "OpenPGP key block must start with a primary Public-Key packet (Tag 6).",
        ),
    ]
    for raw_packets, expected_msg in cases:
        with pytest.raises(MyAptError) as exc:
            extract_v4_fingerprint(_armor_packets(raw_packets))
        assert exc.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert exc.value.message == expected_msg

    with pytest.raises(MyAptError) as exc_empty:
        _find_primary_public_key_body(b"")
    assert exc_empty.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert (
        exc_empty.value.message
        == "OpenPGP key block contains no primary Public-Key packet (Tag 6)."
    )


def test_req011_rejects_secret_key_smuggling_indeterminate_len_and_ctrl_headers() -> (
    None
):
    """REQ-010 / REQ-011: Reject Tag 5 smuggling, old-format length_type=3, and control chars in armor headers."""
    body_a = _sample_v4_body(32, seed=0x51)
    body_b = _sample_v4_body(32, seed=0x52)
    fpr_a = _expected_v4_fpr(body_a)

    # Tag 5 (Secret-Key) smuggled after valid Tag 6 + Tag 13 MUST fail closed
    smuggled_tag5 = (
        _encode_new_packet(6, body_a)
        + _encode_new_packet(13, b"Legit <legit@example.com>")
        + _encode_new_packet(5, body_b)
        + _encode_new_packet(13, b"Attacker <evil@example.com>")
    )
    with pytest.raises(MyAptError) as exc_tag5:
        verify_armored_key_fingerprint(_armor_packets(smuggled_tag5), fpr_a)
    assert exc_tag5.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "Disallowed OpenPGP packet tag 5" in exc_tag5.value.message

    # Disallowed Tag 8 (Compressed Data) also rejected
    smuggled_tag8 = _encode_new_packet(6, body_a) + _encode_new_packet(8, b"\x01data")
    with pytest.raises(MyAptError) as exc_tag8:
        extract_v4_fingerprint(_armor_packets(smuggled_tag8))
    assert exc_tag8.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "Disallowed OpenPGP packet tag 8" in exc_tag8.value.message

    # Valid Transferable Public Key tags {2, 6, 13, 14, 17} pass cleanly
    valid_tpk = (
        _encode_new_packet(6, body_a)
        + _encode_new_packet(13, b"User <u@example.com>")
        + _encode_new_packet(2, b"\x04\x13" + b"\x00" * 10)
        + _encode_new_packet(14, body_b)
        + _encode_new_packet(17, b"\x01\x00")
    )
    assert verify_armored_key_fingerprint(_armor_packets(valid_tpk), fpr_a) == fpr_a

    # Old-format indeterminate length (length_type == 3) MUST fail closed
    indeterminate_pkt = bytes([0x80 | (6 << 2) | 3]) + body_a
    with pytest.raises(MyAptError) as exc_indet:
        extract_v4_fingerprint(_armor_packets(indeterminate_pkt))
    assert exc_indet.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "indeterminate" in exc_indet.value.message.lower()

    # ASCII control characters (\x00, \x07, \x1b, \x7f) in armor headers MUST fail closed
    valid_lines = _armor_packets(_encode_new_packet(6, body_a)).splitlines()
    body_and_crc = "\n".join(valid_lines[2:-1])
    for ctrl_val in ("abc\x00def", "abc\x07def", "abc\x1b[31mred", "abc\x7fdef"):
        ctrl_armor = (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
            f"Comment: {ctrl_val}\n\n"
            f"{body_and_crc}\n"
            "-----END PGP PUBLIC KEY BLOCK-----\n"
        )
        with pytest.raises(MyAptError) as exc_ctrl:
            decode_ascii_armor(ctrl_armor)
        assert exc_ctrl.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert "armor header" in exc_ctrl.value.message
