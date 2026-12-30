# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pure Python stdlib OpenPGP RFC 4880 ASCII Armor, CRC-24, and v4 Tag 6 fingerprint verifier."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

from myapt.errors import ExitCode, MyAptError

_BEGIN_MARKER = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
_END_MARKER = "-----END PGP PUBLIC KEY BLOCK-----"
_ARMOR_HEADER_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9-]*:[ \t]+[^\x00-\x20\x7f][^\x00-\x1f\x7f]*\Z"
)
_FPR_RE = re.compile(r"^[0-9A-F]{40}\Z")
_CRC24_INIT = 0xB704CE
_CRC24_POLY = 0x1864CFB
_TAG_PUBLIC_KEY = 6
_ALLOWED_TPK_TAGS: frozenset[int] = frozenset({2, 6, 13, 14, 17})
_V4_VERSION = 4
_MIN_V4_BODY_LEN = 6
_MAX_V4_BODY_LEN = 65535


def normalize_fingerprint(fingerprint: str) -> str:
    """Normalize and strictly validate a 40-hex OpenPGP v4 fingerprint."""
    cleaned = re.sub(r"\s+", "", fingerprint).upper()
    if cleaned.startswith("0X"):
        cleaned = cleaned[2:]
    if not _FPR_RE.fullmatch(cleaned):
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Invalid OpenPGP v4 fingerprint (expected 40 hex chars): {fingerprint!r}",
        )
    return cleaned


def compute_crc24(data: bytes) -> int:
    """Compute RFC 4880 Section 6.1 CRC-24 checksum."""
    crc = _CRC24_INIT
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= _CRC24_POLY
    return crc & 0xFFFFFF


def _validate_armor_boundaries(
    lines: list[str],
    begin_idx: int,
    end_idx: int,
) -> None:
    if any(lines[:begin_idx]):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Invalid OpenPGP ASCII armor: unexpected leading data before BEGIN marker.",
        )
    if lines.count(_BEGIN_MARKER) > 1 or any(lines[end_idx + 1 :]):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Invalid OpenPGP ASCII armor: multiple blocks or trailing data after END marker.",
        )


def _extract_armor_lines(armored_text: str) -> list[str]:
    lines = [line.rstrip(" \t") for line in armored_text.splitlines()]
    try:
        begin_idx = lines.index(_BEGIN_MARKER)
        end_idx = lines.index(_END_MARKER, begin_idx + 1)
    except ValueError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Invalid OpenPGP ASCII armor: missing BEGIN/END PGP PUBLIC KEY BLOCK markers.",
        ) from exc
    _validate_armor_boundaries(lines, begin_idx, end_idx)
    return lines[begin_idx + 1 : end_idx]


def _validate_armor_headers(header_lines: list[str]) -> None:
    for line in header_lines:
        if not _ARMOR_HEADER_RE.fullmatch(line):
            raise MyAptError(
                ExitCode.NETWORK_INTEGRITY_ERROR,
                f"Invalid OpenPGP ASCII armor header line: {line!r}",
            )


def _find_body_start(inner_lines: list[str]) -> int:
    try:
        blank_idx = inner_lines.index("")
    except ValueError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Invalid OpenPGP ASCII armor: missing blank line separator after BEGIN marker.",
        ) from exc
    _validate_armor_headers(inner_lines[:blank_idx])
    return blank_idx + 1


def _split_armor_body_and_crc(inner_lines: list[str]) -> tuple[str, str]:
    body_start = _find_body_start(inner_lines)
    body_lines = inner_lines[body_start:]
    if "" in body_lines:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Invalid OpenPGP ASCII armor: unexpected blank line inside Base64 payload.",
        )
    if len(body_lines) < 2 or not body_lines[-1].startswith("="):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Invalid OpenPGP ASCII armor: missing Base64 payload or '=XXXX' CRC-24 line.",
        )
    return "".join(body_lines[:-1]), body_lines[-1][1:]


def extract_canonical_armor(armored_text: str) -> str:
    """Return canonical single ASCII-armored PGP public key block without extraneous lines."""
    inner = _extract_armor_lines(armored_text)
    _split_armor_body_and_crc(inner)
    return "\n".join([_BEGIN_MARKER, *inner, _END_MARKER]) + "\n"


def _decode_b64_strict(encoded: str, label: str) -> bytes:
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid Base64 in OpenPGP {label}.",
        ) from exc


def decode_ascii_armor(armored_text: str) -> bytes:
    """Decode RFC 4880 ASCII-armored public key block and verify its CRC-24."""
    inner = _extract_armor_lines(armored_text)
    payload_b64, crc_b64 = _split_armor_body_and_crc(inner)
    raw = _decode_b64_strict(payload_b64, "key payload")
    crc_bytes = _decode_b64_strict(crc_b64, "CRC-24 checksum")
    if len(crc_bytes) != 3:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Invalid OpenPGP CRC-24 checksum length (expected 3 decoded bytes).",
        )
    expected_crc = int.from_bytes(crc_bytes)
    actual_crc = compute_crc24(raw)
    if actual_crc != expected_crc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"OpenPGP CRC-24 mismatch: expected 0x{expected_crc:06X}, got 0x{actual_crc:06X}.",
        )
    return raw


def _decode_two_octet_len(data: bytes, offset: int, first: int) -> tuple[int, int]:
    if offset + 1 >= len(data):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR, "Truncated 2-octet OpenPGP length."
        )
    return ((first - 192) << 8) + data[offset + 1] + 192, offset + 2


def _decode_five_octet_len(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 >= len(data):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR, "Truncated 5-octet OpenPGP length."
        )
    return int.from_bytes(data[offset + 1 : offset + 5]), offset + 5


def _read_new_format_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR, "Truncated OpenPGP packet length."
        )
    first = data[offset]
    if first < 192:
        return first, offset + 1
    if first <= 223:
        return _decode_two_octet_len(data, offset, first)
    if first == 255:
        return _decode_five_octet_len(data, offset)
    raise MyAptError(
        ExitCode.NETWORK_INTEGRITY_ERROR,
        "Unsupported OpenPGP partial-body length on public key packet.",
    )


def _read_old_format_length(
    data: bytes,
    offset: int,
    length_type: int,
) -> tuple[int, int]:
    sizes = {0: 1, 1: 2, 2: 4}
    if length_type == 3:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Unsupported OpenPGP old-format indeterminate packet length.",
        )
    width = sizes[length_type]
    if offset + width > len(data):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Truncated OpenPGP old-format packet length.",
        )
    return int.from_bytes(data[offset : offset + width]), offset + width


def _decode_packet_header(data: bytes, offset: int) -> tuple[int, int, int]:
    ptag = data[offset]
    if not (ptag & 0x80):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Invalid OpenPGP packet header bit (MSB must be 1).",
        )
    if ptag & 0x40:
        tag = ptag & 0x3F
        body_len, body_start = _read_new_format_length(data, offset + 1)
    else:
        tag = (ptag >> 2) & 0x0F
        body_len, body_start = _read_old_format_length(data, offset + 1, ptag & 0x03)
    return tag, body_len, body_start


def _parse_next_packet(data: bytes, offset: int) -> tuple[int, bytes, int]:
    tag, body_len, body_start = _decode_packet_header(data, offset)
    if tag == 0:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Invalid OpenPGP packet tag 0 (reserved by RFC 4880).",
        )
    body_end = body_start + body_len
    if body_end > len(data):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Truncated OpenPGP packet body.",
        )
    return tag, data[body_start:body_end], body_end


def _validate_tpk_packet_tag(offset: int, tag: int) -> None:
    if offset == 0 and tag != _TAG_PUBLIC_KEY:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "OpenPGP key block must start with a primary Public-Key packet (Tag 6).",
        )
    if tag not in _ALLOWED_TPK_TAGS:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Disallowed OpenPGP packet tag {tag} in transferable public key block.",
        )


def _collect_primary_public_keys(raw_packets: bytes) -> list[bytes]:
    offset = 0
    primaries: list[bytes] = []
    while offset < len(raw_packets):
        tag, body, next_offset = _parse_next_packet(raw_packets, offset)
        _validate_tpk_packet_tag(offset, tag)
        if tag == _TAG_PUBLIC_KEY:
            primaries.append(body)
        offset = next_offset
    return primaries


def _find_primary_public_key_body(raw_packets: bytes) -> bytes:
    primaries = _collect_primary_public_keys(raw_packets)
    if not primaries:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "OpenPGP key block contains no primary Public-Key packet (Tag 6).",
        )
    if len(primaries) > 1:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "OpenPGP key block contains multiple primary Public-Key packets (Tag 6).",
        )
    return primaries[0]


def compute_v4_fingerprint_from_body(body: bytes) -> str:
    """Compute RFC 4880 Section 12.2 OpenPGP v4 SHA-1 fingerprint from Tag 6 body."""
    if not (_MIN_V4_BODY_LEN <= len(body) <= _MAX_V4_BODY_LEN):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid OpenPGP v4 Public-Key body length: {len(body)}.",
        )
    if body[0] != _V4_VERSION:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Unsupported OpenPGP key version {body[0]} (expected v4).",
        )
    header = b"\x99" + len(body).to_bytes(2)
    digest = hashlib.sha1(header + body, usedforsecurity=False).hexdigest()
    return digest.upper()


def extract_v4_fingerprint(armored_text: str) -> str:
    """Decode ASCII-armored key, check CRC-24, and return primary Tag 6 v4 fingerprint."""
    raw = decode_ascii_armor(armored_text)
    body = _find_primary_public_key_body(raw)
    return compute_v4_fingerprint_from_body(body)


def verify_armored_key_fingerprint(armored_text: str, expected_fingerprint: str) -> str:
    """Verify ASCII-armored OpenPGP v4 key against expected 40-hex fingerprint."""
    expected = normalize_fingerprint(expected_fingerprint)
    actual = extract_v4_fingerprint(armored_text)
    if not hmac.compare_digest(actual, expected):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"OpenPGP v4 fingerprint mismatch: expected {expected}, got {actual}.",
            data={"expected_fingerprint": expected, "actual_fingerprint": actual},
            hints=(
                "Aborting without writing to /etc/apt/keyrings/; verify the upstream PPA key.",
            ),
        )
    return actual
