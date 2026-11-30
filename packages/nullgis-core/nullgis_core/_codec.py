# SPDX-License-Identifier: Apache-2.0
"""Small encoding helpers shared by the QR payload and organisation formats.

Private module: the rules are specified in ``docs/org-certificates.md`` and
in the docstrings of :mod:`nullgis_core.qr_payload` and :mod:`nullgis_core.org`.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from urllib.parse import urlsplit

MAX_RELAY_URL_CHARS = 2048
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")


def b64url_encode(raw: bytes) -> str:
    """base64url without padding (RFC 4648 §5)."""
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def b64url_decode(value: object, size: int | None = None) -> bytes:
    """Strict inverse of :func:`b64url_encode`.

    Only the canonical spelling is accepted: no padding, no whitespace, no
    other alphabet and no non-zero trailing bits, so every byte string has
    exactly one encoding.

    :raises ValueError: not canonical base64url, or not ``size`` bytes.
    """
    if not isinstance(value, str) or not _B64URL_RE.fullmatch(value):
        raise ValueError("not base64url")
    if len(value) % 4 == 1:
        raise ValueError("not base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("not base64url") from exc
    if b64url_encode(raw) != value:
        raise ValueError("not canonical base64url")
    if size is not None and len(raw) != size:
        raise ValueError(f"expected {size} bytes")
    return raw


def org_id_for_key(org_key: bytes) -> str:
    """Organisation ID: base64url of SHA-256 over the raw Ed25519 public key."""
    raw = bytes(org_key)
    if len(raw) != 32:
        raise ValueError("organisation key must be 32 bytes")
    return b64url_encode(hashlib.sha256(raw).digest())


def fingerprint_hex(raw_key: bytes) -> str:
    """SHA-256 of a raw key, upper-case hex in 16 groups of 4.

    The same presentation as :func:`nullgis_core.fingerprint_for_pubkey`.
    """
    digest = hashlib.sha256(bytes(raw_key)).hexdigest().upper()
    return " ".join(digest[i:i + 4] for i in range(0, len(digest), 4))


def check_relay_url(value: object, error: type[Exception], *, required: bool = False) -> str:
    """Validate a relay URL: ``http``/``https``, a host, no credentials.

    :param error: exception class raised with a user-facing message.
    :param required: an empty value is an error instead of ``""``.
    """
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise error("Adres relaya jest nieprawidłowy.")
    url = value.strip()
    if not url:
        if required:
            raise error("Brak adresu relaya.")
        return ""
    if (
        len(url) > MAX_RELAY_URL_CHARS
        or any(ch.isspace() or ord(ch) < 0x20 for ch in url)
    ):
        raise error("Adres relaya jest nieprawidłowy.")
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError for a malformed port
    except ValueError as exc:
        raise error("Adres relaya jest nieprawidłowy.") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise error("Adres relaya musi zaczynać się od http(s)://.")
    if parts.username is not None or parts.password is not None:
        # Credentials would leak to anyone who sees the code or certificate.
        raise error("Adres relaya nie może zawierać loginu ani hasła.")
    return url
