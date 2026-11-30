# SPDX-License-Identifier: Apache-2.0
"""Versioned content of NULLGIS QR codes (format v1).

A QR code carries compact JSON with a format version and a content type, so a
scanner can tell what it is looking at and refuse what it does not understand
instead of guessing::

    {"v": 1, "type": "contact", "public_key": "<base64 X25519>", "relay_url": "https://..."}

Fields:

* ``v`` (int, required): format version. Only ``1`` is accepted.
* ``type`` (str, required): content type. ``"contact"`` and ``"invite"``
  are defined; ``"message"`` is reserved for messages in a QR code and is
  rejected until it is specified.
* ``public_key`` (str, required for ``contact``): the contact's public key,
  standard base64 of 32 bytes.
* ``relay_url`` (str, optional for ``contact``, required for ``invite``): the
  relay on which the contact (the organisation) receives messages, ``http``
  or ``https``, without credentials.

Invitation to an organisation (since 0.12.0, see :mod:`nullgis_core.org`)::

    {"v": 1, "type": "invite", "org": "<organisation name>",
     "org_key": "<base64url Ed25519>", "admin_key": "<base64url X25519>",
     "relay_url": "https://...", "token": "<base64url, 16 bytes>",
     "expires": <Unix seconds>}

All fields are required. Binary values are base64url without padding, as in
every organisation format. ``admin_key`` is the administrator's X25519 key to
which the join request is sealed; ``token`` is single use. The same payload
can travel as a text code (:func:`invite_code`): base32 of the JSON, without
padding, in groups of four separated by ``-``, for pasting from e-mail.

For an invitation the unsigned code is acceptable because it grants nothing
by itself: the joining person compares the organisation fingerprint
(:attr:`Invite.org_fingerprint`) with another source, and the token only lets
one request reach the administrator, who approves it.

Unknown *fields* are ignored, so a later v1 revision can add optional fields
without breaking older scanners; anything that changes the meaning of existing
fields needs a new ``v``. The pre-0.7.0 payload (``{"public_key": ...}``
without ``v``) is not accepted.

Security: the payload is neither encrypted nor signed. Anyone who sees the
code learns the public key and the relay address, and anyone who can swap the
printed or displayed code can substitute a key. Identity still rests on the
out-of-band fingerprint check (see :func:`nullgis_core.fingerprint_for_pubkey`);
a scanner must treat the result like a manually entered key, unverified.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import time
from dataclasses import dataclass

from . import keys
from ._codec import (
    MAX_RELAY_URL_CHARS,
    b64url_decode,
    b64url_encode,
    check_relay_url,
    fingerprint_hex,
    org_id_for_key,
)
from .encryption_manager import fingerprint_for_pubkey
from .errors import InvalidQrPayload, UnsupportedQrPayload

VERSION = 1
TYPE_CONTACT = "contact"
TYPE_INVITE = "invite"
# Reserved: named so a scanner can say "not supported yet" rather than
# "not a NULLGIS code". Not accepted until it is specified.
RESERVED_TYPES = frozenset({"message"})

# Largest QR code (version 40, level L) holds 2953 bytes in byte mode; nothing
# longer can come from a real code, so parse() refuses it before json.loads.
MAX_PAYLOAD_CHARS = 2953
MAX_ORG_NAME_CHARS = 200
_TOKEN_SIZE = 16
_CODE_GROUP = 4


@dataclass(frozen=True)
class Invite:
    """An invitation to an organisation read from a QR or text code."""

    org_name: str
    org_key: bytes
    admin_key: bytes
    relay_url: str
    token: bytes
    expires: int

    @property
    def org_id(self) -> str:
        """The organisation ID (see :func:`nullgis_core.org.org_id`)."""
        return org_id_for_key(self.org_key)

    @property
    def org_fingerprint(self) -> str:
        """Compare with another source (printout, intranet, phone call)
        before joining: the code itself is not authenticated."""
        return fingerprint_hex(self.org_key)

    @property
    def admin_key_b64(self) -> str:
        """The administrator's key in standard base64, as used for contacts."""
        return base64.b64encode(self.admin_key).decode("ascii")

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) > self.expires


@dataclass(frozen=True)
class ContactCard:
    """A contact read from (or written to) a QR code."""

    public_key: str
    relay_url: str = ""

    @property
    def fingerprint(self) -> str:
        """Fingerprint to compare out of band before trusting the key."""
        return fingerprint_for_pubkey(self.public_key)


def _check_public_key(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise InvalidQrPayload("Kod QR nie zawiera klucza publicznego.")
    # Strict: only the canonical spelling, no whitespace (keys.py).
    if not keys.is_canonical_public_key(value):
        raise InvalidQrPayload("Klucz publiczny w kodzie QR jest nieprawidłowy.")
    return value


def _check_relay_url(value: object, *, required: bool = False) -> str:
    return check_relay_url(value, InvalidQrPayload, required=required)


def contact_payload(public_key: str, relay_url: str = "") -> str:
    """Build the QR text for a contact card.

    The output is compact JSON; ``relay_url`` is left out when empty.

    :raises InvalidQrPayload: invalid key or relay URL (the same rules as
        :func:`parse`, so a generated code always scans back).
    """
    payload: dict[str, object] = {
        "v": VERSION,
        "type": TYPE_CONTACT,
        "public_key": _check_public_key(public_key),
    }
    url = _check_relay_url(relay_url)
    if url:
        payload["relay_url"] = url
    return _dump(payload)


def _dump(payload: dict) -> str:
    text = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    if len(text) > MAX_PAYLOAD_CHARS:
        raise InvalidQrPayload("Treść kodu QR jest za długa.")
    return text


def _check_org_name(value: object) -> str:
    if (not isinstance(value, str) or not value or value != value.strip()
            or len(value) > MAX_ORG_NAME_CHARS
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)):
        raise InvalidQrPayload("Nazwa organizacji w zaproszeniu jest nieprawidłowa.")
    return value


def _check_bin(value: object, size: int, what: str) -> bytes:
    try:
        return b64url_decode(value, size)
    except ValueError as exc:
        raise InvalidQrPayload(f"{what} w zaproszeniu jest nieprawidłowy.") from exc


def _check_expires(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 < value < 2**53:
        raise InvalidQrPayload("Termin ważności zaproszenia jest nieprawidłowy.")
    return value


def invite_payload(invite: Invite) -> str:
    """Build the QR text for an invitation.

    :raises InvalidQrPayload: a field is invalid (the same rules as
        :func:`parse`, so a generated code always scans back).
    """
    if (len(invite.org_key) != 32 or len(invite.admin_key) != 32
            or len(invite.token) != _TOKEN_SIZE):
        raise InvalidQrPayload("Zaproszenie jest nieprawidłowe.")
    payload = {
        "v": VERSION,
        "type": TYPE_INVITE,
        "org": _check_org_name(invite.org_name),
        "org_key": b64url_encode(invite.org_key),
        "admin_key": b64url_encode(invite.admin_key),
        "relay_url": _check_relay_url(invite.relay_url, required=True),
        "token": b64url_encode(invite.token),
        "expires": _check_expires(invite.expires),
    }
    return _dump(payload)


def invite_code(invite: Invite) -> str:
    """The invitation as a text code: base32 of :func:`invite_payload`,
    without padding, groups of four letters or digits joined by ``-``."""
    raw = base64.b32encode(invite_payload(invite).encode("ascii")).decode("ascii").rstrip("=")
    return "-".join(raw[i:i + _CODE_GROUP] for i in range(0, len(raw), _CODE_GROUP))


_CODE_RE = re.compile(r"[A-Z2-7]+")


def parse_invite_code(text: str) -> Invite:
    """Parse an invitation pasted as a text code or as the QR JSON.

    Whitespace, line breaks and ``-`` are ignored and letters may be in any
    case, so a code broken across lines by an e-mail client still works.

    :raises InvalidQrPayload: not an invitation.
    :raises UnsupportedQrPayload: an invitation of a newer version.
    """
    if not isinstance(text, str):
        raise InvalidQrPayload("To nie jest kod zaproszenia NULLGIS.")
    stripped = text.strip()
    if stripped.startswith("{"):
        result = parse(stripped)
    else:
        compact = "".join(stripped.split()).replace("-", "").upper()
        if (not compact or len(compact) > 2 * MAX_PAYLOAD_CHARS
                or not _CODE_RE.fullmatch(compact)):
            raise InvalidQrPayload("To nie jest kod zaproszenia NULLGIS.")
        try:
            decoded = base64.b32decode(compact + "=" * (-len(compact) % 8)).decode("ascii")
        except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
            raise InvalidQrPayload("To nie jest kod zaproszenia NULLGIS.") from exc
        result = parse(decoded)
    if not isinstance(result, Invite):
        raise InvalidQrPayload("To nie jest kod zaproszenia NULLGIS.")
    return result


def _parse_invite(data: dict) -> Invite:
    return Invite(
        org_name=_check_org_name(data.get("org")),
        org_key=_check_bin(data.get("org_key"), 32, "Klucz organizacji"),
        admin_key=_check_bin(data.get("admin_key"), 32, "Klucz administratora"),
        relay_url=_check_relay_url(data.get("relay_url"), required=True),
        token=_check_bin(data.get("token"), _TOKEN_SIZE, "Token"),
        expires=_check_expires(data.get("expires")),
    )


def parse(text: str) -> ContactCard | Invite:
    """Parse and validate scanned QR text.

    :returns: :class:`ContactCard` or :class:`Invite`, by ``type``. Callers
        that expect one kind check it with ``isinstance``.
    :raises InvalidQrPayload: not a NULLGIS QR code, or malformed fields.
    :raises UnsupportedQrPayload: a NULLGIS code of a newer version or of a
        type this release does not handle (including the reserved types).
    """
    if not isinstance(text, str) or len(text) > MAX_PAYLOAD_CHARS:
        raise InvalidQrPayload("To nie jest kod QR NULLGIS.")
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise InvalidQrPayload("To nie jest kod QR NULLGIS.") from exc
    if not isinstance(data, dict) or "v" not in data:
        raise InvalidQrPayload("To nie jest kod QR NULLGIS.")

    version = data["v"]
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise InvalidQrPayload("Kod QR ma nieprawidłową wersję.")
    if version != VERSION:
        raise UnsupportedQrPayload(
            f"Kod QR w wersji {version}; ta wersja obsługuje tylko {VERSION}. "
            "Zaktualizuj aplikację."
        )

    kind = data.get("type")
    if not isinstance(kind, str) or not kind:
        raise InvalidQrPayload("Kod QR nie określa typu treści.")
    if kind in RESERVED_TYPES:
        raise UnsupportedQrPayload(
            f"Kody QR typu „{kind}” nie są jeszcze obsługiwane. Zaktualizuj aplikację."
        )
    if kind == TYPE_INVITE:
        return _parse_invite(data)
    if kind != TYPE_CONTACT:
        raise UnsupportedQrPayload(
            f"Nieznany typ kodu QR („{kind}”). Zaktualizuj aplikację."
        )

    return ContactCard(
        public_key=_check_public_key(data.get("public_key")),
        relay_url=_check_relay_url(data.get("relay_url")),
    )
