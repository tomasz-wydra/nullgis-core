# SPDX-License-Identifier: Apache-2.0
"""Organisation certificates, signed directory, groups and enrolment (v2).

An organisation has one Ed25519 key, the *organisation key*, kept by its
administrator. The administrator never sees anyone's private key: a member's
device creates its own X25519/Ed25519 identity, sends an enrolment request,
and the administrator signs a *certificate* that binds a name and a role to
the device's public keys. All certificates, the revocation list and the group
definitions are published together as one signed *directory*, which the relay
stores but cannot alter: every client checks the signature against the
organisation key pinned from its invitation. The full specification, with the
reasoning behind each rule, is in ``docs/org-certificates.md``.

Documents
---------

* :class:`Certificate` (signature context ``org-cert``),
* :class:`Directory` with the organisation's relays, members, revocations,
  policy and groups (``org-directory``),
* :class:`EnrolmentRequest`: a join request (with the one-time invitation
  token, sealed to the administrator) or a renewal request (sent inside an
  ordinary envelope), context ``org-enroll``,
* :func:`directory_changed_body`: the body of
  :attr:`~nullgis_core.envelope.MessageType.ORG_DIRECTORY_CHANGED`.

The invitation itself is a QR payload, :class:`nullgis_core.qr_payload.Invite`.

Encoding (all documents)
------------------------

Canonical JSON in UTF-8: object keys sorted by code point, no whitespace,
no duplicate keys, strings without control characters (U+0000–U+001F,
U+007F) so only ``"`` and ``\\`` are ever escaped, non-ASCII characters
written as UTF-8 (not ``\\u`` escapes), integers only (0 ≤ n < 2**53, no
floats, no exponent), ``true``/``false`` only where a field is boolean, no
``null``. Binary values are base64url without padding. Arrays whose order
carries no meaning are sorted and duplicate-free (members and revocations by
``serial``, groups by ``group_id``, lists of IDs and roles by value).

A signed document is a JSON object with one extra field ``sig``: the Ed25519
signature (base64url, 64 bytes) made with :func:`nullgis_core.signing.sign`
over the canonical encoding of the same object without ``sig``. Parsers
accept only the canonical encoding, so every document has exactly one byte
representation and one digest. Unknown fields and unknown versions are
rejected: v2 has no optional extensions, a new field needs ``v: 3``.

Version 2 (nullgis-core 0.19.0) moved the relay address from each
certificate to the directory: ``relays`` lists one to :data:`MAX_RELAYS`
relays of the organisation, the first is the primary and the order is the
priority (this array is not sorted). Every member has a mailbox on each of
them. Changing the relays is one new directory; no certificate is reissued.
Version 1 documents are rejected
(:class:`~nullgis_core.errors.UnsupportedOrgDocument`).

Trust rules
-----------

* A directory is accepted only if its signature and the signature of every
  certificate in it verify with the pinned organisation key, every
  certificate names this organisation as ``org_id`` and ``issuer``, no
  revoked serial is listed as a member, and no public key belongs to two
  different ``member_id`` values.
* Updates (:func:`verify_update`): a lower version is rejected
  (:class:`~nullgis_core.errors.DirectoryRollback`), the same version must be
  byte-identical (:class:`~nullgis_core.errors.DirectoryConflict`), and a
  certificate revoked in the known directory may not return as a member.
* An expired directory (``expires_at`` passed) is still used: the client
  warns but keeps working. Only revocation blocks. A certificate past
  ``not_after`` keeps working for :data:`CERT_GRACE_PERIOD` with a warning
  (:attr:`CertStatus.EXPIRED`), then counts as unconfirmed
  (:attr:`CertStatus.LAPSED`).
* Group sending rights (``senders``) are enforced by the *recipient*
  (:meth:`Directory.check_group_sender`); the relay is not trusted with them.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Sequence
from urllib.parse import urlsplit

from nacl.exceptions import CryptoError
from nacl.public import Box, PrivateKey, PublicKey, SealedBox
from nacl.signing import SigningKey, VerifyKey

from . import signing
from ._codec import b64url_decode, b64url_encode, check_relay_url, fingerprint_hex, org_id_for_key
from .errors import (
    DirectoryConflict,
    DirectoryRollback,
    GroupPermissionError,
    InvalidOrgDocument,
    OrgVerificationError,
    SignatureError,
    UnsupportedOrgDocument,
)

VERSION = 2

CONTEXT_CERT = "org-cert"
CONTEXT_DIRECTORY = "org-directory"
CONTEXT_ENROLL = "org-enroll"

ROLE_ADMIN = "admin"
ROLE_MEMBER = "member"
ROLES = (ROLE_ADMIN, ROLE_MEMBER)

REVOCATION_REASONS = (
    "device_replaced",
    "key_compromise",
    "left_organization",
    "lost_device",
    "other",
)

ID_SIZE = 16                     # serial, member_id, group_id, invitation token
KEY_SIZE = 32
MAX_INT = 2**53 - 1              # JSON integers every implementation reads exactly

MAX_NAME_CHARS = 128             # member name, title, group name
MAX_ORG_NAME_CHARS = 200
MAX_RELAYS = 3                   # relays of one organisation (directory ``relays``)
MAX_CERT_BYTES = 8 * 1024
MAX_DIRECTORY_BYTES = 8 * 1024 * 1024
MAX_REQUEST_BYTES = 8 * 1024

CLOCK_SKEW = 10 * 60             # seconds a "not before" may be ahead of us
CERT_GRACE_PERIOD = 30 * 24 * 60 * 60

_REQUEST_MAGIC = b"NGR1"
_REQUEST_VERSION = 1
_BOX_PROOF_LABEL = b"nullgis:org-enroll:box-proof:v1:"
_CONFIRMATION_LABEL = b"nullgis:org-enroll:confirmation-code:v2"

_KIND_JOIN = "join"
_KIND_RENEW = "renew"


# ─────────────────────────────────────────────────────────────────
# Canonical JSON
# ─────────────────────────────────────────────────────────────────

def _bad(message: str = "Dokument organizacji jest nieprawidłowy.") -> InvalidOrgDocument:
    return InvalidOrgDocument(message)


def _check_value(value: object) -> None:
    """Refuse anything outside the canonical subset (recursively)."""
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if not 0 <= value <= MAX_INT:
            raise _bad()
        return
    if isinstance(value, str):
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
            raise _bad()
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:   # lone surrogate
            raise _bad() from exc
        return
    if isinstance(value, list):
        for item in value:
            _check_value(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise _bad()
            _check_value(key)
            _check_value(item)
        return
    raise _bad()    # float, None, anything else


def canonical_json(value: object) -> bytes:
    """Canonical encoding of ``value`` (see the module docstring)."""
    _check_value(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _parse_canonical(text: str | bytes, max_bytes: int) -> dict:
    """Parse a document and require that it is already canonical."""
    if isinstance(text, str):
        try:
            raw = text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise _bad() from exc
    elif isinstance(text, (bytes, bytearray, memoryview)):
        raw = bytes(text)
    else:
        raise _bad()
    if len(raw) > max_bytes:
        raise _bad("Dokument organizacji jest za duży.")
    # Every decode error must become InvalidOrgDocument: callers (a mailbox
    # loop, for example) treat anything else as a bug and retry forever.
    # ValueError covers UnicodeDecodeError, JSONDecodeError and the
    # int-string length limit of Python 3.11+ (an integer literal over 4300
    # digits); RecursionError covers deep nesting.
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise _bad() from exc
    if not isinstance(data, dict):
        raise _bad()
    # Re-encoding also rejects duplicate keys (json keeps the last one, so
    # the bytes differ), floats, NaN and Infinity (_check_value).
    try:
        encoded = canonical_json(data)
    except (ValueError, RecursionError) as exc:
        raise _bad() from exc
    if encoded != raw:
        raise _bad("Dokument organizacji nie jest w postaci kanonicznej.")
    return data


# ─────────────────────────────────────────────────────────────────
# Field readers
# ─────────────────────────────────────────────────────────────────

def _fields(data: dict, required: Iterable[str], optional: Iterable[str] = ()) -> None:
    required = set(required)
    allowed = required | set(optional)
    keys = set(data)
    if not required <= keys or not keys <= allowed:
        raise _bad()


def _version(data: dict, expected: int = VERSION) -> None:
    """Check ``v`` before the fields: a document of another version has
    other fields, and the reader should learn about the version. Group
    documents (:mod:`nullgis_core.group`) pass their own ``expected``."""
    v = data.get("v")
    if not isinstance(v, int) or isinstance(v, bool) or v < 1:
        raise _bad()
    if v > expected:
        raise UnsupportedOrgDocument(
            f"Dokument organizacji w wersji {v}; obsługiwana jest tylko {expected}. "
            "Zaktualizuj aplikację."
        )
    if v < expected:
        raise UnsupportedOrgDocument(
            f"Dokument organizacji w starym formacie (wersja {v}) nie jest już "
            "obsługiwany; organizację trzeba założyć od nowa."
        )


def _int(value: object, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= MAX_INT:
        raise _bad()
    return value


def _bool(value: object) -> bool:
    if not isinstance(value, bool):
        raise _bad()
    return value


def _bin(value: object, size: int) -> bytes:
    try:
        return b64url_decode(value, size)
    except ValueError as exc:
        raise _bad() from exc


def _text(value: object, max_chars: int) -> str:
    if not isinstance(value, str) or not value or len(value) > max_chars:
        raise _bad()
    if value != value.strip():
        raise _bad()
    return value


def _sorted_unique(values: Sequence, key=lambda item: item) -> None:
    keys = [key(item) for item in values]
    if any(a >= b for a, b in zip(keys, keys[1:])):
        raise _bad("Lista w dokumencie organizacji nie jest posortowana albo ma duplikaty.")


def _id_list(value: object) -> tuple[bytes, ...]:
    if not isinstance(value, list) or not value:
        raise _bad()
    if not all(isinstance(item, str) for item in value):
        raise _bad()
    _sorted_unique(value)
    return tuple(_bin(item, ID_SIZE) for item in value)


def _split_signature(data: dict) -> tuple[dict, bytes]:
    body = dict(data)
    sig = _bin(body.pop("sig", None), signing.SIGNATURE_SIZE)
    return body, sig


def _verify(verify_key: VerifyKey, context: str, body: dict, sig: bytes, what: str) -> None:
    try:
        signing.verify(verify_key, context, canonical_json(body), sig)
    except SignatureError as exc:
        raise OrgVerificationError(f"Podpis {what} się nie zgadza.") from exc


def _sign(signing_key: SigningKey, context: str, body: dict) -> dict:
    signed = dict(body)
    signed["sig"] = b64url_encode(signing.sign(signing_key, context, canonical_json(body)))
    return signed


def _verify_key(org_key: VerifyKey | bytes | str) -> VerifyKey:
    """Accept the pinned organisation key as VerifyKey, raw bytes or base64url."""
    if isinstance(org_key, VerifyKey):
        return org_key
    if isinstance(org_key, str):
        try:
            org_key = b64url_decode(org_key, KEY_SIZE)
        except ValueError as exc:
            raise ValueError("organisation key must be base64url of 32 bytes") from exc
    if isinstance(org_key, (bytes, bytearray)) and len(org_key) == KEY_SIZE:
        return VerifyKey(bytes(org_key))
    raise ValueError("organisation key must be 32 bytes")


def _now(now: float | None) -> int:
    return int(time.time() if now is None else now)


def _box_key_bytes(value: PublicKey | bytes | str) -> bytes:
    """X25519 public key from PublicKey, raw bytes or standard base64."""
    if isinstance(value, PublicKey):
        return bytes(value)
    if isinstance(value, str):
        try:
            raw = base64.b64decode(value.encode("ascii"), validate=True)
        except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
            raise ValueError("public key must be standard base64 of 32 bytes") from exc
        if len(raw) != KEY_SIZE or base64.b64encode(raw).decode("ascii") != value:
            raise ValueError("public key must be standard base64 of 32 bytes")
        return raw
    if isinstance(value, (bytes, bytearray)) and len(value) == KEY_SIZE:
        return bytes(value)
    raise ValueError("public key must be 32 bytes")


# ─────────────────────────────────────────────────────────────────
# Organisation key
# ─────────────────────────────────────────────────────────────────

def generate_org_key() -> SigningKey:
    """A new random organisation key (independent of any device identity)."""
    return SigningKey.generate()


def org_id(org_key: VerifyKey | bytes | str) -> str:
    """Organisation ID: base64url of SHA-256 over the raw organisation key."""
    return org_id_for_key(bytes(_verify_key(org_key)))


def org_fingerprint(org_key: VerifyKey | bytes | str) -> str:
    """The fingerprint people compare before joining (16 groups of 4 hex).

    It is the hex form of the same SHA-256 as :func:`org_id`.
    """
    return fingerprint_hex(bytes(_verify_key(org_key)))


def new_id() -> bytes:
    """A random 16-byte serial, member ID, group ID or invitation token."""
    return os.urandom(ID_SIZE)


# ─────────────────────────────────────────────────────────────────
# Certificate
# ─────────────────────────────────────────────────────────────────

class CertStatus(Enum):
    """Validity of a certificate at a given time (revocation aside)."""

    VALID = "valid"
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    """Past ``not_after`` but within :data:`CERT_GRACE_PERIOD`: still a
    confirmed member, the client warns."""
    LAPSED = "lapsed"
    """Past the grace period: no longer confirmed by the organisation."""

    @property
    def active(self) -> bool:
        """Whether the certificate still confirms its holder."""
        return self in (CertStatus.VALID, CertStatus.EXPIRED)


@dataclass(frozen=True)
class Certificate:
    """A member certificate signed by the organisation key."""

    org_id: str
    serial: bytes
    member_id: bytes
    name: str
    role: str
    box_key: bytes
    sign_key: bytes
    issued_at: int
    not_before: int
    not_after: int
    issuer: str
    title: str = ""
    signature: bytes = field(default=b"", repr=False)

    @property
    def box_key_b64(self) -> str:
        """The X25519 key in standard base64, as used for contacts."""
        return base64.b64encode(self.box_key).decode("ascii")

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    def status(self, now: float | None = None) -> CertStatus:
        t = _now(now)
        if t + CLOCK_SKEW < self.not_before:
            return CertStatus.NOT_YET_VALID
        if t <= self.not_after:
            return CertStatus.VALID
        if t <= self.not_after + CERT_GRACE_PERIOD:
            return CertStatus.EXPIRED
        return CertStatus.LAPSED

    def to_dict(self) -> dict:
        body = self._body()
        body["sig"] = b64url_encode(self.signature)
        return body

    def to_json(self) -> str:
        """Canonical JSON, the body of an ``ORG_CERTIFICATE`` message."""
        return canonical_json(self.to_dict()).decode("utf-8")

    def _body(self) -> dict:
        body = {
            "v": VERSION,
            "org_id": self.org_id,
            "serial": b64url_encode(self.serial),
            "member_id": b64url_encode(self.member_id),
            "name": self.name,
            "role": self.role,
            "box_key": b64url_encode(self.box_key),
            "sign_key": b64url_encode(self.sign_key),
            "issued_at": self.issued_at,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "issuer": self.issuer,
        }
        if self.title:
            body["title"] = self.title
        return body


_CERT_FIELDS = ("v", "org_id", "serial", "member_id", "name", "role", "box_key",
                "sign_key", "issued_at", "not_before", "not_after",
                "issuer", "sig")


def _cert_from_dict(data: object) -> Certificate:
    if not isinstance(data, dict):
        raise _bad()
    _version(data)
    _fields(data, _CERT_FIELDS, ("title",))
    org = data["org_id"]
    _bin(org, 32)
    role = data["role"]
    if role not in ROLES:
        raise _bad()
    not_before = _int(data["not_before"])
    not_after = _int(data["not_after"])
    if not_after <= not_before:
        raise _bad()
    issuer = data["issuer"]
    _bin(issuer, 32)
    return Certificate(
        org_id=org,
        serial=_bin(data["serial"], ID_SIZE),
        member_id=_bin(data["member_id"], ID_SIZE),
        name=_text(data["name"], MAX_NAME_CHARS),
        role=role,
        title=_text(data["title"], MAX_NAME_CHARS) if "title" in data else "",
        box_key=_bin(data["box_key"], KEY_SIZE),
        sign_key=_bin(data["sign_key"], KEY_SIZE),
        issued_at=_int(data["issued_at"]),
        not_before=not_before,
        not_after=not_after,
        issuer=issuer,
        signature=_bin(data["sig"], signing.SIGNATURE_SIZE),
    )


def _verify_cert(cert: Certificate, key: VerifyKey, expected_org: str) -> None:
    if cert.org_id != expected_org:
        raise OrgVerificationError("Certyfikat należy do innej organizacji.")
    # v2, like v1, has a single issuer, the organisation key. The field exists so that
    # delegated issuers can be added later without a format change.
    if cert.issuer != expected_org:
        raise OrgVerificationError("Certyfikat wystawił nieznany wystawca.")
    _verify(key, CONTEXT_CERT, cert._body(), cert.signature, "certyfikatu")


def issue_certificate(
    org_signing_key: SigningKey,
    *,
    member_id: bytes,
    name: str,
    role: str,
    box_key: PublicKey | bytes | str,
    sign_key: VerifyKey | bytes | str,
    not_after: int,
    title: str = "",
    serial: bytes | None = None,
    issued_at: int | None = None,
    not_before: int | None = None,
) -> Certificate:
    """Sign a member certificate (administrator side).

    ``sign_key`` is the member's Ed25519 key, as a VerifyKey, raw bytes or the
    standard base64 of :func:`nullgis_core.signing.encode_verify_key`.
    ``serial`` defaults to a new random value, ``issued_at`` and
    ``not_before`` to now.

    :raises InvalidOrgDocument: a field breaks the format rules.
    """
    oid = org_id(org_signing_key.verify_key)
    if isinstance(sign_key, VerifyKey):
        sign_raw = bytes(sign_key)
    elif isinstance(sign_key, str):
        try:
            sign_raw = bytes(signing.decode_verify_key(sign_key))
        except SignatureError as exc:
            raise _bad() from exc
    else:
        sign_raw = bytes(sign_key)
    now = _now(issued_at)
    try:
        box_raw = _box_key_bytes(box_key)
    except ValueError as exc:
        raise _bad() from exc
    cert = Certificate(
        org_id=oid,
        serial=serial if serial is not None else new_id(),
        member_id=bytes(member_id),
        name=name,
        role=role,
        title=title,
        box_key=box_raw,
        sign_key=sign_raw,
        issued_at=now,
        not_before=now if not_before is None else not_before,
        not_after=not_after,
        issuer=oid,
    )
    body = cert._body()
    signed = _sign(org_signing_key, CONTEXT_CERT, body)
    # Round-trip through the parser: whatever is issued must also verify.
    return parse_certificate(canonical_json(signed), org_signing_key.verify_key)


def parse_certificate(text: str | bytes, org_key: VerifyKey | bytes | str) -> Certificate:
    """Parse a certificate and verify it against the pinned organisation key.

    This does not check validity dates or revocation: use
    :meth:`Certificate.status` and the current :class:`Directory`.

    :raises InvalidOrgDocument: malformed or not canonical.
    :raises OrgVerificationError: another organisation or a bad signature.
    """
    key = _verify_key(org_key)
    cert = _cert_from_dict(_parse_canonical(text, MAX_CERT_BYTES))
    _verify_cert(cert, key, org_id(key))
    return cert


# ─────────────────────────────────────────────────────────────────
# Directory
# ─────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Revocation:
    serial: bytes
    revoked_at: int
    reason: str

    def to_dict(self) -> dict:
        return {"serial": b64url_encode(self.serial), "revoked_at": self.revoked_at,
                "reason": self.reason}


@dataclass(frozen=True)
class GroupSenders:
    """Who may write to a group: anyone with one of ``roles``, or one of
    ``members``. A group without ``senders`` lets each of its members write."""

    roles: tuple[str, ...] = ()
    members: tuple[bytes, ...] = ()

    def to_dict(self) -> dict:
        out: dict = {}
        if self.roles:
            out["roles"] = sorted(self.roles)
        if self.members:
            out["members"] = sorted(b64url_encode(m) for m in self.members)
        return out


@dataclass(frozen=True)
class Group:
    """A group defined in the directory.

    ``all_members`` (``"all": true``) covers every active member without a
    list; otherwise ``members`` lists member IDs. IDs, not keys: a key change
    needs no group change, and a revoked certificate simply drops out.
    """

    group_id: bytes
    name: str
    members: tuple[bytes, ...] = ()
    all_members: bool = False
    senders: GroupSenders | None = None

    def to_dict(self) -> dict:
        out: dict = {"group_id": b64url_encode(self.group_id), "name": self.name}
        if self.all_members:
            out["all"] = True
        else:
            out["members"] = sorted(b64url_encode(m) for m in self.members)
        if self.senders is not None:
            out["senders"] = self.senders.to_dict()
        return out


@dataclass(frozen=True)
class Policy:
    allow_external_contacts: bool = True

    def to_dict(self) -> dict:
        return {"allow_external_contacts": self.allow_external_contacts}


@dataclass(frozen=True)
class Directory:
    """A verified organisation directory."""

    org_id: str
    org_name: str
    relays: tuple[str, ...]
    """The organisation's relays, primary first (order = priority)."""
    version: int
    issued_at: int
    expires_at: int
    policy: Policy
    members: tuple[Certificate, ...]
    revoked: tuple[Revocation, ...]
    groups: tuple[Group, ...]
    signature: bytes = field(default=b"", repr=False)

    # ── serialisation ──

    def _body(self) -> dict:
        return {
            "v": VERSION,
            "org_id": self.org_id,
            "org_name": self.org_name,
            "relays": list(self.relays),
            "version": self.version,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "policy": self.policy.to_dict(),
            "members": [c.to_dict() for c in self.members],
            "revoked": [r.to_dict() for r in self.revoked],
            "groups": [g.to_dict() for g in self.groups],
        }

    def to_json(self) -> str:
        """Canonical JSON, as stored on the relay."""
        body = self._body()
        body["sig"] = b64url_encode(self.signature)
        return canonical_json(body).decode("utf-8")

    @property
    def digest(self) -> bytes:
        """SHA-256 of the canonical encoding (compares two directories)."""
        return hashlib.sha256(self.to_json().encode("utf-8")).digest()

    # ── queries ──

    @property
    def primary_relay(self) -> str:
        """The first relay: the default for invitations."""
        return self.relays[0]

    def is_expired(self, now: float | None = None) -> bool:
        """``expires_at`` has passed: warn, but keep using the directory."""
        return _now(now) > self.expires_at

    def certificate(self, serial: bytes) -> Certificate | None:
        for cert in self.members:
            if cert.serial == serial:
                return cert
        return None

    def is_revoked(self, serial: bytes) -> bool:
        return any(r.serial == serial for r in self.revoked)

    def certificates_for(self, member_id: bytes) -> tuple[Certificate, ...]:
        return tuple(c for c in self.members if c.member_id == member_id)

    def find_by_box_key(self, box_key: PublicKey | bytes | str) -> Certificate | None:
        """The newest certificate for an X25519 key (raw, PublicKey or
        standard base64), or ``None`` if the key is not a member's."""
        raw = _box_key_bytes(box_key)
        found = [c for c in self.members if c.box_key == raw]
        return max(found, key=lambda c: (c.issued_at, c.serial)) if found else None

    def active_members(self, now: float | None = None) -> tuple[Certificate, ...]:
        """Certificates that currently confirm their holders."""
        t = _now(now)
        return tuple(c for c in self.members if c.status(t).active)

    def group(self, group_id: bytes) -> Group | None:
        for group in self.groups:
            if group.group_id == group_id:
                return group
        return None

    def group_recipients(self, group_id: bytes, now: float | None = None) -> tuple[Certificate, ...]:
        """Active certificates of a group's members: one per device (X25519
        key), the newest by ``(issued_at, serial)`` if a device has several."""
        group = self.group(group_id)
        if group is None:
            raise GroupPermissionError("Nieznana grupa.")
        active = self.active_members(now)
        if not group.all_members:
            wanted = set(group.members)
            active = tuple(c for c in active if c.member_id in wanted)
        # One certificate per X25519 key: a directory may still hold the old
        # certificate of a renewed device, and both would otherwise get a
        # copy. Keep the newest, as find_by_box_key does.
        newest: dict[bytes, Certificate] = {}
        for cert in active:
            kept = newest.get(cert.box_key)
            if kept is None or (cert.issued_at, cert.serial) > (kept.issued_at, kept.serial):
                newest[cert.box_key] = cert
        return tuple(c for c in active if newest[c.box_key] is c)

    def check_group_sender(self, group_id: bytes, sender_box_key: PublicKey | bytes | str,
                           now: float | None = None) -> Certificate:
        """Check that a sender may write to a group (recipient side).

        The sender is identified by the X25519 key that sealed the envelope.

        :returns: the sender's certificate.
        :raises GroupPermissionError: unknown group, the sender has no active
            certificate, or ``senders`` (or, without it, group membership)
            does not include them.
        """
        group = self.group(group_id)
        if group is None:
            raise GroupPermissionError("Nieznana grupa.")
        cert = self.find_by_box_key(sender_box_key)
        if cert is None or not cert.status(now).active:
            raise GroupPermissionError(
                f"Odrzucono wiadomość do grupy {group.name}: nadawca nie jest "
                "aktywnym członkiem organizacji."
            )
        if group.senders is None:
            allowed = group.all_members or cert.member_id in group.members
        else:
            allowed = (cert.role in group.senders.roles
                       or cert.member_id in group.senders.members)
        if not allowed:
            raise GroupPermissionError(
                f"Odrzucono wiadomość do grupy {group.name} od {cert.name}: "
                "brak uprawnień do pisania."
            )
        return cert


_DIRECTORY_FIELDS = ("v", "org_id", "org_name", "relays", "version", "issued_at",
                     "expires_at", "policy", "members", "revoked", "groups", "sig")


def _relay_key(url: str) -> str:
    """One spelling per relay: scheme, lower-case host, port, path without
    a trailing slash."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return f"{parts.scheme}://{(parts.hostname or '').lower()}:{port}{parts.path.rstrip('/')}"


def _relay_list(value: object) -> tuple[str, ...]:
    """``relays``: 1 to MAX_RELAYS valid URLs, no duplicates, order kept."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_RELAYS:
        raise _bad()
    relays = []
    for item in value:
        url = check_relay_url(item, InvalidOrgDocument, required=True)
        if url != item:
            raise _bad()      # surrounding whitespace
        relays.append(url)
    # Two spellings of one relay would double the traffic to it.
    keys = [_relay_key(url) for url in relays]
    if len(set(keys)) != len(keys):
        raise _bad("Ten sam relay jest na liście dwa razy.")
    return tuple(relays)


def _revocation_from_dict(data: object) -> Revocation:
    if not isinstance(data, dict):
        raise _bad()
    _fields(data, ("serial", "revoked_at", "reason"))
    if data["reason"] not in REVOCATION_REASONS:
        raise _bad()
    return Revocation(_bin(data["serial"], ID_SIZE), _int(data["revoked_at"]), data["reason"])


def _group_from_dict(data: object) -> Group:
    if not isinstance(data, dict):
        raise _bad()
    _fields(data, ("group_id", "name"), ("members", "all", "senders"))
    if ("members" in data) == ("all" in data):
        raise _bad()
    if "all" in data and data["all"] is not True:
        raise _bad()
    senders = None
    if "senders" in data:
        raw = data["senders"]
        if not isinstance(raw, dict) or not raw:
            raise _bad()
        _fields(raw, (), ("roles", "members"))
        roles: tuple[str, ...] = ()
        if "roles" in raw:
            value = raw["roles"]
            if (not isinstance(value, list) or not value
                    or not all(isinstance(r, str) and r in ROLES for r in value)):
                raise _bad()
            _sorted_unique(value)
            roles = tuple(value)
        members = _id_list(raw["members"]) if "members" in raw else ()
        senders = GroupSenders(roles=roles, members=members)
    return Group(
        group_id=_bin(data["group_id"], ID_SIZE),
        name=_text(data["name"], MAX_NAME_CHARS),
        members=_id_list(data["members"]) if "members" in data else (),
        all_members="all" in data,
        senders=senders,
    )


def _directory_from_dict(data: dict) -> Directory:
    _version(data)
    _fields(data, _DIRECTORY_FIELDS)
    _bin(data["org_id"], 32)
    issued_at = _int(data["issued_at"])
    expires_at = _int(data["expires_at"])
    if expires_at <= issued_at:
        raise _bad()
    policy = data["policy"]
    if not isinstance(policy, dict):
        raise _bad()
    _fields(policy, ("allow_external_contacts",))
    members, revoked, groups = data["members"], data["revoked"], data["groups"]
    if not all(isinstance(x, list) for x in (members, revoked, groups)):
        raise _bad()
    certs = tuple(_cert_from_dict(m) for m in members)
    revs = tuple(_revocation_from_dict(r) for r in revoked)
    grps = tuple(_group_from_dict(g) for g in groups)
    _sorted_unique(certs, key=lambda c: b64url_encode(c.serial))
    _sorted_unique(revs, key=lambda r: b64url_encode(r.serial))
    _sorted_unique(grps, key=lambda g: b64url_encode(g.group_id))
    return Directory(
        org_id=data["org_id"],
        org_name=_text(data["org_name"], MAX_ORG_NAME_CHARS),
        relays=_relay_list(data["relays"]),
        version=_int(data["version"], 1),
        issued_at=issued_at,
        expires_at=expires_at,
        policy=Policy(_bool(policy["allow_external_contacts"])),
        members=certs,
        revoked=revs,
        groups=grps,
        signature=_bin(data["sig"], signing.SIGNATURE_SIZE),
    )


def _check_directory(directory: Directory, key: VerifyKey) -> None:
    expected = org_id(key)
    if directory.org_id != expected:
        raise OrgVerificationError("Katalog należy do innej organizacji.")
    _verify(key, CONTEXT_DIRECTORY, directory._body(), directory.signature, "katalogu")
    for cert in directory.members:
        _verify_cert(cert, key, expected)
    revoked = {r.serial for r in directory.revoked}
    if any(c.serial in revoked for c in directory.members):
        raise OrgVerificationError("Katalog zawiera unieważniony certyfikat.")
    # A key identifies one person: the same X25519 or Ed25519 key under two
    # member IDs, or one X25519 key paired with two signing keys, would let
    # one person's messages be attributed to another.
    box_owner: dict[bytes, bytes] = {}
    sign_owner: dict[bytes, bytes] = {}
    box_sign: dict[bytes, bytes] = {}
    for cert in directory.members:
        if box_owner.setdefault(cert.box_key, cert.member_id) != cert.member_id:
            raise OrgVerificationError("Ten sam klucz należy do dwóch osób w katalogu.")
        if sign_owner.setdefault(cert.sign_key, cert.member_id) != cert.member_id:
            raise OrgVerificationError("Ten sam klucz podpisu należy do dwóch osób w katalogu.")
        if box_sign.setdefault(cert.box_key, cert.sign_key) != cert.sign_key:
            raise OrgVerificationError("Klucz urządzenia ma w katalogu dwa różne klucze podpisu.")


def sign_directory(
    org_signing_key: SigningKey,
    *,
    org_name: str,
    relays: Sequence[str],
    version: int,
    expires_at: int,
    members: Iterable[Certificate],
    revoked: Iterable[Revocation] = (),
    groups: Iterable[Group] = (),
    policy: Policy = Policy(),
    issued_at: int | None = None,
) -> Directory:
    """Build and sign a directory (administrator side).

    ``relays`` keeps its order (primary first). Other lists are sorted here;
    the result is verified exactly as a client would,
    so the administrator cannot publish a directory clients will refuse.

    :raises InvalidOrgDocument: a field breaks the format rules.
    :raises OrgVerificationError: a rule of the directory is broken (for
        example a revoked certificate still listed, a key used twice).
    """
    def _serial(item) -> str:
        return b64url_encode(item.serial)

    body = Directory(
        org_id=org_id(org_signing_key.verify_key),
        org_name=org_name,
        relays=tuple(relays),
        version=version,
        issued_at=_now(issued_at),
        expires_at=expires_at,
        policy=policy,
        members=tuple(sorted(members, key=_serial)),
        revoked=tuple(sorted(revoked, key=_serial)),
        groups=tuple(sorted(groups, key=lambda g: b64url_encode(g.group_id))),
    )._body()
    signed = _sign(org_signing_key, CONTEXT_DIRECTORY, body)
    return parse_directory(canonical_json(signed), org_signing_key.verify_key)


def parse_directory(text: str | bytes, org_key: VerifyKey | bytes | str) -> Directory:
    """Parse and fully verify a directory against the pinned organisation key.

    :raises InvalidOrgDocument: malformed, not canonical, too large.
    :raises OrgVerificationError: see the module docstring, "Trust rules".
    """
    key = _verify_key(org_key)
    directory = _directory_from_dict(_parse_canonical(text, MAX_DIRECTORY_BYTES))
    _check_directory(directory, key)
    return directory


# ─────────────────────────────────────────────────────────────────
# Directory updates and events
# ─────────────────────────────────────────────────────────────────

class EventKind(Enum):
    """What changed between two directories (for the key change log)."""

    MEMBER_ADDED = "member_added"
    """A ``member_id`` that had no certificate before."""
    KEY_ADDED = "key_added"
    """A new key for an existing member (new device or new key). The old
    certificate may stay (second device) or be revoked (replacement)."""
    CERT_RENEWED = "cert_renewed"
    """A new certificate for a key the member already had."""
    NAME_CHANGED = "name_changed"
    TITLE_CHANGED = "title_changed"
    ROLE_CHANGED = "role_changed"
    CERT_REVOKED = "cert_revoked"
    CERT_REMOVED = "cert_removed"
    """A certificate left the directory without being revoked (normally an
    expired one cleaned up by the administrator)."""
    MEMBER_REMOVED = "member_removed"
    """The member has no certificate left."""
    GROUP_ADDED = "group_added"
    GROUP_CHANGED = "group_changed"
    GROUP_REMOVED = "group_removed"
    POLICY_CHANGED = "policy_changed"
    ORG_NAME_CHANGED = "org_name_changed"
    RELAYS_CHANGED = "relays_changed"
    """The list of relays or their order changed."""


@dataclass(frozen=True)
class DirectoryEvent:
    kind: EventKind
    member_id: bytes | None = None
    serial: bytes | None = None
    group_id: bytes | None = None


@dataclass(frozen=True)
class DirectoryUpdate:
    """Result of :func:`verify_update`."""

    directory: Directory
    changed: bool
    events: tuple[DirectoryEvent, ...] = ()


def diff_directories(old: Directory | None, new: Directory) -> tuple[DirectoryEvent, ...]:
    """Events that turn ``old`` into ``new``, in a fixed order: certificate
    events by serial, then revocations, removals, groups, policy, name,
    relays.

    With ``old=None`` (first directory) only additions are reported.
    """
    events: list[DirectoryEvent] = []
    old_certs = {c.serial: c for c in old.members} if old else {}
    new_certs = {c.serial: c for c in new.members}
    old_by_member: dict[bytes, list[Certificate]] = {}
    for cert in old_certs.values():
        old_by_member.setdefault(cert.member_id, []).append(cert)
    seen_new_members: set[bytes] = set()

    for serial in sorted(new_certs, key=b64url_encode):
        if serial in old_certs:
            continue
        cert = new_certs[serial]
        m = cert.member_id
        before = old_by_member.get(m, [])
        if not before:
            kind = EventKind.KEY_ADDED if m in seen_new_members else EventKind.MEMBER_ADDED
            seen_new_members.add(m)
            events.append(DirectoryEvent(kind, member_id=m, serial=serial))
            continue
        if any(c.box_key == cert.box_key for c in before):
            events.append(DirectoryEvent(EventKind.CERT_RENEWED, member_id=m, serial=serial))
        else:
            events.append(DirectoryEvent(EventKind.KEY_ADDED, member_id=m, serial=serial))
        latest = max(before, key=lambda c: (c.issued_at, c.serial))
        for attr, kind in (("name", EventKind.NAME_CHANGED),
                           ("title", EventKind.TITLE_CHANGED),
                           ("role", EventKind.ROLE_CHANGED)):
            if getattr(latest, attr) != getattr(cert, attr):
                events.append(DirectoryEvent(kind, member_id=m, serial=serial))

    if old is not None:
        old_revoked = {r.serial for r in old.revoked}
        for rev in new.revoked:
            if rev.serial not in old_revoked:
                holder = old_certs.get(rev.serial)
                events.append(DirectoryEvent(
                    EventKind.CERT_REVOKED, serial=rev.serial,
                    member_id=holder.member_id if holder else None))
        new_revoked = {r.serial for r in new.revoked}
        for serial in sorted(old_certs, key=b64url_encode):
            if serial not in new_certs and serial not in new_revoked:
                events.append(DirectoryEvent(EventKind.CERT_REMOVED, serial=serial,
                                             member_id=old_certs[serial].member_id))
        new_members = {c.member_id for c in new.members}
        for m in sorted(old_by_member, key=b64url_encode):
            if m not in new_members:
                events.append(DirectoryEvent(EventKind.MEMBER_REMOVED, member_id=m))

    old_groups = {g.group_id: g for g in old.groups} if old else {}
    new_groups = {g.group_id: g for g in new.groups}
    for gid in sorted(set(old_groups) | set(new_groups), key=b64url_encode):
        if gid not in old_groups:
            events.append(DirectoryEvent(EventKind.GROUP_ADDED, group_id=gid))
        elif gid not in new_groups:
            events.append(DirectoryEvent(EventKind.GROUP_REMOVED, group_id=gid))
        elif old_groups[gid] != new_groups[gid]:
            events.append(DirectoryEvent(EventKind.GROUP_CHANGED, group_id=gid))

    if old is not None:
        if old.policy != new.policy:
            events.append(DirectoryEvent(EventKind.POLICY_CHANGED))
        if old.org_name != new.org_name:
            events.append(DirectoryEvent(EventKind.ORG_NAME_CHANGED))
        if old.relays != new.relays:
            events.append(DirectoryEvent(EventKind.RELAYS_CHANGED))
    return tuple(events)


def verify_update(previous: Directory | None, text: str | bytes,
                  org_key: VerifyKey | bytes | str) -> DirectoryUpdate:
    """Verify a directory fetched from the relay against the one already held.

    :param previous: the last accepted directory, or ``None`` on first fetch.
    :raises DirectoryRollback: older version than ``previous``.
    :raises DirectoryConflict: same version with different content, or a
        certificate revoked in ``previous`` listed as a member again.
    :raises OrgVerificationError: any rule of :func:`parse_directory`, or
        another organisation than ``previous``.
    """
    new = parse_directory(text, org_key)
    if previous is None:
        return DirectoryUpdate(new, True, diff_directories(None, new))
    if previous.org_id != new.org_id:
        raise OrgVerificationError("Katalog należy do innej organizacji.")
    if new.version < previous.version:
        raise DirectoryRollback(previous.version, new.version)
    if new.version == previous.version:
        if not hmac.compare_digest(new.digest, previous.digest):
            raise DirectoryConflict(
                f"Dwa różne katalogi organizacji mają tę samą wersję ({new.version})."
            )
        return DirectoryUpdate(previous, False)
    revoked_before = {r.serial for r in previous.revoked}
    if any(c.serial in revoked_before for c in new.members):
        raise DirectoryConflict("Katalog przywraca unieważniony certyfikat.")
    return DirectoryUpdate(new, True, diff_directories(previous, new))


# ─────────────────────────────────────────────────────────────────
# Enrolment: join and renewal requests
# ─────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class EnrolmentRequest:
    """A verified join or renewal request (administrator side).

    ``token`` is set for a join request, ``serial`` (the certificate being
    renewed) for a renewal request.
    """

    kind: str
    org_id: str
    box_key: bytes
    sign_key: bytes
    name: str
    created_at: int
    token: bytes | None = None
    serial: bytes | None = None
    #: The code both sides show for a join request (``None`` for renewal),
    #: computed with the administrator's key when the request is opened.
    confirmation_code: str | None = None

    @property
    def is_join(self) -> bool:
        return self.kind == _KIND_JOIN

    @property
    def box_key_b64(self) -> str:
        return base64.b64encode(self.box_key).decode("ascii")


def confirmation_code(private_key: PrivateKey, *, org_id_value: str, token: bytes,
                      admin_key: PublicKey | bytes | str) -> str:
    """Six-digit code, ``"482-913"``, that the new member shows for its join
    request (the administrator gets the same code in
    :attr:`EnrolmentRequest.confirmation_code`).

    :param private_key: the new device's X25519 key (the one the request was
        made with).
    :param admin_key: the administrator's X25519 key from the invitation.

    The code covers the X25519 shared key of the device and the administrator,
    so nobody else can compute it in advance: someone who has the invitation
    and the device's public keys cannot search for keys of their own that give
    the same code. Format: :func:`_confirmation_code`.
    """
    sign_key = bytes(signing.derive_signing_key(private_key).verify_key)
    box = Box(private_key, PublicKey(_box_key_bytes(admin_key)))
    return _confirmation_code(box, b64url_decode(org_id_value, 32), bytes(token),
                              bytes(private_key.public_key), sign_key)


def _confirmation_code(box: Box, raw_org: bytes, token: bytes, box_key: bytes,
                       sign_key: bytes) -> str:
    """``SHA-256(label || org_id (32 B) || token || box_key || sign_key ||
    shared)``, where ``shared`` is the device–administrator Box key
    (``crypto_box_beforenm``), the first 8 bytes as a big-endian integer
    modulo 10**6, written ``"ddd-ddd"``.
    """
    data = (_CONFIRMATION_LABEL + raw_org + token + box_key + sign_key
            + box.shared_key())
    number = int.from_bytes(hashlib.sha256(data).digest()[:8], "big") % 1_000_000
    text = f"{number:06d}"
    return f"{text[:3]}-{text[3:]}"


def _proof_plaintext(kind: str, raw_org: bytes, sign_key: bytes, ref: bytes) -> bytes:
    return _BOX_PROOF_LABEL + kind.encode("ascii") + b":" + raw_org + sign_key + ref


def _build_request(private_key: PrivateKey, admin_box_key: bytes, *, kind: str,
                   org: str, ref: bytes, name: str, created_at: int) -> bytes:
    sk = signing.derive_signing_key(private_key)
    sign_raw = bytes(sk.verify_key)
    raw_org = b64url_decode(org, 32)
    # Proof that the requester holds the X25519 private key: only the holder
    # of box_key and the administrator can make or open this Box.
    proof = Box(private_key, PublicKey(admin_box_key)).encrypt(
        _proof_plaintext(kind, raw_org, sign_raw, ref))
    body = {
        "v": VERSION,
        "kind": kind,
        "org_id": org,
        ("token" if kind == _KIND_JOIN else "serial"): b64url_encode(ref),
        "box_key": b64url_encode(bytes(private_key.public_key)),
        "sign_key": b64url_encode(sign_raw),
        "name": _text(name, MAX_NAME_CHARS),
        "created_at": created_at,
        "box_proof": b64url_encode(bytes(proof)),
    }
    return canonical_json(_sign(sk, CONTEXT_ENROLL, body))


def _parse_request(raw: str | bytes, admin_private_key: PrivateKey, *, kind: str,
                   expected_org: str, now: float | None) -> EnrolmentRequest:
    data = _parse_canonical(raw, MAX_REQUEST_BYTES)
    ref_field = "token" if kind == _KIND_JOIN else "serial"
    _version(data)
    _fields(data, ("v", "kind", "org_id", ref_field, "box_key", "sign_key", "name",
                   "created_at", "box_proof", "sig"))
    if data["kind"] != kind:
        raise _bad()
    org = data["org_id"]
    raw_org = _bin(org, 32)
    ref = _bin(data[ref_field], ID_SIZE)
    box_key = _bin(data["box_key"], KEY_SIZE)
    sign_key = _bin(data["sign_key"], KEY_SIZE)
    name = _text(data["name"], MAX_NAME_CHARS)
    created_at = _int(data["created_at"])
    try:
        proof = b64url_decode(data["box_proof"])
    except ValueError as exc:
        raise _bad() from exc
    body, sig = _split_signature(data)

    if org != expected_org:
        raise OrgVerificationError("Prośba dotyczy innej organizacji.")
    _verify(VerifyKey(sign_key), CONTEXT_ENROLL, body, sig, "prośby")
    try:
        box = Box(admin_private_key, PublicKey(box_key))
        opened = box.decrypt(proof)
    except (CryptoError, ValueError, TypeError) as exc:
        raise OrgVerificationError("Prośba nie dowodzi posiadania klucza urządzenia.") from exc
    if not hmac.compare_digest(opened, _proof_plaintext(kind, raw_org, sign_key, ref)):
        raise OrgVerificationError("Prośba nie dowodzi posiadania klucza urządzenia.")
    if created_at > _now(now) + CLOCK_SKEW:
        raise OrgVerificationError("Prośba ma datę z przyszłości.")
    is_join = kind == _KIND_JOIN
    return EnrolmentRequest(
        kind=kind, org_id=org, box_key=box_key, sign_key=sign_key, name=name,
        created_at=created_at,
        token=ref if is_join else None,
        serial=None if is_join else ref,
        confirmation_code=(_confirmation_code(box, raw_org, ref, box_key, sign_key)
                           if is_join else None),
    )


def create_join_request(private_key: PrivateKey, invite, name: str,
                        now: float | None = None) -> str:
    """Join request for an invitation, sealed to the administrator's key.

    :param private_key: the new device's X25519 key (the Ed25519 key is
        derived from it, see :mod:`nullgis_core.signing`).
    :param invite: :class:`nullgis_core.qr_payload.Invite`.
    :param name: the name the person proposes; the administrator decides.
    :returns: wire text for the administrator's mailbox: standard base64 of
        ``b"NGR1" | 0x01 | SealedBox(request JSON)``.
    """
    body = _build_request(private_key, invite.admin_key, kind=_KIND_JOIN,
                          org=invite.org_id, ref=invite.token, name=name,
                          created_at=_now(now))
    sealed = SealedBox(PublicKey(invite.admin_key)).encrypt(body)
    return base64.b64encode(_REQUEST_MAGIC + bytes([_REQUEST_VERSION]) + sealed).decode("ascii")


def is_join_request(wire: str) -> bool:
    """Whether a mailbox item looks like a join request (header only)."""
    try:
        head = base64.b64decode(wire[:8].encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError, AttributeError, TypeError):
        return False
    return head[:4] == _REQUEST_MAGIC


def open_join_request(admin_private_key: PrivateKey, wire: str, *, org_id_value: str,
                      now: float | None = None) -> EnrolmentRequest:
    """Open and verify a join request (administrator side).

    Checks the signature by the requester's signing key, the proof that the
    requester holds the X25519 key, the organisation and the creation time.
    The token itself (known, unused, not expired) is the administrator's
    application's check.

    :raises InvalidOrgDocument: not a join request or malformed.
    :raises UnsupportedOrgDocument: a newer request format.
    :raises OrgVerificationError: a check failed.
    """
    if not isinstance(wire, str) or len(wire) > 2 * MAX_REQUEST_BYTES:
        raise _bad("To nie jest prośba o dołączenie.")
    try:
        raw = base64.b64decode(wire.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise _bad("To nie jest prośba o dołączenie.") from exc
    if raw[:4] != _REQUEST_MAGIC or len(raw) < 5:
        raise _bad("To nie jest prośba o dołączenie.")
    if raw[4] != _REQUEST_VERSION:
        raise UnsupportedOrgDocument("Nieobsługiwana wersja prośby o dołączenie.")
    try:
        body = SealedBox(admin_private_key).decrypt(raw[5:])
    except (CryptoError, ValueError, TypeError) as exc:
        raise OrgVerificationError("Nie udało się odszyfrować prośby o dołączenie.") from exc
    return _parse_request(body, admin_private_key, kind=_KIND_JOIN,
                          expected_org=org_id_value, now=now)


def create_renewal_request(private_key: PrivateKey, certificate: Certificate,
                           admin_box_key: PublicKey | bytes | str,
                           now: float | None = None) -> str:
    """Renewal request: the body of an ``ORG_RENEWAL_REQUEST`` envelope to
    the administrator (the envelope already authenticates the sender)."""
    body = _build_request(private_key, _box_key_bytes(admin_box_key), kind=_KIND_RENEW,
                          org=certificate.org_id, ref=certificate.serial,
                          name=certificate.name, created_at=_now(now))
    return body.decode("utf-8")


def parse_renewal_request(admin_private_key: PrivateKey, body: str, *,
                          org_id_value: str, sender_box_key: PublicKey | bytes | str,
                          now: float | None = None) -> EnrolmentRequest:
    """Verify a renewal request taken from an ``ORG_RENEWAL_REQUEST`` message.

    :param sender_box_key: the sender key authenticated by the envelope; it
        must be the key in the request.
    """
    request = _parse_request(body, admin_private_key, kind=_KIND_RENEW,
                             expected_org=org_id_value, now=now)
    if request.box_key != _box_key_bytes(sender_box_key):
        raise OrgVerificationError("Prośbę o odnowienie wysłał inny klucz.")
    return request


# ─────────────────────────────────────────────────────────────────
# "Directory changed" notice
# ─────────────────────────────────────────────────────────────────

def directory_changed_body(org_id_value: str, version: int) -> str:
    """Body of ``ORG_DIRECTORY_CHANGED``: a hint to fetch the directory now.
    It carries no authority: the client still verifies what it fetches."""
    _bin(org_id_value, 32)
    return canonical_json({"v": VERSION, "org_id": org_id_value,
                           "version": _int(version, 1)}).decode("utf-8")


def parse_directory_changed(body: str) -> tuple[str, int]:
    """:returns: ``(org_id, version)``."""
    data = _parse_canonical(body, 1024)
    _version(data)
    _fields(data, ("v", "org_id", "version"))
    _bin(data["org_id"], 32)
    return data["org_id"], _int(data["version"], 1)

