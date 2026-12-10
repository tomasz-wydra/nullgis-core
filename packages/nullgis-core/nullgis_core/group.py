# SPDX-License-Identifier: Apache-2.0
"""Group messages and receipts (v1), for groups defined in an organisation
directory (:mod:`nullgis_core.org`).

A group message is sent as one ordinary envelope (``MessageType.GROUP_MESSAGE``)
per recipient. The group header (organisation, group, message ID, time, the
sender's certificate serial) travels *inside* the ciphertext, together with
the text, and the whole body is signed once with the sender's Ed25519 key
(context ``group-message``). The relay therefore sees N unrelated messages: it
learns neither that they belong together nor which group or how big it is.

The recipient checks, against its verified directory (:func:`verify_message`):

* the certificate named by ``sender_serial`` is in the directory, still
  active, and belongs to the X25519 key that sealed the envelope;
* the signature verifies with that certificate's signing key;
* the group exists, the sender may write to it
  (:meth:`~nullgis_core.org.Directory.check_group_sender`) and, if asked,
  the recipient is one of its members.

Receipts (``MessageType.GROUP_RECEIPT``) go back to the sender only. One
receipt carries entries for many messages of one group, one entry per
message, with the highest state reached: ``delivered`` < ``read`` <
``acknowledged``. Only ``acknowledged`` is signed (context ``group-ack``):
the envelope already authenticates the receipt to the sender, and the
signature is what makes an acknowledgement evidence for a third party
(:func:`verify_ack`).

Encoding is the canonical JSON of :mod:`nullgis_core.org` (sorted keys, no
whitespace, base64url without padding, unknown fields rejected, ``v: 1``).
The full specification is ``docs/group-messages.md``.

Replay of the same group message (same sender, same ``message_id`` in
another envelope) is not detected here: the envelope's replay register works
per envelope ID, so the application keeps the seen ``message_id`` values.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from nacl.public import PrivateKey, PublicKey
from nacl.signing import VerifyKey

from . import signing
from ._codec import b64url_encode
from .errors import GroupPermissionError, OrgVerificationError, SignatureError
from .org import (
    ID_SIZE,
    Certificate,
    Directory,
    _bad,
    _bin,
    _bool,
    _box_key_bytes,
    _fields,
    _int,
    _now,
    _parse_canonical,
    _sign,
    _split_signature,
    _verify,
    _version,
    canonical_json,
    new_id,
)

VERSION = 1                      # group documents; the organisation formats have their own (org.VERSION)

CONTEXT_MESSAGE = "group-message"
CONTEXT_ACK = "group-ack"

KIND_TEXT = "text"
KINDS = (KIND_TEXT,)

DELIVERED = "delivered"
READ = "read"
ACKNOWLEDGED = "acknowledged"
STATES = (DELIVERED, READ, ACKNOWLEDGED)
"""Receipt states, lowest first."""

MAX_TEXT_CHARS = 8000
MAX_MESSAGE_BYTES = 32 * 1024     # fits the relay's default 64 KiB payload after sealing
MAX_RECEIPT_ENTRIES = 128
MAX_RECEIPT_BYTES = 32 * 1024

MAX_LINES = 500

_MESSAGE_FIELDS = ("v", "org_id", "group_id", "message_id", "sent_at", "sender_serial",
                   "ack_required", "kind", "lines", "sig")
_RECEIPT_FIELDS = ("v", "org_id", "group_id", "from_serial", "entries")


def state_rank(state: str) -> int:
    """Order of receipt states: ``delivered`` 0, ``read`` 1,
    ``acknowledged`` 2."""
    return STATES.index(state)


# ─────────────────────────────────────────────────────────────────
# Group message
# ─────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class GroupMessage:
    """A group message body (signature not yet checked unless it came from
    :func:`verify_message`)."""

    org_id: str
    group_id: bytes
    message_id: bytes
    sent_at: int
    sender_serial: bytes
    text: str
    ack_required: bool = False
    kind: str = KIND_TEXT
    signature: bytes = field(default=b"", repr=False)

    def _body(self) -> dict:
        return {
            "v": VERSION,
            "org_id": self.org_id,
            "group_id": b64url_encode(self.group_id),
            "message_id": b64url_encode(self.message_id),
            "sent_at": self.sent_at,
            "sender_serial": b64url_encode(self.sender_serial),
            "ack_required": self.ack_required,
            "kind": self.kind,
            "lines": self.text.split("\n"),
        }

    def to_json(self) -> str:
        """Canonical JSON: the body of a ``GROUP_MESSAGE`` envelope."""
        body = self._body()
        body["sig"] = b64url_encode(self.signature)
        return canonical_json(body).decode("utf-8")


def normalize_text(text: str) -> str:
    """Line breaks to ``\\n`` and tabs to spaces, the only forms the format
    carries (canonical JSON has no control characters, so the text travels
    as ``lines``)."""
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")


def _check_text(text: object) -> str:
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT_CHARS:
        raise _bad("Treść wiadomości grupowej jest pusta albo za długa.")
    if text.count("\n") >= MAX_LINES:
        raise _bad("Wiadomość grupowa ma za dużo wierszy.")
    if any((ord(ch) < 0x20 and ch != "\n") or ord(ch) == 0x7F for ch in text):
        raise _bad()
    return text


def _lines(value: object) -> str:
    if not isinstance(value, list) or not value or len(value) > MAX_LINES:
        raise _bad()
    if not all(isinstance(line, str) for line in value):
        raise _bad()
    return _check_text("\n".join(value))


def _own_certificate(private_key: PrivateKey, certificate: Certificate) -> None:
    if bytes(private_key.public_key) != certificate.box_key:
        raise ValueError("the certificate does not belong to this private key")
    if bytes(signing.derive_signing_key(private_key).verify_key) != certificate.sign_key:
        raise ValueError("the certificate's signing key does not match this private key")


def create_message(private_key: PrivateKey, certificate: Certificate, group_id: bytes,
                   text: str, *, ack_required: bool = False,
                   message_id: bytes | None = None, now: float | None = None) -> GroupMessage:
    """Sign a group message with the sender's key.

    :param certificate: the sender's own certificate (its serial goes into the
        message; recipients look it up in their directory).
    :param message_id: 16 bytes; random by default. The same ID goes to every
        recipient: receipts refer to it.
    """
    _own_certificate(private_key, certificate)
    _bin(b64url_encode(group_id), ID_SIZE)
    message = GroupMessage(
        org_id=certificate.org_id, group_id=bytes(group_id),
        message_id=new_id() if message_id is None else bytes(message_id),
        sent_at=_now(now), sender_serial=certificate.serial,
        text=_check_text(normalize_text(text)), ack_required=bool(ack_required))
    if len(message.message_id) != ID_SIZE:
        raise ValueError("message_id must be 16 bytes")
    signed = _sign(signing.derive_signing_key(private_key), CONTEXT_MESSAGE, message._body())
    result = parse_message(canonical_json(signed))
    if len(result.to_json().encode("utf-8")) > MAX_MESSAGE_BYTES:
        raise _bad("Wiadomość grupowa jest za duża.")
    return result


def parse_message(body: str | bytes) -> GroupMessage:
    """Parse a ``GROUP_MESSAGE`` body. Checks the format only; use
    :func:`verify_message` before trusting it."""
    data = _parse_canonical(body, MAX_MESSAGE_BYTES)
    _fields(data, _MESSAGE_FIELDS)
    _version(data, VERSION)
    if data["kind"] not in KINDS:
        raise _bad("Nieznany rodzaj wiadomości grupowej.")
    unsigned, sig = _split_signature(data)
    _bin(data["org_id"], 32)
    return GroupMessage(
        org_id=data["org_id"],
        group_id=_bin(data["group_id"], ID_SIZE),
        message_id=_bin(data["message_id"], ID_SIZE),
        sent_at=_int(data["sent_at"]),
        sender_serial=_bin(data["sender_serial"], ID_SIZE),
        ack_required=_bool(data["ack_required"]),
        kind=data["kind"],
        text=_lines(unsigned["lines"]),
        signature=sig,
    )


@dataclass(frozen=True)
class VerifiedGroupMessage:
    message: GroupMessage
    sender: Certificate
    """The certificate named by ``sender_serial``."""


def _sender_certificate(directory: Directory, serial: bytes,
                        sender_box_key: PublicKey | bytes | str, now: float | None,
                        what: str) -> Certificate:
    cert = directory.certificate(serial)
    if cert is None or directory.is_revoked(serial) or not cert.status(now).active:
        raise GroupPermissionError(
            f"Odrzucono {what}: nadawca nie ma aktywnego certyfikatu w katalogu.")
    if cert.box_key != _box_key_bytes(sender_box_key):
        raise OrgVerificationError(f"Odrzucono {what}: certyfikat należy do innego klucza.")
    return cert


def verify_message(directory: Directory, body: str | bytes,
                   sender_box_key: PublicKey | bytes | str, *,
                   my_member_id: bytes | None = None,
                   now: float | None = None) -> VerifiedGroupMessage:
    """Verify a group message received in an envelope sealed by
    ``sender_box_key``.

    :param directory: the recipient's verified directory.
    :param my_member_id: if given, the recipient must be a member of the
        group.
    :raises InvalidOrgDocument: malformed body.
    :raises OrgVerificationError: wrong organisation, signature or key.
    :raises GroupPermissionError: unknown group, inactive or revoked sender,
        no right to write, or the recipient is not in the group.
    """
    message = parse_message(body)
    if message.org_id != directory.org_id:
        raise OrgVerificationError("Wiadomość grupowa z innej organizacji.")
    cert = _sender_certificate(directory, message.sender_serial, sender_box_key, now,
                               "wiadomość grupową")
    directory.check_group_sender(message.group_id, sender_box_key, now)
    _verify(VerifyKey(cert.sign_key), CONTEXT_MESSAGE, message._body(), message.signature,
            "wiadomości grupowej")
    if my_member_id is not None:
        members = {c.member_id for c in directory.group_recipients(message.group_id, now)}
        if bytes(my_member_id) not in members:
            group = directory.group(message.group_id)
            raise GroupPermissionError(
                f"Odrzucono wiadomość do grupy {group.name}: to urządzenie nie należy "
                "do tej grupy.")
    return VerifiedGroupMessage(message, cert)


def recipients(directory: Directory, group_id: bytes, *,
               exclude_member_ids: Iterable[bytes] = (),
               now: float | None = None) -> tuple[Certificate, ...]:
    """Certificates to send a group message to: the group's active members
    (one per device), without ``exclude_member_ids`` (e.g. the sender)."""
    excluded = {bytes(m) for m in exclude_member_ids}
    return tuple(c for c in directory.group_recipients(group_id, now)
                 if c.member_id not in excluded)


# ─────────────────────────────────────────────────────────────────
# Receipts
# ─────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class ReceiptEntry:
    message_id: bytes
    state: str
    at: int
    signature: bytes = field(default=b"", repr=False)
    """Ed25519 over :func:`ack_payload`; only for ``acknowledged``."""

    def to_dict(self) -> dict:
        out = {"message_id": b64url_encode(self.message_id), "state": self.state,
               "at": self.at}
        if self.state == ACKNOWLEDGED:
            out["sig"] = b64url_encode(self.signature)
        return out


@dataclass(frozen=True)
class Receipt:
    org_id: str
    group_id: bytes
    from_serial: bytes
    entries: tuple[ReceiptEntry, ...]

    def to_json(self) -> str:
        """Canonical JSON: the body of a ``GROUP_RECEIPT`` envelope."""
        return canonical_json({
            "v": VERSION,
            "org_id": self.org_id,
            "group_id": b64url_encode(self.group_id),
            "from_serial": b64url_encode(self.from_serial),
            "entries": [e.to_dict() for e in self.entries],
        }).decode("utf-8")


def ack_payload(org_id: str, group_id: bytes, message_id: bytes, from_serial: bytes,
                at: int) -> bytes:
    """What an acknowledgement signs (context ``group-ack``)."""
    return canonical_json({
        "v": VERSION,
        "org_id": org_id,
        "group_id": b64url_encode(group_id),
        "message_id": b64url_encode(message_id),
        "from_serial": b64url_encode(from_serial),
        "at": at,
    })


def create_receipt(private_key: PrivateKey, certificate: Certificate, group_id: bytes,
                   entries: Iterable[tuple[bytes, str, int]]) -> Receipt:
    """Build a receipt for one group.

    :param entries: ``(message_id, state, at)``; several entries for one
        message are merged into the highest state (with its time).
        Acknowledgements are signed here.
    :raises ValueError: no entries, too many, or an unknown state.
    """
    _own_certificate(private_key, certificate)
    best: dict[bytes, tuple[str, int]] = {}
    for message_id, state, at in entries:
        if state not in STATES:
            raise ValueError(f"unknown receipt state {state!r}")
        message_id = bytes(message_id)
        if len(message_id) != ID_SIZE:
            raise ValueError("message_id must be 16 bytes")
        current = best.get(message_id)
        if current is None or state_rank(state) > state_rank(current[0]):
            best[message_id] = (state, _int(at))
    if not best:
        raise ValueError("a receipt needs at least one entry")
    if len(best) > MAX_RECEIPT_ENTRIES:
        raise ValueError(f"at most {MAX_RECEIPT_ENTRIES} entries per receipt")
    key = signing.derive_signing_key(private_key)
    built = []
    for message_id in sorted(best, key=b64url_encode):
        state, at = best[message_id]
        sig = b""
        if state == ACKNOWLEDGED:
            sig = signing.sign(key, CONTEXT_ACK, ack_payload(
                certificate.org_id, group_id, message_id, certificate.serial, at))
        built.append(ReceiptEntry(message_id, state, at, sig))
    receipt = Receipt(certificate.org_id, bytes(group_id), certificate.serial, tuple(built))
    parsed = parse_receipt(receipt.to_json())
    if len(receipt.to_json().encode("utf-8")) > MAX_RECEIPT_BYTES:
        raise _bad("Potwierdzenie jest za duże.")
    return parsed


def _entry_from_dict(data: object) -> ReceiptEntry:
    if not isinstance(data, dict):
        raise _bad()
    state = data.get("state")
    if state not in STATES:
        raise _bad("Nieznany stan potwierdzenia.")
    if state == ACKNOWLEDGED:
        _fields(data, ("message_id", "state", "at", "sig"))
        sig = _bin(data["sig"], signing.SIGNATURE_SIZE)
    else:
        _fields(data, ("message_id", "state", "at"))
        sig = b""
    return ReceiptEntry(_bin(data["message_id"], ID_SIZE), state, _int(data["at"]), sig)


def parse_receipt(body: str | bytes) -> Receipt:
    """Parse a ``GROUP_RECEIPT`` body (format only; see
    :func:`verify_receipt`)."""
    data = _parse_canonical(body, MAX_RECEIPT_BYTES)
    _fields(data, _RECEIPT_FIELDS)
    _version(data, VERSION)
    _bin(data["org_id"], 32)
    raw = data["entries"]
    if not isinstance(raw, list) or not raw or len(raw) > MAX_RECEIPT_ENTRIES:
        raise _bad()
    entries = tuple(_entry_from_dict(item) for item in raw)
    ids = [b64url_encode(e.message_id) for e in entries]
    if any(a >= b for a, b in zip(ids, ids[1:])):
        raise _bad("Lista w dokumencie organizacji nie jest posortowana albo ma duplikaty.")
    return Receipt(data["org_id"], _bin(data["group_id"], ID_SIZE),
                   _bin(data["from_serial"], ID_SIZE), entries)


def verify_ack(certificate: Certificate, receipt: Receipt, entry: ReceiptEntry) -> None:
    """Check an acknowledgement against the acknowledging member's
    certificate (also later, e.g. for an exported incident record).

    :raises OrgVerificationError: not an acknowledgement, another member's
        certificate, or a bad signature.
    """
    if entry.state != ACKNOWLEDGED:
        raise OrgVerificationError("To nie jest potwierdzenie przyjęcia.")
    if certificate.serial != receipt.from_serial or certificate.org_id != receipt.org_id:
        raise OrgVerificationError("Potwierdzenie pochodzi od innego certyfikatu.")
    try:
        signing.verify(VerifyKey(certificate.sign_key), CONTEXT_ACK,
                       ack_payload(receipt.org_id, receipt.group_id, entry.message_id,
                                   receipt.from_serial, entry.at),
                       entry.signature)
    except SignatureError as exc:
        raise OrgVerificationError("Podpis potwierdzenia przyjęcia się nie zgadza.") from exc


@dataclass(frozen=True)
class VerifiedReceipt:
    receipt: Receipt
    sender: Certificate
    """The acknowledging member's certificate (``from_serial``)."""


def verify_receipt(directory: Directory, body: str | bytes,
                   sender_box_key: PublicKey | bytes | str, *,
                   now: float | None = None) -> VerifiedReceipt:
    """Verify a receipt received in an envelope sealed by ``sender_box_key``.

    The receipt's sender must have an active certificate (``from_serial``)
    for that key; every acknowledgement must verify. Whether the listed
    messages were sent by us, and to this member, is for the application to
    check against what it sent.
    """
    receipt = parse_receipt(body)
    if receipt.org_id != directory.org_id:
        raise OrgVerificationError("Potwierdzenie z innej organizacji.")
    if directory.group(receipt.group_id) is None:
        raise GroupPermissionError("Nieznana grupa.")
    cert = _sender_certificate(directory, receipt.from_serial, sender_box_key, now,
                               "potwierdzenie")
    for entry in receipt.entries:
        if entry.state == ACKNOWLEDGED:
            verify_ack(cert, receipt, entry)
    return VerifiedReceipt(receipt, cert)
