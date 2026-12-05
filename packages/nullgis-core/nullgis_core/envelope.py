# SPDX-License-Identifier: Apache-2.0
"""Versioned message envelope (format v4).

Until 0.4.0 a message was a bare NaCl ``Box`` ciphertext in base64: no version,
no message ID and no timestamp, so a receiver could neither evolve the format
nor tell a replayed message from a new one. 0.5.0 introduced envelope v1;
0.6.0 replaced it with v2, which added a content type; 0.10.0 with v3, which
added the sender's public key; 0.16.0 replaces it with v4, which adds a
sequence number (:mod:`nullgis_core.sequence`). Only v4 is accepted: bare
0.4.0 ciphertexts and v1–v3 envelopes are rejected (v3 shipped only in test
builds, never with organisation mode).

Wire format (the whole thing is standard base64 for transport)::

    offset  len  field
    0       4    magic   = b"NGM1"   (format family; the version byte follows)
    4       1    version = 4
    5       ..   Box(nonce || ciphertext)   X25519 + XSalsa20-Poly1305

Plaintext inside the ``Box``::

    offset  len  field
    0       5    copy of the outer header (magic + version)
    5       1    content type (:class:`MessageType`)
    6       32   sender's X25519 public key (raw bytes)
    38      16   message ID (random, os.urandom)
    54      8    sender timestamp, milliseconds since the Unix epoch
                 (uint64 big-endian)
    62      8    series (epoch) of the sender device, random; zeros for a
                 file package
    70      8    sequence number for this recipient in that series
                 (uint64 big-endian, from 1); 0 for a file package
    78      ..   body, UTF-8

Why a sequence number (new in v4): the replay register rejects a second copy
of an envelope but says nothing about envelopes that never arrive. With a
number per (sender device, recipient) inside the ciphertext, the receiver
notices gaps, reordering and two devices sending with one key, and the relay
can neither hide nor fake them. Rules and the receiver's algorithm:
:mod:`nullgis_core.sequence`.

Why the sender's key is inside (new in v3): the shared key of a NaCl ``Box``
is the same in both directions, ``Box(a_sk, b_pk) == Box(b_sk, a_pk)``, so
Poly1305 proves only that *one of the two* parties sealed the envelope. In v2,
Alice's own message to Bob, put back into Alice's mailbox with ``from = Bob``
(the relay ``from`` field is not authenticated), opened as a message *from
Bob*. The receiver now compares the authenticated sender key with the key it
expects (the contact's) and rejects the envelope otherwise. The recipient needs
no field of its own: only the two holders of the pair key can open the
envelope, and the sender key tells which of them sealed it.

The content type tells the receiver what the body is before it interprets it,
so new kinds of messages (read receipts, group headers, key rotation notices)
need no guessing from the body, and an older client can reject a type it does
not know instead of showing it as text. It sits inside the ciphertext: the
relay must not learn which deliveries are, say, read receipts.

Values 1–127 are defined by nullgis-core (every client must handle or reject
them); 128–255 are free for application-specific content and opaque to the
core; 0 is invalid. Only core-defined types listed in :class:`MessageType`
and application types are accepted when opening; any other value raises
:class:`~nullgis_core.errors.UnsupportedMessageType`.

File packages (:attr:`MessageType.FILE_PACKAGE`) are stored objects rather
than messages: they are opened with :func:`open_envelope` but are not subject
to the replay register or the receive window, and the message path of
:class:`~nullgis_core.EncryptionManager` refuses them. The type binds that
distinction cryptographically, so a package cannot be passed off as a message
(and replayed without limits) or the other way round.

Why the header is repeated inside: NaCl ``Box`` has no associated data, so the
outer header is not authenticated by Poly1305. Repeating it inside the
ciphertext and comparing after decryption binds the version to the
authenticated content: a parser for one version cannot be fed a payload
sealed under another version without detection.

The message ID and the timestamp are inside the ciphertext, so the relay sees
neither. Only the 5-byte header is visible, which tells an observer that the
blob is a NULLGIS message — the relay knows that anyway.

Replay protection (:class:`ReplayStore`) is local to the receiving device: a
message is accepted once per ``(sender, message ID)`` within the time window.
See :func:`check_freshness` for the window rules.
"""
from __future__ import annotations

import base64
import binascii
import hmac
import json
import os
import struct
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from pathlib import Path
from typing import Callable, Collection, Protocol, runtime_checkable

from nacl.exceptions import CryptoError
from nacl.public import Box, PrivateKey, PublicKey

from . import keyfile
from .sequence import EPOCH_SIZE, Observation, SequenceNumber
from .errors import (
    DecryptionError,
    InvalidCiphertextFormat,
    MessageExpired,
    ReplayedMessage,
    ReplayStoreError,
    UnsupportedMessageFormat,
    UnexpectedMessageType,
    UnsupportedMessageType,
)

MAGIC = b"NGM1"
VERSION = 4
_HEADER = struct.Struct(">4sB")                 # magic, version
HEADER = _HEADER.pack(MAGIC, VERSION)
MESSAGE_ID_SIZE = 16
SENDER_KEY_SIZE = PublicKey.SIZE                # 32
_INNER = struct.Struct(
    f">{_HEADER.size}sB{SENDER_KEY_SIZE}s{MESSAGE_ID_SIZE}sQ{EPOCH_SIZE}sQ")
_NO_EPOCH = bytes(EPOCH_SIZE)
# Bytes the envelope adds around the body: outer header, nonce, Poly1305 tag
# and the inner header (header copy, type, sender key, message ID, timestamp,
# series and sequence number).
OVERHEAD = _HEADER.size + Box.NONCE_SIZE + 16 + _INNER.size
_MIN_BOX_SIZE = Box.NONCE_SIZE + 16             # nonce + Poly1305 tag

# Receive window. A message older than MAX_MESSAGE_AGE, or dated more than
# MAX_CLOCK_SKEW in the future, is rejected. IDs are remembered for as long as
# a message with that timestamp would still be accepted, then pruned.
MAX_MESSAGE_AGE = 30 * 24 * 60 * 60.0           # seconds
MAX_CLOCK_SKEW = 10 * 60.0                      # seconds

APP_TYPE_MIN = 128                              # 128–255: application-specific

# Largest sender timestamp accepted: the last millisecond of year 9999, the
# limit of ``datetime``. The wire field is uint64, but nothing later than this
# can be shown as a date, so such an envelope is rejected when opened.
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_TIMESTAMP_MS = (datetime.max.replace(tzinfo=timezone.utc) - _EPOCH) // timedelta(milliseconds=1)

Clock = Callable[[], float]


class MessageType(IntEnum):
    """Content types defined by nullgis-core (1–127)."""

    TEXT = 1
    """UTF-8 text meant to be shown to the user."""

    FILE_DESCRIPTOR = 2
    """Announces a stored file package. The body is a
    :mod:`nullgis_core.file_ref` descriptor (version 2, since 0.15.0) or an
    application-defined reference (NULLGIS version 1: JSON with an opaque
    ``object_ref``). A message."""

    FILE_PACKAGE = 3
    """An encrypted file package (``.hbx`` content, S3 object). A stored
    object, not a message: no replay register, no receive window."""

    ORG_CERTIFICATE = 4
    """Administrator → member: a signed member certificate
    (:meth:`nullgis_core.org.Certificate.to_json`). Since 0.12.0."""

    ORG_DIRECTORY_CHANGED = 5
    """Administrator → members: fetch the directory now
    (:func:`nullgis_core.org.directory_changed_body`). A hint only; the
    fetched directory is verified as always. Since 0.12.0."""

    ORG_RENEWAL_REQUEST = 6
    """Member → administrator: renew a certificate
    (:func:`nullgis_core.org.create_renewal_request`). Since 0.12.0."""

    GROUP_MESSAGE = 7
    """Member → each member of a group: a signed group message
    (:func:`nullgis_core.group.create_message`), one envelope per recipient.
    Since 0.13.0."""

    GROUP_RECEIPT = 8
    """Group member → the sender of group messages: delivered / read /
    acknowledged (:func:`nullgis_core.group.create_receipt`). Since 0.13.0."""


def _check_type(content_type: int) -> int:
    """Validate a content type value; return it as int (or MessageType)."""
    if not isinstance(content_type, int) or isinstance(content_type, bool):
        raise UnsupportedMessageType("Typ treści musi być liczbą całkowitą.")
    if content_type >= APP_TYPE_MIN and content_type <= 255:
        return content_type
    try:
        return MessageType(content_type)
    except ValueError:
        raise UnsupportedMessageType(
            f"Nieznany typ treści wiadomości ({content_type}). Zaktualizuj aplikację."
        ) from None


@dataclass(frozen=True)
class EncryptedMessage:
    """Result of sealing: the wire text plus what the sender may want to keep
    (for example to match a later read receipt)."""

    ciphertext: str
    message_id: str          # 32 lowercase hex characters
    timestamp_ms: int
    type: int = MessageType.TEXT
    sequence: SequenceNumber | None = None    # None only for a file package


@dataclass(frozen=True)
class DecryptedMessage:
    """An authentic envelope. From the message path of
    :class:`~nullgis_core.EncryptionManager` it is also fresh and not seen
    before."""

    text: str
    message_id: str          # 32 lowercase hex characters
    timestamp_ms: int
    type: int = MessageType.TEXT
    """:class:`MessageType` for core types, plain ``int`` for 128–255."""
    sequence: SequenceNumber | None = None
    """Series and number of the envelope; ``None`` only for a file package."""
    observation: Observation | None = None
    """Set by :class:`~nullgis_core.EncryptionManager` once the message is
    recorded: what the number says about missing or reordered envelopes."""

    @property
    def sent_at(self) -> datetime:
        """Sender's clock at sealing time, as an aware UTC datetime.

        Exact integer arithmetic, independent of the platform's ``time_t``
        (``datetime.fromtimestamp`` raises on Windows for some valid values).
        """
        return _EPOCH + timedelta(milliseconds=self.timestamp_ms)


# ──────────────────────────────────────────────────────────────────
# Sealing / opening
# ──────────────────────────────────────────────────────────────────

def _check_keys(private_key: object, public_key: object, role: str) -> None:
    if not isinstance(private_key, PrivateKey):
        raise TypeError("my_private_key must be a nacl.public.PrivateKey")
    if not isinstance(public_key, PublicKey):
        raise TypeError(f"{role} must be a nacl.public.PublicKey")


def seal(
    my_private_key: PrivateKey,
    recipient_public_key: PublicKey,
    text: str,
    *,
    type: int = MessageType.TEXT,  # noqa: A002 - mirrors the wire field
    sequence: SequenceNumber | None = None,
    message_id: bytes | None = None,
    timestamp_ms: int | None = None,
    clock: Clock = time.time,
) -> EncryptedMessage:
    """Encrypt ``text`` from ``my_private_key`` to ``recipient_public_key``
    into an envelope of the given content ``type``.

    The sender key written into the envelope is derived from
    ``my_private_key``, so a caller cannot claim another sender.

    ``sequence`` is required for every type except
    :attr:`MessageType.FILE_PACKAGE`, which must have none: take it from the
    device's :class:`~nullgis_core.sequence.SequenceStore` for this recipient
    and save the counter before the envelope is sent.

    ``message_id`` and ``timestamp_ms`` exist for tests and for re-sending the
    *same* logical message; normal callers leave them out.

    :raises ValueError: a message type without ``sequence``, or a file
        package with one.

    :raises UnsupportedMessageType: ``type`` is 0, outside 0–255 or an
        undefined core type.
    :raises TypeError: the keys are not ``nacl.public`` key objects.
    """
    _check_keys(my_private_key, recipient_public_key, "recipient_public_key")
    content_type = _check_type(type)
    if message_id is None:
        message_id = os.urandom(MESSAGE_ID_SIZE)
    if len(message_id) != MESSAGE_ID_SIZE:
        raise ValueError(f"message_id must be {MESSAGE_ID_SIZE} bytes")
    if timestamp_ms is None:
        timestamp_ms = int(clock() * 1000)
    if not 0 <= timestamp_ms <= MAX_TIMESTAMP_MS:
        raise ValueError(f"timestamp_ms must be between 0 and {MAX_TIMESTAMP_MS}")

    if content_type == MessageType.FILE_PACKAGE:
        if sequence is not None:
            raise ValueError("a file package carries no sequence number")
        epoch, number = _NO_EPOCH, 0
    else:
        if not isinstance(sequence, SequenceNumber):
            raise ValueError("messages need a sequence number (nullgis_core.sequence)")
        epoch, number = sequence.epoch, sequence.number

    sender_key = bytes(my_private_key.public_key)
    inner = _INNER.pack(HEADER, content_type, sender_key, message_id, timestamp_ms,
                        epoch, number)
    box = Box(my_private_key, recipient_public_key)
    wire = HEADER + bytes(box.encrypt(inner + text.encode("utf-8")))
    return EncryptedMessage(
        ciphertext=base64.b64encode(wire).decode("ascii"),
        message_id=message_id.hex(),
        timestamp_ms=timestamp_ms,
        type=content_type,
        sequence=sequence,
    )


def decode_wire(ciphertext: str) -> bytes:
    """Strip whitespace and strictly decode base64.

    Manual copy-paste channels (e-mail, chat) add whitespace, also *inside* the
    string when lines get wrapped. Whitespace is not part of the base64
    alphabet, so removing it cannot change the decoded bytes; real corruption
    is still caught by Poly1305.

    :raises InvalidCiphertextFormat: not a ``str`` (for example ``bytes`` or
        ``None`` from a malformed relay answer), empty or not base64.
    """
    if not isinstance(ciphertext, str):
        raise InvalidCiphertextFormat("Ciphertext musi być tekstem (str).")
    compact = "".join(ciphertext.split())
    if not compact:
        raise InvalidCiphertextFormat("Ciphertext jest pusty.")
    try:
        return base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InvalidCiphertextFormat("Ciphertext nie jest poprawnym base64.") from exc


def open_envelope(
    my_private_key: PrivateKey,
    sender_public_key: PublicKey,
    ciphertext: str,
    *,
    allowed_types: Collection[int] | None = None,
) -> DecryptedMessage:
    """Decrypt and parse an envelope sealed by ``sender_public_key`` for
    ``my_private_key``. Does **not** check freshness or replay.

    The envelope must name ``sender_public_key`` as its sender. In particular
    an envelope we sealed ourselves for that contact is rejected, although it
    decrypts with the same pair key (reflection, see the module docstring).

    :param allowed_types: if given, any other content type raises
        :class:`~nullgis_core.errors.UnexpectedMessageType` (checked after
        authentication, so it cannot be used to probe keys).
    :raises InvalidCiphertextFormat: not base64, no envelope header (for
        example a 0.4.0 ciphertext) or truncated.
    :raises UnsupportedMessageFormat: envelope of another format version.
    :raises UnsupportedMessageType: content type this version does not know.
    :raises UnexpectedMessageType: known type, but not one of ``allowed_types``.
    :raises DecryptionError: Poly1305 failure, wrong sender (also our own
        envelope reflected back), header mismatch, a timestamp past year 9999
        or a body that is not UTF-8.
    :raises TypeError: the keys are not ``nacl.public`` key objects.
    """
    _check_keys(my_private_key, sender_public_key, "sender_public_key")
    raw = decode_wire(ciphertext)
    if raw[: len(MAGIC)] != MAGIC:
        raise InvalidCiphertextFormat(
            "Szyfrogram nie ma nagłówka koperty — pochodzi z wersji sprzed "
            "0.5.0 albo nie jest wiadomością NULLGIS."
        )
    if len(raw) < _HEADER.size:
        raise InvalidCiphertextFormat("Szyfrogram jest obcięty.")
    _, version = _HEADER.unpack(raw[: _HEADER.size])
    if version > VERSION:
        raise UnsupportedMessageFormat(
            f"Wiadomość w formacie {version}; ta wersja nullgis-core obsługuje "
            f"tylko format {VERSION}. Zaktualizuj aplikację."
        )
    if version != VERSION:
        raise UnsupportedMessageFormat(
            f"Wiadomość w starszym formacie {version}; ta wersja nullgis-core "
            f"obsługuje tylko format {VERSION}. Nadawca musi zaktualizować aplikację."
        )
    if len(raw) < _HEADER.size + _MIN_BOX_SIZE:
        raise InvalidCiphertextFormat("Szyfrogram jest obcięty.")

    try:
        inner = Box(my_private_key, sender_public_key).decrypt(raw[_HEADER.size :])
    except CryptoError as exc:
        raise DecryptionError(
            "Nie udało się odszyfrować wiadomości — szyfrogram został "
            "zmieniony albo nie pochodzi od tego kontaktu."
        ) from exc

    if len(inner) < _INNER.size:
        raise DecryptionError("Odszyfrowana koperta jest niekompletna.")
    inner_header, content_type, sender_key, message_id, timestamp_ms, epoch, number = (
        _INNER.unpack(inner[: _INNER.size]))
    if not hmac.compare_digest(inner_header, raw[: _HEADER.size]):
        raise DecryptionError(
            "Nagłówek koperty nie zgadza się z zaszyfrowaną treścią."
        )
    if not hmac.compare_digest(sender_key, bytes(sender_public_key)):
        # Authentic for this key pair, but sealed by the other party: our own
        # envelope reflected back to us, never a message from the contact.
        raise DecryptionError(
            "Wiadomość nie pochodzi od tego kontaktu (nadawca w kopercie się "
            "nie zgadza) — odrzucono."
        )
    if timestamp_ms > MAX_TIMESTAMP_MS:
        # Authentic, but not a date anyone can display. Checked for every type
        # because file packages skip the receive window.
        raise DecryptionError("Znacznik czasu w kopercie jest poza zakresem.")
    content_type = _check_type(content_type)
    if content_type == MessageType.FILE_PACKAGE:
        if epoch != _NO_EPOCH or number != 0:
            raise DecryptionError("Pakiet pliku z numerem sekwencyjnym — odrzucono.")
        sequence = None
    else:
        try:
            sequence = SequenceNumber(epoch, number)
        except ValueError:
            raise DecryptionError(
                "Wiadomość bez poprawnego numeru sekwencyjnego — odrzucono.") from None
    if allowed_types is not None and content_type not in allowed_types:
        raise UnexpectedMessageType(
            f"Nieoczekiwany typ treści ({content_type}) w tym miejscu."
        )
    try:
        text = inner[_INNER.size :].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecryptionError(
            "Odszyfrowana treść nie jest poprawnym tekstem UTF-8."
        ) from exc
    return DecryptedMessage(text=text, message_id=message_id.hex(),
                            timestamp_ms=timestamp_ms, type=content_type, sequence=sequence)


def check_freshness(
    timestamp_ms: int,
    *,
    now: float,
    max_age: float = MAX_MESSAGE_AGE,
    max_skew: float = MAX_CLOCK_SKEW,
) -> None:
    """Reject messages outside the receive window.

    A message is accepted when ``now - max_age <= timestamp <= now + max_skew``
    (both ends inclusive).

    :raises MessageExpired: the timestamp is outside the window.
    """
    ts = timestamp_ms / 1000
    if ts < now - max_age:
        raise MessageExpired(
            "Wiadomość jest starsza niż dopuszczalne okno odbioru i została "
            "odrzucona."
        )
    if ts > now + max_skew:
        raise MessageExpired(
            "Wiadomość ma znacznik czasu z przyszłości — sprawdź zegar "
            "nadawcy i swój."
        )


def prune_cutoff_ms(now: float, accepted_timestamp_ms: int,
                    max_age: float = MAX_MESSAGE_AGE) -> int:
    """Oldest sender timestamp (ms) a replay register must still keep.

    Counted from the *earlier* of the local clock and the timestamp of the
    message being accepted. A receiver clock that runs ahead (say 20 days)
    would otherwise prune IDs that are still inside the real window, and
    once the clock is corrected those messages could be replayed. A message
    that passed :func:`check_freshness` is at most ``MAX_CLOCK_SKEW`` ahead of
    the local clock, so a sender clock cannot push the cutoff forward either.
    """
    return int((min(now, accepted_timestamp_ms / 1000) - max_age) * 1000)


# ──────────────────────────────────────────────────────────────────
# Replay store
# ──────────────────────────────────────────────────────────────────

@runtime_checkable
class ReplayStore(Protocol):
    """Remembers which ``(sender, message ID)`` pairs were already accepted.

    ``sender`` is an opaque string chosen by the caller;
    :class:`~nullgis_core.EncryptionManager` uses the sender's ``pubkey_hash``,
    so renaming a contact does not reset its history.

    Implementations must be safe to call from several threads. Whether they
    must also be safe across processes depends on how they are shared.
    """

    def contains(self, sender: str, message_id: str) -> bool:
        """Was this message already accepted?"""
        ...

    def add(self, sender: str, message_id: str, timestamp_ms: int) -> bool:
        """Record the message. Return ``False`` if it was already present
        (check and insert must be atomic)."""
        ...

    def prune(self, older_than_ms: int) -> None:
        """Forget messages whose *sender timestamp* is below ``older_than_ms``.
        They would be rejected as expired anyway."""
        ...


def _key(sender: str, message_id: str) -> str:
    return f"{sender}:{message_id}"


class MemoryReplayStore:
    """In-process store. Forgets everything on restart — fine for tests and
    short-lived tools, not for a desktop client."""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def contains(self, sender: str, message_id: str) -> bool:
        with self._lock:
            return _key(sender, message_id) in self._seen

    def add(self, sender: str, message_id: str, timestamp_ms: int) -> bool:
        key = _key(sender, message_id)
        with self._lock:
            if key in self._seen:
                return False
            self._seen[key] = timestamp_ms
            return True

    def prune(self, older_than_ms: int) -> None:
        with self._lock:
            self._seen = {k: t for k, t in self._seen.items() if t >= older_than_ms}

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)


class JsonFileReplayStore(MemoryReplayStore):
    """Store persisted as a JSON file, rewritten atomically on every change.

    A reference implementation for :class:`~nullgis_core.EncryptionManager`.

    **One process per file.** The register lives in memory and the whole
    file is rewritten on every change, so two processes using the same file
    (say an application and a command-line tool on one data directory)
    overwrite each other's entries, and the lost IDs can be replayed. Share a
    register between processes through a :class:`ReplayStore` backed by a
    database instead.
    Every accepted message rewrites the whole file, which is fine for the
    message volume of one person but not for a server; applications with a
    database should implement :class:`ReplayStore` on top of it, ideally in
    the same transaction that stores the message.

    The file holds message IDs, sender key hashes and timestamps — metadata,
    not content. It is written with owner-only permissions.

    File format::

        {"version": 1, "seen": {"<sender>:<message id>": <timestamp ms>, ...}}

    A corrupted or unreadable file raises :class:`ReplayStoreError` instead of
    silently starting empty, because an empty store would accept replays.
    """

    FORMAT_VERSION = 1

    def __init__(self, path: str | os.PathLike[str]) -> None:
        super().__init__()
        self.path = Path(path)
        self._seen = self._load()

    def _load(self) -> dict[str, int]:
        if not self.path.exists():
            return {}
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReplayStoreError(
                f"Nie można wczytać rejestru odebranych wiadomości ({self.path})."
            ) from exc
        if (
            not isinstance(data, dict)
            or data.get("version") != self.FORMAT_VERSION
            or not isinstance(data.get("seen"), dict)
            or not all(
                isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)
                for k, v in data["seen"].items()
            )
        ):
            raise ReplayStoreError(
                f"Rejestr odebranych wiadomości ma nieobsługiwany format ({self.path})."
            )
        return dict(data["seen"])

    def _save(self) -> None:
        payload = json.dumps(
            {"version": self.FORMAT_VERSION, "seen": self._seen},
            separators=(",", ":"),
        ).encode("utf-8")
        keyfile.write_atomic(self.path, payload)

    def add(self, sender: str, message_id: str, timestamp_ms: int) -> bool:
        key = _key(sender, message_id)
        with self._lock:
            if key in self._seen:
                return False
            self._seen[key] = timestamp_ms
            try:
                self._save()
            except BaseException:
                # Keep memory and disk in agreement: an unsaved entry would be
                # forgotten on restart, so do not pretend it was recorded.
                del self._seen[key]
                raise
            return True

    def prune(self, older_than_ms: int) -> None:
        with self._lock:
            kept = {k: t for k, t in self._seen.items() if t >= older_than_ms}
            if len(kept) == len(self._seen):
                return
            previous, self._seen = self._seen, kept
            try:
                self._save()
            except BaseException:
                self._seen = previous
                raise
