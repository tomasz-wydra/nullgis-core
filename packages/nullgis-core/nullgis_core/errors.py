# SPDX-License-Identifier: Apache-2.0
"""Wyjątki domenowe nullgis-core.

Warstwa UI powinna łapać wyłącznie te wyjątki i nigdy nie eksponować
wewnętrznych śladów stosu PyNaCl użytkownikowi. Każdy wyjątek kryptograficzny
z ``nacl`` jest tłumaczony na jeden z poniższych typów.
"""
from __future__ import annotations


class NullgisError(Exception):
    """Wspólna baza dla wszystkich błędów nullgis-core."""


# ── klucz prywatny / passphrase ────────────────────────────────────

class KeyStoreError(NullgisError):
    """Problem z plikiem klucza prywatnego na dysku."""


class PassphraseRequired(KeyStoreError):
    """Plik klucza jest zaszyfrowany, ale nie podano hasła."""


class InvalidPassphrase(KeyStoreError):
    """Podane hasło nie odszyfrowuje pliku klucza."""


class UnsupportedKeyFormat(KeyStoreError):
    """Nagłówek pliku klucza pochodzi z nowszej, nieobsługiwanej wersji albo
    ma parametry Argon2id poza obsługiwanym zakresem."""


# ── kontakty / tożsamość ──────────────────────────────────────────

class ContactError(NullgisError):
    """Problem z kontaktem lub jego kluczem publicznym."""


class KeyConflictError(ContactError):
    """Kontakt już istnieje z *innym* kluczem publicznym.

    Sygnalizuje potencjalne podmienienie klucza (MITM). Wywołujący musi
    świadomie zdecydować o nadpisaniu przez ``allow_key_change=True``.
    """

    def __init__(self, name: str, old_fingerprint: str, new_fingerprint: str):
        self.name = name
        self.old_fingerprint = old_fingerprint
        self.new_fingerprint = new_fingerprint
        super().__init__(
            f"Kontakt '{name}' ma już inny klucz publiczny "
            f"(zapisany: {old_fingerprint}, nowy: {new_fingerprint})."
        )


class FingerprintMismatch(ContactError):
    """Fingerprint podany do weryfikacji nie zgadza się z zapisanym kluczem."""


# ── szyfrowanie / deszyfrowanie ───────────────────────────────────

class DecryptionError(NullgisError):
    """Nie udało się odszyfrować wiadomości.

    Obejmuje zarówno niepoprawny base64, jak i nieudaną weryfikację
    Poly1305 (wiadomość zmanipulowana lub zaszyfrowana dla kogoś innego).
    Komunikat jest celowo ogólny — nie ujawniamy, *który* etap zawiódł.
    """


class InvalidCiphertextFormat(DecryptionError):
    """Ciphertext is not valid base64, has no envelope header (for example a
    pre-0.5.0 message) or is truncated."""


class UnsupportedMessageFormat(DecryptionError):
    """The envelope uses a format version this release does not accept."""


class UnsupportedMessageType(UnsupportedMessageFormat):
    """The envelope's content type is not defined in this release (for
    example a message type added by a newer client)."""


class UnexpectedMessageType(DecryptionError):
    """A known content type in the wrong place, for example a file package
    passed to the message path or a file descriptor to ``decrypt()``."""


class MessageExpired(DecryptionError):
    """The message timestamp is outside the receive window (too old, or too
    far in the future)."""


class ReplayedMessage(DecryptionError):
    """This message (same sender and message ID) was already accepted."""


# ── relay ─────────────────────────────────────────────────────────

class RelayError(NullgisError):
    """Common base for relay communication problems."""


class RelayAuthError(RelayError):
    """Authentication with the relay failed (bad or unknown challenge,
    protocol mismatch, malformed response, redirect). Retrying later may
    succeed."""


class RelayPermissionError(RelayAuthError):
    """The relay answered 403: a valid session lacks rights for the target.
    Renewing the token will not help, so callers must not loop on it."""


class RelayInsecureTransportError(RelayAuthError):
    """Refusing to send credentials over plain HTTP to a remote host."""


class RelayRateLimited(RelayError):
    """The relay answered 429; ``retry_after`` is its Retry-After in seconds
    (capped at one hour) or ``None``."""

    def __init__(self, retry_after: float | None):
        super().__init__("relay rate limit")
        self.retry_after = retry_after


class RelayUnavailable(RelayError):
    """Network failure, timeout or 5xx from the relay."""


class RelayRequestStopped(RelayError):
    """A relay request was cancelled because the transport is shutting down.
    Not a failure."""


class RelayRejected(RelayError):
    """The relay refused a request for a reason a retry will not fix, for
    example an organisation it is not configured for, a directory it does not
    accept, or an older directory version than the one it stores.

    ``reason`` is the relay's machine-readable code (``"unknown_org"``,
    ``"invalid_directory"``, ``"stale_version"``, ``"version_conflict"``,
    ``"too_large"``; for file links also ``"files_disabled"``, ``"not_found"``,
    ``"invalid_request"`` and, from the storage, ``"storage_rejected"``) or ``""``; ``stored_version`` is the version the relay
    keeps, when it says.
    """

    def __init__(self, status: int, reason: str = "", stored_version: int | None = None):
        self.status = status
        self.reason = reason
        self.stored_version = stored_version
        super().__init__(f"relay rejected the request (HTTP {status} {reason})".strip())


class LocalDeliveryError(RelayError):
    """The delivery handler could not make a message durable; it is not
    acknowledged and stays on the relay."""


# ── signatures ────────────────────────────────────────────────────

class SignatureError(NullgisError):
    """A signature or signing key is invalid or does not verify."""


# ── QR codes ──────────────────────────────────────────────────────

class QrPayloadError(NullgisError):
    """A scanned QR code cannot be used."""


class InvalidQrPayload(QrPayloadError):
    """Not a NULLGIS QR code, or its fields are malformed."""


class UnsupportedQrPayload(QrPayloadError):
    """A NULLGIS QR code of a newer version or an unsupported type."""


# ── organisation (certificates, directory, enrolment) ─────────────

class OrgError(NullgisError):
    """Common base for organisation certificate and directory problems."""


class InvalidOrgDocument(OrgError):
    """A certificate, directory, invitation or request is malformed: not
    canonical JSON, a missing or unknown field, a value out of range."""


class UnsupportedOrgDocument(InvalidOrgDocument):
    """A document of a format version this release does not handle."""


class OrgVerificationError(OrgError):
    """A well-formed document that must not be trusted: a signature that does
    not verify, another organisation, a key used by two people, a revoked
    certificate listed as a member, a wrong proof of key possession."""


class DirectoryRollback(OrgVerificationError):
    """The directory is older than the one already accepted (possible replay
    of an old directory by the relay)."""

    def __init__(self, known_version: int, received_version: int):
        self.known_version = known_version
        self.received_version = received_version
        super().__init__(
            f"Odrzucono starszy katalog organizacji (wersja {received_version}, "
            f"znana {known_version})."
        )


class DirectoryConflict(OrgVerificationError):
    """Two different directories carry the same version number."""


class GroupPermissionError(OrgError):
    """The sender may not write to the group, or the group is unknown."""


# ── local state ───────────────────────────────────────────────────

class ReplayStoreError(NullgisError):
    """The local register of received messages cannot be read or written."""


class SequenceStoreError(NullgisError):
    """The local sequence numbers (counters per recipient, state per sender)
    cannot be read or written. Since 0.16.0."""


# ── file references (since 0.15.0) ────────────────────────────────

class FileRefError(NullgisError):
    """A file descriptor cannot be used."""


class InvalidFileRef(FileRefError):
    """Not a file descriptor of this library, or its fields are malformed."""


class UnsupportedFileRef(InvalidFileRef):
    """A file descriptor of a newer version or an unknown storage kind."""
