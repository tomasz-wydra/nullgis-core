# SPDX-License-Identifier: Apache-2.0
"""File descriptor, version 2 (since 0.15.0).

A file is sent as an encrypted package (:attr:`MessageType.FILE_PACKAGE`)
stored outside the relay's mailboxes, and announced to the recipient by a
small descriptor message (:attr:`MessageType.FILE_DESCRIPTOR`). Version 2
says where the package is: ``store: "relay"`` means the recipient asks the
relay of the organisation the message came through for a short-lived
download link (``docs/relay-auth.md`` section 11):

.. code-block:: json

    {"object": "<base64url id>", "size": 1234, "store": "relay", "v": 2}

The descriptor travels only inside an encrypted envelope, so the relay never
sees which object a message refers to. ``size`` is the package size in bytes
as the relay registered it; a download that is longer or shorter is refused.
The package itself is authenticated encryption: a relay or storage provider
that swaps or alters it is detected when it is opened.

Version 1 (``{"format": "nullgis-file-reference", "version": 1, ...}``) is
application-defined and not parsed here: :func:`parse` raises
:class:`UnsupportedFileRef` for it, and the application may handle it.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .errors import InvalidFileRef, UnsupportedFileRef

VERSION = 2
STORE_RELAY = "relay"
MAX_DESCRIPTOR_BYTES = 1024
MAX_PACKAGE_BYTES = 1 << 40          # sanity bound only; relays set their own limit
_OBJECT = re.compile(r"^[A-Za-z0-9_-]{22,43}$")   # 16 to 32 random bytes, base64url


def check_object_id(value: object) -> str:
    """Return ``value`` if it is a valid object ID (22–43 base64url
    characters, i.e. 16–32 bytes), else raise :class:`InvalidFileRef`."""
    if not isinstance(value, str) or not _OBJECT.match(value):
        raise InvalidFileRef("object ID must be 22-43 base64url characters")
    return value


def check_size(value: object) -> int:
    if type(value) is not int or not 0 < value <= MAX_PACKAGE_BYTES:
        raise InvalidFileRef("size must be a positive integer")
    return value


@dataclass(frozen=True)
class FileRef:
    """A package stored by the relay of an organisation."""

    object: str
    size: int
    store: str = STORE_RELAY

    def __post_init__(self) -> None:
        check_object_id(self.object)
        check_size(self.size)
        if self.store != STORE_RELAY:
            raise UnsupportedFileRef(f"unknown store {self.store!r}")

    def to_json(self) -> str:
        """Canonical JSON (sorted keys, no spaces): the descriptor message body."""
        return json.dumps({"object": self.object, "size": self.size, "store": self.store,
                           "v": VERSION}, sort_keys=True, separators=(",", ":"))


def parse(text: str | bytes) -> FileRef:
    """Parse a version 2 descriptor.

    :raises InvalidFileRef: not JSON, not an object, a missing, extra or
        malformed field.
    :raises UnsupportedFileRef: another version (also version 1, which has no
        ``v`` field), or an unknown ``store``.
    """
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            raise InvalidFileRef("descriptor is not UTF-8") from None
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_DESCRIPTOR_BYTES:
        raise InvalidFileRef("descriptor is not text or too long")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        raise InvalidFileRef("descriptor is not JSON") from None
    if not isinstance(data, dict):
        raise InvalidFileRef("descriptor is not a JSON object")
    version = data.get("v")
    if version != VERSION or type(version) is not int:
        raise UnsupportedFileRef(f"descriptor version {version!r} is not supported")
    if set(data) != {"object", "size", "store", "v"}:
        raise InvalidFileRef("descriptor fields are not object, size, store, v")
    if data["store"] != STORE_RELAY:
        raise UnsupportedFileRef(f"unknown store {data['store']!r}")
    return FileRef(check_object_id(data["object"]), check_size(data["size"]))
