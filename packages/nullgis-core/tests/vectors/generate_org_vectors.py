# SPDX-License-Identifier: Apache-2.0
"""Test vectors for the organisation formats (v2), for other implementations.

Every value except ``join_request.wire`` and ``invalid_join_request.wire`` is
deterministic (Ed25519 signatures are deterministic, keys come from fixed
seeds), so ``tests/test_org.py`` rebuilds them and compares. The join requests
use a sealed box with a random ephemeral key; the stored ones are only opened.

``invalid`` and ``invalid_join_request`` hold negative vectors: documents every implementation MUST
reject as malformed (``InvalidOrgDocument`` here) rather than fail in another
way. Since 0.18.0: a JSON integer of 5000 digits, which Python 3.11+ refuses
with a plain ``ValueError`` and other parsers may turn into a float or a
big number.

Regenerate (only when the format changes on purpose)::

    python tests/vectors/generate_org_vectors.py
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.signing import SigningKey

from nullgis_core import org, qr_payload, signing
from nullgis_core._codec import b64url_encode

PATH = Path(__file__).with_name("org-v2.json")

NOW = 1_800_000_000
YEAR = 365 * 24 * 60 * 60
RELAY = "https://nullgis.example.org"
RESERVE_RELAY = "https://zapas.example.net"

ORG_SEED = bytes(range(0, 32))
ADMIN_SK = bytes(range(32, 64))
MEMBER_SK = bytes(range(64, 96))
ADMIN_ID = bytes([0xA0] * 16)
MEMBER_ID = bytes([0xB0] * 16)
ADMIN_SERIAL = bytes([0xC0] * 16)
MEMBER_SERIAL = bytes([0xC1] * 16)
GROUP_ID = bytes([0xD0] * 16)
TOKEN = bytes([0xE0] * 16)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


BIG_INTEGER_DOCUMENT = '{"a":' + "1" * 5000 + "}"


def build() -> dict:
    org_key = SigningKey(ORG_SEED)
    admin = PrivateKey(ADMIN_SK)
    member = PrivateKey(MEMBER_SK)

    def cert(pk: PrivateKey, member_id: bytes, serial: bytes, name: str, role: str,
             title: str = "") -> org.Certificate:
        return org.issue_certificate(
            org_key, member_id=member_id, serial=serial, name=name, role=role, title=title,
            box_key=pk.public_key, sign_key=signing.derive_signing_key(pk).verify_key,
            issued_at=NOW, not_after=NOW + YEAR,
        )

    admin_cert = cert(admin, ADMIN_ID, ADMIN_SERIAL, "Anna Nowak", "admin")
    member_cert = cert(member, MEMBER_ID, MEMBER_SERIAL, "Jan Kowalski", "member",
                       "Dyżurny SCADA")
    directory = org.sign_directory(
        org_key, org_name="Ciepłownia Miejska sp. z o.o.",
        relays=[RELAY, RESERVE_RELAY], version=1, issued_at=NOW,
        expires_at=NOW + 7 * 24 * 60 * 60, members=[admin_cert, member_cert],
        revoked=[org.Revocation(bytes([0xC2] * 16), NOW - 60, "lost_device")],
        groups=[org.Group(GROUP_ID, "Wszyscy", all_members=True)],
    )
    invite = qr_payload.Invite(
        org_name="Ciepłownia Miejska", org_key=bytes(org_key.verify_key),
        admin_key=bytes(admin.public_key), relay_url=RELAY, token=TOKEN,
        expires=NOW + 72 * 3600,
    )
    member_sign = signing.derive_signing_key(member).verify_key
    return {
        "description": "NULLGIS organisation formats v2 test vectors (nullgis-core 0.19.0). "
                       "Keys are test-only; never use them for anything else.",
        "now": NOW,
        "org_key_seed": _b64(ORG_SEED),
        "org_key": b64url_encode(bytes(org_key.verify_key)),
        "org_id": org.org_id(org_key.verify_key),
        "org_fingerprint": org.org_fingerprint(org_key.verify_key),
        "admin_x25519_private_key": _b64(ADMIN_SK),
        "member_x25519_private_key": _b64(MEMBER_SK),
        "member_signing_key": signing.encode_verify_key(member_sign),
        "admin_certificate": admin_cert.to_json(),
        "member_certificate": member_cert.to_json(),
        "directory": directory.to_json(),
        "directory_sha256": directory.digest.hex(),
        "invite_payload": qr_payload.invite_payload(invite),
        "invite_code": qr_payload.invite_code(invite),
        "confirmation_code": org.confirmation_code(
            member, org_id_value=invite.org_id, token=TOKEN, admin_key=invite.admin_key),
        "directory_changed_body": org.directory_changed_body(invite.org_id, 1),
        "invalid": {
            "certificate_big_integer": BIG_INTEGER_DOCUMENT,
            "directory_big_integer": BIG_INTEGER_DOCUMENT,
        },
    }


def invalid_join_request(invite: qr_payload.Invite) -> str:
    """A well-formed ``NGR1`` envelope whose sealed body is the big integer."""
    sealed = SealedBox(PublicKey(invite.admin_key)).encrypt(BIG_INTEGER_DOCUMENT.encode())
    return base64.b64encode(b"NGR1\x01" + sealed).decode("ascii")


def main() -> None:
    data = build()
    member = PrivateKey(MEMBER_SK)
    invite = qr_payload.parse(data["invite_payload"])
    data["join_request"] = {
        "name": "Jan Kowalski",
        "created_at": NOW,
        "wire": org.create_join_request(member, invite, "Jan Kowalski", now=NOW),
    }
    data["invalid_join_request"] = {"wire": invalid_join_request(invite)}
    PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {PATH}")


if __name__ == "__main__":
    main()
