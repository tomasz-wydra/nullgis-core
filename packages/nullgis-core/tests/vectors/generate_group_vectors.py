# SPDX-License-Identifier: Apache-2.0
"""Test vectors for group messages and receipts (v1), for other
implementations.

Every value is deterministic (keys from fixed seeds, Ed25519 signatures are
deterministic), so ``tests/test_group.py`` rebuilds them and compares. The
directory, organisation key and member keys are the ones of
``org-v2.json``.

Regenerate (only when the format changes on purpose)::

    python -m tests.vectors.generate_group_vectors    (from packages/nullgis-core)
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from nacl.public import PrivateKey

from nullgis_core import group, org

from . import generate_org_vectors as org_vectors

PATH = Path(__file__).with_name("group-v1.json")
MESSAGE_ID = bytes([0xF0] * 16)
MESSAGE_ID_2 = bytes([0xF1] * 16)
TEXT = "Incydent: wyłączcie zdalny dostęp VPN do SCADA.\nPotwierdźcie przyjęcie."


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def build() -> dict:
    base = org_vectors.build()
    now = org_vectors.NOW
    key = base["org_key"]
    directory = org.parse_directory(base["directory"], key)
    admin = PrivateKey(org_vectors.ADMIN_SK)
    member = PrivateKey(org_vectors.MEMBER_SK)
    admin_cert = org.parse_certificate(base["admin_certificate"], key)
    member_cert = org.parse_certificate(base["member_certificate"], key)

    message = group.create_message(admin, admin_cert, org_vectors.GROUP_ID, TEXT,
                                   ack_required=True, message_id=MESSAGE_ID, now=now)
    receipt = group.create_receipt(member, member_cert, org_vectors.GROUP_ID, [
        (MESSAGE_ID, group.ACKNOWLEDGED, now + 120),
        (MESSAGE_ID_2, group.READ, now + 30),
    ])
    return {
        "description": "NULLGIS group message and receipt v1 test vectors "
                       "(nullgis-core 0.13.0; rebuilt for organisation formats v2 in 0.19.0). "
                       "Organisation, keys and directory as in "
                       "org-v2.json. Keys are test-only; never use them for anything else.",
        "now": now,
        "org_key": key,
        "directory": base["directory"],
        "sender_box_key": _b64(bytes(admin.public_key)),
        "group_message_text": TEXT,
        "group_message": message.to_json(),
        "ack_payload": group.ack_payload(directory.org_id, org_vectors.GROUP_ID, MESSAGE_ID,
                                         member_cert.serial, now + 120).decode("utf-8"),
        "receipt_box_key": _b64(bytes(member.public_key)),
        "receipt": receipt.to_json(),
        "receipt_states": [e.state for e in receipt.entries],
    }


def main() -> None:
    PATH.write_text(json.dumps(build(), ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
    print(f"wrote {PATH}")


if __name__ == "__main__":
    main()
