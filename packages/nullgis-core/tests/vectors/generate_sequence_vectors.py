# SPDX-License-Identifier: Apache-2.0
"""Test vectors for envelope v4 and sequence observation, for other
implementations.

The envelopes are built here byte by byte from the layout in
``docs/message-envelope.md`` (not with :func:`nullgis_core.envelope.seal`)
and encrypted with fixed nonces, so every value is deterministic and
``tests/test_sequence.py`` rebuilds them, compares and opens them with the
library. The observation steps are inputs and expected results of
:func:`nullgis_core.sequence.observe`.

Regenerate (only when the format changes on purpose)::

    python -m tests.vectors.generate_sequence_vectors    (from packages/nullgis-core)
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from nacl.public import Box, PrivateKey

PATH = Path(__file__).with_name("sequence-v1.json")
SENDER_SK = bytes([0x51] * 32)
RECIPIENT_SK = bytes([0x52] * 32)
EPOCH = bytes.fromhex("a1b2c3d4e5f60718")
EPOCH_2 = bytes.fromhex("0102030405060708")
TIMESTAMP_MS = 1_796_000_000_000


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _envelope(sender: PrivateKey, recipient: PrivateKey, content_type: int,
              message_id: bytes, epoch: bytes, number: int, body: str,
              nonce: bytes) -> dict:
    header = b"NGM1" + bytes([4])
    inner = (header + bytes([content_type]) + bytes(sender.public_key) + message_id
             + TIMESTAMP_MS.to_bytes(8, "big") + epoch + number.to_bytes(8, "big")
             + body.encode("utf-8"))
    sealed = Box(sender, recipient.public_key).encrypt(inner, nonce)
    return {
        "type": content_type,
        "message_id": message_id.hex(),
        "timestamp_ms": TIMESTAMP_MS,
        "epoch": epoch.hex(),
        "number": number,
        "text": body,
        "inner_hex": inner.hex(),
        "ciphertext": _b64(header + bytes(sealed)),
    }


# Each step: the sequence received and the expected kind, ``missing`` and
# state afterwards (``None`` state before the first step).
OBSERVE_STEPS = [
    (EPOCH, 1, "first"),
    (EPOCH, 2, "in_order"),
    (EPOCH, 5, "gap"),           # 3 and 4 missing
    (EPOCH, 4, "late"),
    (EPOCH, 4, "duplicate"),     # a different envelope with number 4: a clone
    (EPOCH, 6, "in_order"),
    (EPOCH_2, 3, "new_epoch"),   # restored device; 1 and 2 of the new series missing
    (EPOCH, 3, "old_epoch"),     # the late envelope of the old series
    (EPOCH_2, 1, "late"),
]


def _observe_vectors() -> list[dict]:
    from nullgis_core.sequence import SequenceNumber, observe

    state = None
    steps = []
    for epoch, number, expected in OBSERVE_STEPS:
        state, observation = observe(state, SequenceNumber(epoch, number))
        assert observation.kind.value == expected, (number, observation)
        steps.append({
            "epoch": epoch.hex(), "number": number,
            "kind": observation.kind.value, "missing": observation.missing,
            "state": state.to_json(),
        })
    return steps


def build() -> dict:
    sender = PrivateKey(SENDER_SK)
    recipient = PrivateKey(RECIPIENT_SK)
    return {
        "description": "NULLGIS message envelope v4 (sequence numbers) and sequence "
                       "observation test vectors (nullgis-core 0.16.0). Keys are "
                       "test-only; never use them for anything else.",
        "sender_private_key": _b64(SENDER_SK),
        "sender_public_key": _b64(bytes(sender.public_key)),
        "recipient_private_key": _b64(RECIPIENT_SK),
        "recipient_public_key": _b64(bytes(recipient.public_key)),
        "envelopes": [
            _envelope(sender, recipient, 1, bytes([0xE1] * 16), EPOCH, 1,
                      "Pierwsza wiadomość", bytes([0x01] * 24)),
            _envelope(sender, recipient, 1, bytes([0xE2] * 16), EPOCH, 2,
                      "Druga wiadomość", bytes([0x02] * 24)),
            _envelope(sender, recipient, 3, bytes([0xE3] * 16), bytes(8), 0,
                      '{"file":"descriptor"}', bytes([0x03] * 24)),
        ],
        "observe": _observe_vectors(),
    }


def main() -> None:
    PATH.write_text(json.dumps(build(), ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
    print(f"wrote {PATH}")


if __name__ == "__main__":
    main()
