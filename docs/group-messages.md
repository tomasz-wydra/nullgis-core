# Group messages and receipts (`v1`)

This document specifies how a member writes one message to a group defined in the organisation directory, and how recipients report back that the message was delivered, read or acknowledged. It is the contract implemented by `nullgis_core.group` (`nullgis-core` 0.13.0 and later). Groups themselves (who belongs, who may write) are defined in [org-certificates.md, section 6](org-certificates.md#6-groups); this document builds on that one and uses its encoding and identifiers.

Status: format version 1. This is a project specification, not an audited standard. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

---

## 1. Goals and design

The first use is an incident: a shift manager sends one instruction to the whole crisis team and needs to know who received it, who opened it and who accepted it.

- **Fan-out, no group key.** A group message is sent as one ordinary message envelope (format v4 since 0.16.0, [message-envelope.md](message-envelope.md)) per recipient, each sealed with NaCl `Box` from the sender to that recipient. There is no shared group key and no group state to keep in sync (no MLS). The cost is one envelope per recipient, which is acceptable for crisis teams of tens to low hundreds of people.
- **The group header is inside the ciphertext.** The relay sees N unrelated envelopes. It learns neither that they belong together, nor the group, nor its size.
- **One signature for all copies.** The body, including the group header, is signed once with the sender's Ed25519 key. Every recipient gets byte-identical bodies, so copies can be compared later (for example in an exported incident record), and a body cannot be presented as addressed to another group.
- **Recipients enforce rights.** As for group definitions, the receiving client checks the sender against its own verified directory; the relay is not trusted with any of it.
- **Receipts go to the sender only,** batched, with the highest state reached per message. Only acknowledgements are signed, because only they need to convince a third party.

## 2. Message types

| Value | Name | Direction | Body |
|---|---|---|---|
| 7 | `GROUP_MESSAGE` | sender → each recipient | group message (section 3) |
| 8 | `GROUP_RECEIPT` | recipient → sender of the messages | receipt (section 5) |

Both are ordinary messages: the receive window and the replay register of the envelope apply to each envelope.

## 3. Group message

```json
{
  "v": 1,
  "org_id": "<org_id>",
  "group_id": "<16 B>",
  "message_id": "<16 B>",
  "sent_at": 1800000000,
  "sender_serial": "<16 B>",
  "ack_required": true,
  "kind": "text",
  "lines": ["Incydent: wyłączcie zdalny dostęp VPN do SCADA.", "Potwierdźcie przyjęcie."],
  "sig": "<64 B>"
}
```

Encoding as in [org-certificates.md, section 3](org-certificates.md#3-encoding): canonical JSON, base64url binaries, no unknown fields, `v` must be 1.

| Field | Rules |
|---|---|
| `org_id` | the organisation of the directory |
| `group_id` | a group in the directory |
| `message_id` | 16 random bytes chosen by the sender, the **same in every copy**; receipts refer to it. Independent of the envelope's own message ID |
| `sent_at` | sender's clock, Unix seconds (not verified by anyone; ordering and display only) |
| `sender_serial` | serial of the sender's certificate used to sign |
| `ack_required` | boolean; the sender asks every recipient to acknowledge explicitly |
| `kind` | `"text"` (the only kind in v1) |
| `lines` | the text as a non-empty array of at most 500 strings, joined with `\n`. Canonical JSON has no control characters, so line breaks are carried this way. The joined text is 1–8000 characters, not only whitespace, without control characters. Senders SHOULD convert `\r\n` and `\r` to line breaks and tabs to four spaces before signing |
| `sig` | Ed25519 signature, context `group-message`, over the canonical JSON of the object without `sig`, made with the signing key of the certificate `sender_serial` |

The canonical body is at most 32 KiB, so that a sealed envelope stays within the relay's default 64 KiB payload limit.

## 4. Sending and receiving

### 4.1. Sender

1. Take the recipients from the current verified directory: the active certificates of the group's members (`Directory.group_recipients`, one certificate per device: if the directory holds several active certificates of one X25519 key, for example the old one of a renewed device, only the newest by `(issued_at, serial)` is used, as for `Directory.find_by_box_key`; since 0.18.0), normally without the sender's own `member_id` (`group.recipients(..., exclude_member_ids=...)`). Applications MAY exclude other entries they know to be technical (for example a recovery key).
2. Build and sign the body once (`group.create_message`).
3. Seal one envelope of type `GROUP_MESSAGE` per recipient certificate and send it to that recipient's mailbox.

The sender SHOULD remember the recipient list per message: receipts are counted against the people the message was sent to, even if the directory changes later.

### 4.2. Recipient

A receiving client MUST, against its current verified directory (`group.verify_message`):

1. require `org_id` to be the directory's organisation;
2. find the certificate `sender_serial` in the directory; it MUST be present, not revoked, active (valid or within the grace period), and its `box_key` MUST equal the authenticated sender key of the envelope. A message signed with an older certificate of the same device stays valid while that certificate is in the directory;
3. check that the sender may write to the group (`Directory.check_group_sender`, [org-certificates.md, section 6](org-certificates.md#6-groups));
4. verify `sig` with that certificate's `sign_key`;
5. SHOULD check that the recipient itself belongs to the group.

A message that fails a check MUST be rejected visibly (without showing its text) and MUST NOT be shown as a group message.

The envelope's replay register works per envelope ID. A sender (or a relay replaying an old envelope inside the receive window, see [SECURITY.md](../SECURITY.md)) could resend the same body in a new envelope; the receiving application MUST therefore also keep the `(sender member, message_id)` pairs it has accepted and drop repeats.

## 5. Receipts

```json
{
  "v": 1,
  "org_id": "<org_id>",
  "group_id": "<16 B>",
  "from_serial": "<16 B>",
  "entries": [
    {"message_id": "<16 B>", "state": "acknowledged", "at": 1800000120, "sig": "<64 B>"},
    {"message_id": "<16 B>", "state": "read", "at": 1800000030}
  ]
}
```

| Field | Rules |
|---|---|
| `from_serial` | the serial of the recipient's certificate; its `box_key` MUST be the envelope's sender key |
| `entries` | 1–128 entries, sorted by `message_id` (as base64url text), one per message |
| `state` | `delivered` < `read` < `acknowledged`; an entry carries the highest state reached, a higher state implies the lower ones |
| `at` | when that state was reached, recipient's clock, Unix seconds |
| `sig` | present **only** for `acknowledged`: Ed25519, context `group-ack`, over the canonical JSON `{"at":…,"from_serial":…,"group_id":…,"message_id":…,"org_id":…,"v":1}` (`group.ack_payload`), with the signing key of `from_serial` |

The canonical receipt is at most 32 KiB.

Meaning of the states (for interoperable user interfaces):

- `delivered`: the message is stored on the recipient's device. Sent automatically.
- `read`: the message was shown to the user in an active window. Sent automatically.
- `acknowledged`: the user explicitly accepted the message (for example an "Acknowledge" button under a message with `ack_required`). Once only, cannot be withdrawn.

A receipt is sealed in an envelope of type `GROUP_RECEIPT` to the **sender of the messages** it lists (never to the whole group). Clients SHOULD batch: collect states for a few seconds and send one receipt per sender and group, so that a team behind one address does not hit relay rate limits (`SEND_PER_IP_PER_MIN`) and the sender's mailbox (`MAX_QUEUE`) does not fill with receipts. An acknowledgement SHOULD be sent without delay.

The sender verifies a receipt with `group.verify_receipt`: same organisation, known group, an active certificate `from_serial` belonging to the envelope's sender key, and every acknowledgement signature. Whether the listed messages are the sender's own and were sent to that member is for the application to check against what it sent; entries for unknown messages are ignored.

An acknowledgement can be verified later by anyone holding the acknowledging member's certificate (`group.verify_ack`), for example to document an incident. `delivered` and `read` are authenticated to the sender by the envelope only and are not evidence for a third party.

## 6. Limits summary

| Item | Limit |
|---|---|
| text | 8000 characters, 500 lines |
| group message body | 32 KiB |
| receipt entries | 128 |
| receipt body | 32 KiB |
| identifiers (`group_id`, `message_id`, serials) | 16 bytes |

## 7. Known limitations

- **No sequence numbers or loss detection.** As for direct messages, a relay can drop or delay the copy for one recipient. The sender sees it only as a missing `delivered` receipt.
- **Recipients are fixed by the sender's directory.** A sender with an older directory does not reach members added since then; earlier messages are never re-sent, so members who join later do not see earlier group messages.
- **Different content per recipient is possible but provable.** A modified client could sign and send different bodies to different members. Each body is signed, so the difference can be shown by comparing copies, but clients do not compare them automatically.
- **One device per certificate.** A person with two devices has two certificates; each device receives and acknowledges separately.
- **Clocks.** `sent_at` and `at` are the devices' clocks, not verified by any third party.
- **No forward secrecy** and **the signing key is derived from the X25519 key**, as for all of `nullgis-core` (see [SECURITY.md](../SECURITY.md)).

## 8. Test vectors

`packages/nullgis-core/tests/vectors/group-v1.json` (with the organisation, keys and directory of `org-v2.json`; rebuilt in 0.19.0 because the directory changed, the group documents did not) contains a group message with two lines and `ack_required`, the acknowledgement payload, and a receipt with one acknowledgement and one `read` entry, with the sender keys needed to verify them. All values are deterministic and rebuilt by the test suite (`generate_group_vectors.py`). The keys are published test values and must never be used for anything else.
