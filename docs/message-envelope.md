# Message envelope (`v4`) and sequence numbers

This document specifies the envelope that carries every NULLGIS message and file package between two keys, and the sequence numbers inside it. It is the contract implemented by `nullgis_core.envelope` and `nullgis_core.sequence` (`nullgis-core` 0.16.0 and later). Organisation documents ([org-certificates.md](org-certificates.md)) and group messages ([group-messages.md](group-messages.md)) travel as bodies of this envelope.

Status: format version 4. This is a project specification, not an audited standard. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

---

## 1. Goals

- **Authenticated encryption between two keys** with NaCl `Box` (X25519, XSalsa20-Poly1305).
- **Nothing useful for the relay outside the ciphertext.** The relay sees a 5-byte header and the size. Content type, sender key, message ID, timestamp and sequence number are encrypted.
- **Versioned.** A receiver knows from the header which format it holds and rejects other versions instead of misreading them.
- **Replay and reflection protection.** A message ID and timestamp let the receiver accept each message once within a time window; the sender's key inside the ciphertext stops an envelope from being reflected back to its own sender as the contact's message.
- **Loss and reorder detection (new in v4).** A sequence number per sender device and recipient lets the receiver notice envelopes that never arrived, arrived late, or were sent by two devices sharing one key. It does not recover them (section 6).

## 2. Wire format

The transport form is standard base64 (RFC 4648, with padding) of:

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | magic `NGM1` (ASCII) |
| 4 | 1 | version = `4` |
| 5 | 24 | `Box` nonce, random |
| 29 | .. | `Box` ciphertext: Poly1305 tag (16 bytes) and the encrypted plaintext |

The plaintext inside the `Box` (all integers unsigned big-endian):

| Offset | Length | Field |
|---|---|---|
| 0 | 5 | copy of the outer header (`NGM1` + version) |
| 5 | 1 | content type (section 3) |
| 6 | 32 | sender's X25519 public key, raw bytes |
| 38 | 16 | message ID, random |
| 54 | 8 | sender timestamp, milliseconds since the Unix epoch |
| 62 | 8 | series (`epoch`) of the sender device, random, not all zeros; all zeros for a file package |
| 70 | 8 | sequence number, 1 to 2⁶⁴−1; 0 for a file package |
| 78 | .. | body, UTF-8 |

The envelope adds 123 bytes to the body (`envelope.OVERHEAD`: 5 header, 24 nonce, 16 tag, 78 inner header).

The header is repeated inside the ciphertext because NaCl `Box` has no associated data; comparing the two copies binds the version to the authenticated content.

The sender's key is inside because the shared key of a `Box` is the same in both directions (`Box(a_sk, b_pk) == Box(b_sk, a_pk)`): Poly1305 proves only that one of the two parties sealed the envelope. Without the field, Alice's own message to Bob, put back into Alice's mailbox with `from` = Bob, would open as a message from Bob.

## 3. Content types

| Value | Name | Sequence number | Meaning |
|---|---|---|---|
| 1 | `TEXT` | yes | text shown to the user |
| 2 | `FILE_DESCRIPTOR` | yes | message announcing a stored file package |
| 3 | `FILE_PACKAGE` | **no** | encrypted file package: a stored object, not a message |
| 4–6 | `ORG_*` | yes | organisation documents ([org-certificates.md](org-certificates.md)) |
| 7, 8 | `GROUP_MESSAGE`, `GROUP_RECEIPT` | yes | [group-messages.md](group-messages.md) |
| 9–127 | – | – | reserved for future core types |
| 128–255 | – | yes | application-specific, opaque to the core |
| 0 | – | – | invalid |

A receiver MUST reject a core type it does not know (so an older client asks the user to update instead of showing a control message as text) and MUST reject type 0.

## 4. Sealing

1. Pick the content type. For every type except `FILE_PACKAGE`, take the next sequence number for this recipient (section 5.1) and persist the counter **before** the envelope leaves the device.
2. Draw a random 16-byte message ID and take the current time in milliseconds.
3. Build the inner plaintext with the sender key derived from the sealing private key (an implementation MUST NOT let the caller choose it).
4. Encrypt with `Box(sender_sk, recipient_pk)` and a random nonce; prepend the header.

A send that is retried (for example after a network error) MUST reuse the same envelope, not seal the same text again: a second envelope would take a new number and a new message ID.

## 5. Sequence numbers

### 5.1 Sender

- A device has one **series**: 8 random bytes, not all zeros. It is created with the device's state and MUST be replaced whenever that state is restored from a backup or migrated, so a restored copy never reuses numbers its contacts have already seen.
- The device keeps one **counter per recipient public key**. The first envelope to a recipient carries number 1; each later one the next number, with no holes. A number is never reused within a series, even if the envelope that took it was never sent.
- File packages carry no number (series and number all zeros). They are stored objects that may be downloaded any number of times, not messages in a conversation.

Numbers are counted per recipient so that a receiver learns nothing about how much the sender writes to other people.

### 5.2 Receiver

The receiver keeps, per sender key, a state: the current series, the highest number seen in it, the set of numbers below it that have not arrived, and the series seen before. For each envelope that passed the replay register (a replay of an identical envelope is rejected there and is neither a gap nor a duplicate), it applies `observe(state, sequence)`:

| Case | Result | State change |
|---|---|---|
| no state yet | `first` | state = (series, number) |
| other series, seen before | `old_epoch` (a late envelope from before a restore) | none |
| other series, new | `new_epoch`; `missing` = number − 1 | old series retired; numbers 1..number−1 missing |
| number = highest + 1 | `in_order` | highest = number |
| number > highest + 1 | `gap`; `missing` = number − highest − 1 | the skipped numbers become missing; highest = number |
| number in the missing set | `late` | removed from the missing set |
| number below the tracked range | `late` | none |
| any other number ≤ highest | `duplicate`: a different envelope reused a number, so two devices send with one key (a cloned device or a copied data directory) | none |

The first envelope may carry any number (a contact added later, or a receiver that lost its state): it is the baseline, not a gap.

To bound memory, a receiver SHOULD remember at most 1000 missing numbers and 8 retired series per sender (the reference implementation's limits). Numbers forgotten because of the limit are counted as `late` if they arrive. A gap is computed from the numbers, so a huge jump costs nothing beyond the limit.

What the application shows is its own decision. The reference desktop application reports a gap in the conversation with the sender at once, and a duplicate as a security warning.

### 5.3 Reference implementation

`nullgis_core.sequence`:

- `SequenceNumber(epoch, number)`, `SequenceState`, `observe(state, sequence) -> (state, Observation)` (a pure function), `Observation(kind, sequence, missing)`;
- `SequenceStore` protocol (`next_outgoing(recipient)`, `observe(sender, sequence)`), with `MemorySequenceStore` and `JsonFileSequenceStore` (`sequences.json` in the data directory of `EncryptionManager`, written atomically; a corrupt file raises `SequenceStoreError` rather than starting the counters over).

`EncryptionManager.encrypt_message` takes the number from its store; `decrypt_message` returns the message with `observation` set once it is recorded (or `mark_seen` returns it for `record=False`). Applications that keep their state elsewhere pass their own `SequenceStore`.

## 6. Opening

A receiver MUST check, in this order, and reject the envelope at the first failure:

1. base64 decodes; the magic is `NGM1` (otherwise not a NULLGIS envelope, or a pre-0.5.0 bare `Box`);
2. the version is 4 (newer: ask the user to update; older: the sender must update);
3. `Box` decryption with `Box(my_sk, expected_sender_pk)` succeeds;
4. the plaintext is at least 78 bytes; the header copy equals the outer header;
5. the sender key equals the expected sender's key (rejects reflection);
6. the timestamp is not after 9999-12-31T23:59:59.999Z;
7. the content type is known (section 3);
8. for `FILE_PACKAGE`, series and number are all zeros; for every other type, the series is not all zeros and the number is at least 1;
9. the body is valid UTF-8.

For messages (every type except `FILE_PACKAGE`) the receiver then applies the receive window (default: not older than 30 days, not more than 10 minutes in the future, by the sender's clock), the replay register (once per sender and message ID within the window) and, after recording the message, `observe` (section 5.2). File packages skip the window, the register and the numbers, and the message path refuses them; the content type keeps the two apart.

## 7. Limits of what this detects

- **No recovery.** A receiver learns that something is missing, not what. The sender does not learn it at all.
- **The last message.** A gap becomes visible only when a later envelope from the same sender arrives. An application that needs to know that a channel works must test it (for example a periodic "channel alive" exchange).
- **No reason.** An envelope dropped by the relay, one that expired after the relay's retention and one that was sealed but never sent (the sender crashed after taking the number) look the same.
- **Local state.** The receiver's state is per device; a device whose state is lost starts again with `first`.
- **Freshness wins.** An envelope outside the receive window is rejected before it is observed, so it stays a gap.

## 8. History

| Version | `nullgis-core` | Change |
|---|---|---|
| bare `Box` | ≤ 0.4.0 | no header, ID or timestamp |
| 1 | 0.5.0 | header, message ID and timestamp inside the ciphertext |
| 2 | 0.6.0–0.9.x | content type |
| 3 | 0.10.0–0.15.x | sender's public key (reflection fix) |
| 4 | 0.16.0 | series and sequence number |

Each version accepts only itself: all parties upgrade together. Version 3 was never used with organisation mode in a released client, so 0.16.0 rejects it without a transition period.

## 9. Test vectors

`packages/nullgis-core/tests/vectors/sequence-v1.json`, generated by `tests/vectors/generate_sequence_vectors.py`, which builds the inner plaintext byte by byte from section 2 and encrypts it with fixed nonces:

- fixed sender and recipient keys (test-only);
- three envelopes: two text messages with numbers 1 and 2 in one series, and a file package without a number; each with its expected fields, the inner plaintext in hex and the ciphertext;
- a run of `observe` steps covering `first`, `in_order`, `gap`, `late`, `duplicate`, `new_epoch` and `old_epoch`, each with the expected kind, `missing` and the state afterwards (as `SequenceState.to_json()`: series in hex, highest, sorted missing numbers, the lower bound of tracked numbers and retired series).
