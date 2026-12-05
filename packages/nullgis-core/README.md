# nullgis-core

End-to-end encryption core library for NULLGIS — NaCl (libsodium) keypair management,
versioned private key file format, versioned message envelope with replay protection,
versioned QR code payload, an Ed25519 signing key derived from the identity,
contact verification (TOFU) and a relay client with mailbox authentication.

Storage of chat history and settings is left to the application. `ChatStore` and `AppSettings`,
which wrote plaintext JSON, were removed in 0.4.0.

## Installation

```bash
pip install -e .
```

## Usage

```python
from nullgis_core import AuthenticatedRelayTransport, EncryptionManager

# Generate or load your NaCl keypair
mgr = EncryptionManager(data_dir="/path/to/data")
print(mgr.export_public_key())

# Add a contact and encrypt a message
mgr.add_contact("Alice", alice_public_key_b64)
ciphertext = mgr.encrypt("Alice", "Hello, Alice!")

# Send via relay (with this mailbox's session since 0.14.0)
relay = AuthenticatedRelayTransport(
    "https://relay.example.com", mgr.export_public_key(), mgr.private_key)
relay.send(alice_public_key_b64, ciphertext, sender_pubkey_b64=mgr.export_public_key())
```

## Relay client

`nullgis_core.relay_auth` implements the client side of the relay protocol,
specified in [`docs/relay-auth.md`](../../docs/relay-auth.md): sending, mailbox
authentication by challenge-response with the X25519 key (the token stays in
memory only), long polling and acknowledgement.

```python
def on_delivery(relay_msg_id, from_hash, payload) -> bool:
    store(relay_msg_id, from_hash, payload)   # durable first
    return True                               # only then is the message ACKed

relay = AuthenticatedRelayTransport(
    "https://relay.example.com", mgr.export_public_key(), mgr.private_key,
    last_message_id=last_stored_relay_id,      # your durable cursor
    on_status=show_to_user,                    # persistent problems only
)
relay.on_delivery = on_delivery
relay.start_polling()
...
relay.stop_polling()       # non-blocking; cancels a parked long poll, revokes the session
                           # (single use: create a new transport to poll again)
```

- Delivery is *durable before ACK*. A handler that returns `False` or raises
  stops the batch, and the message stays on the relay.
- The token is sent only over HTTPS. Plain HTTP is allowed for loopback hosts,
  or for remote hosts with `allow_insecure_http=True`. Redirects are never
  followed.
- A 401 renews the session once, 403 backs off for a long time, 429 honours
  `Retry-After`, and network errors back off exponentially with jitter.
- `send_message()` sends without a transport object: anonymously, or with
  `session=` a `RelaySession` of the sender's mailbox. Since 0.14.0
  `AuthenticatedRelayTransport.send()` uses its session, so the relay knows
  the sender and a relay in `members` mode accepts the message.

- File links (since 0.15.0): members of an organisation whose relay stores
  files ask it for a short-lived presigned URL for one package and move the
  bytes directly to or from the storage (section 11 of the specification):

```python
from nullgis_core import file_ref, relay_auth

link = relay_auth.request_upload(session, org_id, len(package))
relay_auth.upload_package(link, package)
descriptor = file_ref.FileRef(link.object, link.size).to_json()
mgr.encrypt("Alice", descriptor, type=MessageType.FILE_DESCRIPTOR)

ref = file_ref.parse(received_descriptor)       # recipient
link = relay_auth.request_download(session, org_id, ref)
package = relay_auth.download_package(link)
```

The unauthenticated `RelayTransport` was removed in 0.8.0. Relays require a
mailbox session for reading and acknowledging.

## Protecting the private key at rest

`my_private_key.bin` can be wrapped in a versioned container (`nullgis_core.keyfile`)
that derives a key with Argon2id and seals the private key with a `SecretBox`. A
password is optional: files written by earlier versions (raw 32 bytes) still load
unchanged, so existing installations keep working.

```python
from pathlib import Path
from nullgis_core import EncryptionManager, keyfile

key_path = Path("/path/to/data/my_private_key.bin")

# Ask for a password only when the file actually needs one
if keyfile.path_is_encrypted(key_path):
    mgr = EncryptionManager(data_dir="/path/to/data", passphrase=prompt_user())
else:
    mgr = EncryptionManager(data_dir="/path/to/data")
    mgr.set_passphrase("correct horse battery staple")  # migrates a legacy file
```

A wrong password raises `InvalidPassphrase`; a missing one on an encrypted file
raises `PassphraseRequired`. There is no recovery path — losing the password
means losing the identity stored on that device.

## Verifying a contact's identity (TOFU)

Encryption alone does not tell you *who* you are talking to. Every public key has
a `fingerprint` — SHA-256 over the raw 32 key bytes, rendered as grouped
uppercase hex — meant to be compared with the contact over a separate channel
(call, video, in person).

```python
print(mgr.my_fingerprint())          # read this out to your contact
print(mgr.fingerprint("Alice"))      # what you have stored for them
mgr.verify_contact("Alice", "…")     # raises FingerprintMismatch if it differs
mgr.is_verified("Alice")             # True once confirmed out-of-band
```

Re-adding an existing contact with a **different** public key raises
`KeyConflictError` instead of quietly replacing it — silent replacement was a
man-in-the-middle vector. Pass `allow_key_change=True` only after the user has
knowingly approved the new fingerprint (e.g. the contact reinstalled the app);
any key change resets `verified` to `False`.

`add_contact` removes whitespace from a pasted key, rejects any other
character outside the base64 alphabet and stores the canonical spelling
(`nullgis_core.keys.canonical_public_key`). `rename_contact` refuses a name
that is already taken instead of overwriting that contact.

> **Two different hashes of a public key — do not mix them up.**
> `pubkey_hash` is SHA-256 over the **base64 string** and identifies the relay
> inbox; it is part of the wire protocol, so every client must hash the base64
> form. `fingerprint` is SHA-256 over the **raw key bytes** and is the value
> shown to humans, stable regardless of base64 variant. Derive mailbox ids
> only with `nullgis_core.keys.mailbox_id` (also `pubkey_to_hash`), which
> hashes the canonical spelling.

## Message format and replay protection

Every message is a versioned envelope (`nullgis_core.envelope`), format v4 since 0.16.0
(specification: `docs/message-envelope.md` in the repository):

```
base64( "NGM1" | version=4 | Box(nonce || ciphertext) )
Box plaintext: header copy (5 B) | content type (1 B) | sender public key (32 B) | message ID (16 random bytes) | timestamp ms (uint64 BE) | series (8 B) | sequence number (uint64 BE) | UTF-8 body
```

```python
from nullgis_core import envelope

sealed = envelope.seal(my_private_key, recipient_public_key, "text",
                      sequence=store.next_outgoing(recipient_id))
opened = envelope.open_envelope(my_private_key, sender_public_key, sealed.ciphertext)
```

The sender's public key is inside the ciphertext and is checked against the
expected sender when opening. NaCl `Box` uses the same shared key in both
directions, so without it a message Alice sent to Bob, put back into Alice's
mailbox with `from` = Bob, opened as a message *from* Bob (reflection; affects
0.5.0–0.9.x). `seal` writes the key derived from `my_private_key`, so a caller
cannot claim another sender.

The content type, sender key, message ID and timestamp are inside the
ciphertext, so the relay sees none of them. The header is repeated inside the ciphertext because
NaCl `Box` has no associated data; comparing the two copies binds the version
to the authenticated content. The envelope adds 123 bytes (`envelope.OVERHEAD`).
Timestamps later than year 9999 (`envelope.MAX_TIMESTAMP_MS`) are rejected when
opening, for file packages too, because they cannot be represented as a date.

**Breaking changes:** bare `Box` ciphertexts written by 0.4.0 and earlier are
rejected with `InvalidCiphertextFormat`, and v1 (0.5.0), v2 (0.6.0–0.9.x) and v3
(0.10.0–0.15.x) envelopes with `UnsupportedMessageFormat`. All parties must upgrade together.
Since 0.10.0 `envelope.seal` and `envelope.open_envelope` take the two keys
instead of a ready `Box`.

**0.11.0 renames the project to NULLGIS.** The package is now `nullgis-core`
(import `nullgis_core`, base exception `NullgisError`), and every identifier in
the formats changes with it: envelope magic `NGM1`, key file magic `NGK1`,
signature prefix `NGS1`, signing-key personalisation `b"nullgis:ed25519:"` (so
derived Ed25519 keys differ from 0.10.0) and relay protocol
`nullgis-relay-auth-v1`. Nothing written by 0.10.0 or earlier is accepted.

### Content types

| Value | `MessageType` | Meaning |
|---|---|---|
| 1 | `TEXT` | text shown to the user (default) |
| 2 | `FILE_DESCRIPTOR` | message announcing a stored file package (body: `file_ref` version 2 since 0.15.0, or defined by the application) |
| 3 | `FILE_PACKAGE` | encrypted file package: a stored object, **not** a message |
| 4–127 | – | reserved for future core types (read receipts, group headers, key rotation) |
| 128–255 | – | application-specific, opaque to the core |
| 0 | – | invalid |

An unknown core type raises `UnsupportedMessageType`, so an older client can
ask the user to update instead of showing a control message as text.

```python
mgr.encrypt("Alice", '{"object_ref": "..."}', type=MessageType.FILE_DESCRIPTOR)
msg = mgr.decrypt_message("Alice", ciphertext)   # msg.type tells what it is
mgr.decrypt("Alice", ciphertext)                 # TEXT only, else UnexpectedMessageType

pkg = mgr.encrypt("Alice", package_json, type=MessageType.FILE_PACKAGE)
mgr.open_package("Alice", pkg)                   # any number of times, any age
```

File packages are opened with `open_package()`: authenticity and type are
checked, the replay register and the receive window are not, so a package can
be downloaded again or opened months later. The message path refuses packages
and `open_package()` refuses messages; the content type makes this binding
cryptographic, so a package cannot be replayed as a message or the other way
round.

### Replay protection

`decrypt()` accepts a message once per sender and message ID, and only inside the
receive window: not older than 30 days and not more than 10 minutes in the future
(both configurable). Accepted IDs are kept in `seen_messages.json` next to the key
and pruned once they fall out of the window.

Use a data directory from **one process at a time**. Contacts and the default
register are kept in memory and rewritten as whole files, so a second process
on the same directory would overwrite the first one's changes. To share a
register between processes, pass a database-backed `ReplayStore`.

```python
sent = mgr.encrypt_message("Alice", "Hello")      # .ciphertext, .message_id, .timestamp_ms, .type
msg = mgr.decrypt_message("Alice", ciphertext)    # .text, .type, .message_id, .timestamp_ms, .sent_at
mgr.decrypt("Alice", ciphertext)                  # second time: ReplayedMessage
```

Applications with their own database can pass any `ReplayStore` implementation:

```python
mgr = EncryptionManager(data_dir, replay_store=MyDbReplayStore(), max_message_age=7 * 86400)

# check now, record only after the message is stored, so a crash in between
# does not lose it (the relay delivers it again)
msg = mgr.decrypt_message("Alice", ciphertext, record=False)
store_message(msg)
mgr.mark_seen("Alice", msg)
```

Replay protection is local to one device: a second device of the same person
keeps its own register, and wiping the data directory resets it (messages older
than the window are still rejected).

### Sequence numbers (since 0.16.0)

Every message (all types except `FILE_PACKAGE`) carries the sender device's
series and a number counted per recipient, inside the ciphertext
(`nullgis_core.sequence`). `EncryptionManager` keeps the counters and what it
has seen from each sender in `sequences.json` next to the key, and reports
what each accepted message says:

```python
from nullgis_core import ObservationKind

msg = mgr.decrypt_message("Alice", ciphertext)
if msg.observation.kind is ObservationKind.GAP:
    print(f"{msg.observation.missing} message(s) from Alice did not arrive")
elif msg.observation.kind is ObservationKind.DUPLICATE:
    print("two devices are sending with Alice's key")
```

Kinds: `FIRST`, `IN_ORDER`, `GAP`, `LATE` (fills an earlier gap), `DUPLICATE`,
`NEW_EPOCH` (the sender restored or reinstalled) and `OLD_EPOCH`. A gap shows
only when a later message arrives; nothing is recovered. **When restoring a
data directory from a backup, delete `sequences.json`**, so the device starts a
new series instead of reusing numbers. Applications that keep state elsewhere
pass their own `SequenceStore` (`sequence_store=`); `observe()` is a pure
function for that. Specification: `docs/message-envelope.md`.

## Signing key (Ed25519)

Since 0.7.0 every identity also has an Ed25519 signing key (`nullgis_core.signing`).
It is **derived** from the X25519 private key, so nothing new is stored and
existing identities have one immediately:

```
seed = BLAKE2b-256(key = x25519_private_key, data = b"signing-key/v1", person = b"nullgis:ed25519:")
```

Any standard BLAKE2b implementation reproduces it (see the known-answer test).
The derivation is one-way, and the two keys form one identity: they are
rotated together.

Signatures are detached and bound to a context, so a signature made for one
purpose is never valid for another:

```python
sig = mgr.sign("org-cert", payload_bytes)                 # 64 bytes
signing.verify(peer_signing_key_b64, "org-cert", payload_bytes, sig)  # raises SignatureError
mgr.export_signing_public_key()                           # base64 Ed25519 public key
```

Signed bytes are `b"NGS1" | len(context) | context | message`. The context is
1–64 characters of `a-z 0-9 . - _ :`. How contacts learn and trust each other's
signing keys is not defined yet; it comes with organisation certificates.

## QR codes

`nullgis_core.qr_payload` defines what a NULLGIS QR code contains: compact JSON
with a format version and a content type, so a scanner can tell a contact from a
future invitation or message and refuse what it does not understand.

```python
from nullgis_core import qr_payload

text = qr_payload.contact_payload(mgr.export_public_key(), "https://relay.example.com")
# {"v":1,"type":"contact","public_key":"…","relay_url":"https://relay.example.com"}

card = qr_payload.parse(scanned_text)   # ContactCard(public_key, relay_url)
card.fingerprint                        # still compare out of band before trusting it
```

| Field | Required | Meaning |
|---|---|---|
| `v` | yes | format version, only `1` |
| `type` | yes | `"contact"`; `"invite"` and `"message"` are reserved and rejected for now |
| `public_key` | for `contact` | canonical base64 of the 32-byte public key |
| `relay_url` | no | `http(s)` relay of the contact, without credentials |

Unknown fields are ignored, so optional fields can be added within v1. The
payload is neither encrypted nor signed: a scanned key is as unverified as a
typed one. The pre-0.7.0 payload `{"public_key": …}` is not accepted.

## Errors

All exceptions derive from `NullgisError`:

| Exception | Raised when |
|---|---|
| `PassphraseRequired` | the key file is encrypted but no password was supplied |
| `InvalidPassphrase` | the supplied password does not unseal the key file |
| `UnsupportedKeyFormat` | the key file header is not a format this version understands, or its Argon2id parameters are out of range (opslimit ≤ 10, memlimit ≤ 1 GiB; checked before any password prompt) |
| `KeyConflictError` | a contact already exists with a different public key |
| `FingerprintMismatch` | `verify_contact` received a fingerprint that does not match |
| `InvalidCiphertextFormat` | the ciphertext is not valid base64, has no envelope header (pre-0.5.0 message) or is truncated |
| `UnsupportedMessageFormat` | the envelope uses another format version (newer, or v1 from 0.5.0) |
| `UnsupportedMessageType` | the content type is not defined in this version (subclass of the above) |
| `UnexpectedMessageType` | a known type in the wrong place (package to the message path, non-text to `decrypt()`) |
| `MessageExpired` | the message timestamp is outside the receive window |
| `ReplayedMessage` | the same message (sender + message ID) was already accepted |
| `DecryptionError` | decryption or authentication failed (parent of the seven above) |
| `ReplayStoreError` | the register of received messages cannot be read (corrupted file) |
| `InvalidQrPayload` | scanned text is not a NULLGIS QR code, or a field is malformed |
| `UnsupportedQrPayload` | a NULLGIS QR code of a newer version or an unsupported type |
| `SignatureError` | a signing key or signature is malformed, or a signature does not verify |
| `RelayAuthError` | mailbox authentication failed (bad challenge, redirect, rejected session); subclasses `RelayPermissionError` (403; also a `members` relay refusing a non-member) and `RelayInsecureTransportError` (HTTP to a remote host) |
| `RelayRateLimited` | the relay answered 429 (`retry_after` in seconds or `None`) |
| `RelayUnavailable` | network error, timeout, 5xx or a send the relay did not accept |
| `LocalDeliveryError` | the delivery handler failed; the message was not acknowledged |

`decrypt()` raises `DecryptionError` rather than leaking `nacl.exceptions.CryptoError`,
so callers can distinguish "this payload is not for me / was tampered with" from
a genuine bug. Whitespace inside the ciphertext (line wrapping from email or
chat clients) is tolerated, then base64 is validated strictly.
