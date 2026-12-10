# Security Policy

NULLGIS is end-to-end encryption software, so security reports get priority over any other work. Thank you for taking the time to report responsibly.

## Supported versions

| Component | Supported |
|-----------|-----------|
| `nullgis-core` – latest released minor version | ✅ security fixes |
| `nullgis-core` – older versions | ❌ please upgrade |
| Code under the `legacy-0.3` tag (demo relay and desktop client) | ❌ unmaintained, do not deploy |

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a vulnerability.**

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. This creates a private advisory visible only to you and the maintainer.

Please include:

- the affected component and version (or commit),
- a description of the issue and its impact,
- steps to reproduce or a proof of concept,
- whether you plan to publish your findings, and when.

Reports in English or Polish are welcome.

## What to expect

| Step | Target time |
|------|-------------|
| Acknowledgement of your report | within 21 days |
| Initial assessment (confirmed / not a vulnerability / need more information) | within 45 days |
| Fix or mitigation for confirmed issues | within 90 days, sooner for critical issues |

We follow coordinated disclosure: please give us the time above before publishing. Once a fix is released, we publish a GitHub security advisory and, if you agree, credit you by name.

NULLGIS is maintained by a single person, so these are targets that leave room for travel and holidays, not a contractual SLA. Critical issues are handled as soon as possible.

## Scope

In scope:

- cryptography and key handling in `packages/nullgis-core` (encryption, key file format, fingerprints, contact key changes),
- the relay client, its mailbox authentication and the organisation directory endpoints (`relay_auth`, specified in `docs/relay-auth.md`), the QR payload format and the Ed25519 signing key and signatures in `packages/nullgis-core`,
- organisation certificates, the signed directory, group sending rights, invitations and join requests (`org`, specified in `docs/org-certificates.md`).

Vulnerabilities in NULLGIS itself (desktop application or relay server) can be reported the same way.

Out of scope:

- attacks that require full control of the user's unlocked device or operating system,
- denial of service by sending large volumes of traffic to a self-hosted relay,
- social engineering of users or the maintainer,
- vulnerabilities in third-party dependencies without a demonstrated impact on NULLGIS (please report those upstream),
- code under the `legacy-0.3` tag,
- the known limitations listed below.

## Known limitations

These are documented design properties, not vulnerabilities. Reports that only restate them will be closed, but proposals to improve them are very welcome as regular issues.

- **No forward secrecy.** Messages are encrypted with static X25519 keys (NaCl `Box`). If a private key is compromised, previously captured ciphertexts from or to that key can be decrypted.
- **Relay metadata.** The relay sees SHA-256 hashes of the sender's and recipient's public keys, message sizes and timing. It never sees plaintext.
- **Relay sessions are bearer tokens.** Mailbox access uses a short-lived token obtained by challenge-response (`docs/relay-auth.md`). Whoever obtains the token, for example a TLS terminator in front of the relay, can read and delete that mailbox's ciphertexts until the session expires or is revoked. Since 0.14.0 clients also send with that session, so the same token lets its holder send as that mailbox to the relay. The `from` field of a message sent without a session is not authenticated by the relay.
- **Relay access control and revocation are enforced by the relay.** A relay in `members` mode (`docs/relay-auth.md` section 10, since 0.14.0) lets only members of the organisations it serves write to each other (keys without a certificate may write only to administrators, for join requests), refuses revoked keys and ends their sessions. This protects against outsiders using the relay, not against a malicious relay operator, who can ignore both. Recipients therefore still verify every certificate and revocation themselves.
- **What a relay may record.** Besides the metadata above, the reference relay (`nullgis-server` 0.3.0 and later) keeps a metadata log for each organisation it serves, readable by the organisation's administrators: session openings (at most one per mailbox per hour), refused logins and sends, directory publications, revocations applied, full mailboxes, rate-limit hits, retention changes and administrators' reads of the log. Entries carry the time, the event type, the mailbox hash and the member's name from the directory. They carry no IP addresses, message ids, sizes or content. The relay also keeps the time of each member's last login, to the minute. Retention is set by the organisation (default 90 days for the log). Other relay implementations may record more; the log is the relay operator's statement, not evidence that cannot be altered.
- **File links (since 0.15.0) are bearer credentials.** A relay that stores files hands a member a presigned URL for one package (`docs/relay-auth.md` section 11). Whoever obtains the URL before it expires (10 minutes on the reference relay), for example a TLS terminator in front of the storage, can download that encrypted package or, for an upload link, put another package of the same size in its place; the recipient detects a substituted package when opening it, but not its absence. The relay learns the package size, the uploader and the members that ask for download links, and deletes packages after the organisation's retention. Any active member that knows an object ID can download that (encrypted) package.
- **Replay protection is local and time-bounded.** Since 0.5.0 each message carries a random ID and a sender timestamp inside the ciphertext (since 0.6.0 also a content type, since 0.10.0 also the sender's public key, which the receiver checks so that a message cannot be reflected back to its own sender as the contact's message; 0.5.0–0.9.x were affected). A receiver accepts a message once per sender and ID, and only if its timestamp is within the receive window (default: 30 days back, 10 minutes ahead). The register of seen IDs lives on each device: a second device, or a device whose data directory was wiped, can accept a replay of a message that is still inside the window. The timestamp is the sender's clock and is not verified by any third party. File packages (content type `FILE_PACKAGE`) are deliberately exempt: they can be opened any number of times and at any age. The content type keeps them apart from messages, so a package cannot be replayed as a message.
- **Loss is detected late and not recovered.** Since 0.16.0 (envelope v4, `docs/message-envelope.md`) every message carries the sender device's series and a number counted per recipient, inside the ciphertext, so a receiver notices envelopes that a relay dropped or reordered, and two devices sending with one key (a copied data directory). A gap becomes visible only when a later message from the same sender arrives, so the loss of the last message goes unnoticed until then; the receiver learns that something is missing, not what, and the sender learns nothing. A dropped message, one that expired at the relay and one sealed but never sent look the same. The counters live on each device: a device restored from a backup must start a new series (`JsonFileSequenceStore`: delete `sequences.json`), or its numbers repeat and its contacts see duplicates. File packages carry no number. Before 0.16.0 the envelope had no sequence number at all.
- **Trust on first use.** A contact's identity is only as strong as the out-of-band fingerprint check. `nullgis-core` tracks a `verified` flag per contact and refuses silent key changes, but it is up to the client to show unverified contacts clearly.
- **QR codes are not authenticated.** A NULLGIS QR code (`qr_payload`) is plain, unsigned JSON. Anyone who sees it learns the public key and relay address. Anyone who can replace a printed or displayed code can substitute their own key. The fingerprint comparison is what establishes identity.
- **The signing key is derived from the encryption key.** The Ed25519 key is computed from the X25519 private key (one-way, domain-separated BLAKE2b). Whoever obtains the X25519 private key can also sign as that identity; the two keys cannot be rotated or revoked separately. Signing keys of other people are distributed only through organisation certificates (since 0.12.0).
- **Organisations have one key without rotation.** An organisation (`org`, since 0.12.0) is anchored in a single Ed25519 organisation key. If it is lost, it can only be restored from a backup; if it is compromised, the attacker can issue certificates (each one is visible to all members as a directory event) and the organisation has to be created again. Delegated issuers are reserved in the format but not defined.
- **Revocation is not instant.** A revoked certificate stops being trusted when a client fetches the new directory. A relay can withhold new directories until the current one expires (default 7 days); after that clients warn but keep working, by design, so that an incident channel is not blocked by an unavailable administrator.
- **The relay knows the organisation's membership.** The directory is signed, not encrypted: the relay sees names, titles, roles and public keys of all members. Only members can fetch it, but the relay operator can read it. Since 0.19.0 an organisation may list up to three relays in its directory (`relays`); each of them knows the membership.
- **Invitations are not authenticated.** Like every QR code, an invitation can be replaced. Joining is safe only if the person compares the organisation fingerprint with an independent source; the confirmation code protects against an intercepted invitation only if it is compared by phone (mandatory for administrators). Since 0.17.0 the code also covers the key shared by the device and the administrator, so whoever intercepted the invitation cannot compute the real person's code in advance and search for keys of their own that match it; before 0.17.0 such a search took about a minute.
- **Group sending rights are enforced by recipients.** Any member can technically encrypt a message to any other member; the receiving client rejects group messages from senders without the right in the directory. A modified client can therefore send to individuals, but not have the message accepted as a group message.
- **Group messages (since 0.13.0) are fan-out without loss detection.** A group message is one envelope per recipient. A relay can drop or delay the copy for one recipient; the sender notices only a missing `delivered` receipt, and the recipient (since 0.16.0) only when a later message from the same sender arrives. Recipients are taken from the sender's directory, so members added since the sender's last directory fetch are not reached, and people who join later never see earlier messages. A modified client could send different signed bodies to different members; the signatures make this provable, but clients do not compare copies automatically. Only acknowledgements are signed; `delivered` and `read` receipts are authenticated to the sender by the envelope and are not evidence for third parties. The receiving application must keep the IDs of accepted group messages, because the envelope's replay register works per envelope.
- **A reserve relay is not a replica (since 0.19.0).** Relays listed in one directory share no state: mailboxes, sessions, the relay log and retention settings are per relay. Messages waiting on a relay that goes down are not moved to the next one; they are delivered when it returns or expire there. A client switches relays only on network errors, timeouts or `5xx` answers, so a relay that accepts messages and silently drops them is not avoided automatically; sequence numbers (envelope v4) make such loss visible. The list is signed with the organisation key, so a relay cannot redirect members to another relay.
- **Optional key passphrase.** The private key file is protected with Argon2id only if the user sets a passphrase; legacy unencrypted key files are still accepted.
