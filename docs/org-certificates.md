# Organisation certificates, directory and enrolment (`v2`)

This document specifies how a NULLGIS organisation vouches for its members: the member certificate, the signed directory with its revocation list and group definitions, the invitation carried in a QR or text code, the join and renewal requests, and the messages that carry them. It is the contract implemented by `nullgis_core.org` and `nullgis_core.qr_payload` (`nullgis-core` 0.12.0 and later; format version 2 since 0.19.0). Another client should be able to join an organisation, verify its directory and enforce group rights using only this document and the test vectors.

How the relay stores and serves the directory (`GET`/`PUT /org/{org_id}/directory`) is part of the relay protocol: [relay-auth.md, section 9](relay-auth.md#9-organisation-directory-since-nullgis-core-0120). Administrator user interface, storage of the organisation key and backups are application matters and are out of scope.

Status: format version 2. This is a project specification, not an audited standard. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

**Changes in version 2** (`nullgis-core` 0.19.0): the relay address moved from each certificate (`relay_url`) to the directory, which lists one to three relays of the organisation (`relays`, [section 5.4](#54-relays)). An organisation can thus have a reserve relay, and changing its relays needs one new directory instead of a new certificate for every member. All organisation documents (certificates, directories, requests, `ORG_DIRECTORY_CHANGED`) carry `v: 2`; version 1 documents MUST be rejected, so an organisation created with an older version has to be created again. The invitation (QR type `invite`) and the group documents of [group-messages.md](group-messages.md) did not change.

---

## 1. Goals and trust model

Without an organisation, NULLGIS uses trust on first use: two people compare key fingerprints out of band. That does not scale to a team of 50 that must reach each other during an incident. With an organisation:

- **Private keys never leave the device.** A member's device creates its X25519 key (and the Ed25519 key derived from it, see `nullgis_core.signing`). The administrator only signs a certificate over the public keys.
- **One fingerprint check per person, once.** Joining requires comparing the organisation fingerprint with an independent source (printout, intranet, phone call). After that every member listed in the directory is confirmed by the organisation.
- **The relay is untrusted.** It stores the directory but cannot forge, alter or (beyond the directory lifetime) silently withhold it. Clients verify everything against the organisation key pinned at join time.
- **Availability first.** An expired directory or certificate leads to a warning, never to a blocked channel. Only revocation blocks.

What it does not protect against: a compromised administrator device (it can issue certificates; every change is visible to all members as an event), and the relay learning the organisation's membership (names, titles, public keys). See [section 11](#11-known-limitations).

## 2. Identifiers and keys

| Item | Definition |
|---|---|
| organisation key | Ed25519 key pair, generated randomly (not derived from any device key) |
| `org_id` | base64url(SHA-256(raw 32-byte organisation public key)), 43 characters |
| organisation fingerprint | the same SHA-256 as upper-case hex in 16 groups of 4 (`5647 5AA7 …`), as for contact fingerprints |
| `serial` | 16 random bytes, unique per certificate |
| `member_id` | 16 random bytes, stable for a person across devices and renewals |
| `group_id` | 16 random bytes |
| invitation token | 16 random bytes, single use |
| `box_key` | the member device's X25519 public key (the key contacts and mailboxes use) |
| `sign_key` | the member device's Ed25519 public key |

## 3. Encoding

All documents use **canonical JSON**:

- UTF-8; object keys sorted by Unicode code point; no whitespace; no duplicate keys;
- strings MUST NOT contain U+0000–U+001F or U+007F, so the only escapes ever produced are `\"` and `\\`; all other characters, including non-ASCII, are written literally in UTF-8 (never as `\u` escapes); lone surrogates are invalid;
- numbers are integers 0 ≤ n ≤ 2^53 − 1, without sign, fraction or exponent;
- `true`/`false` only where a field is boolean; `null` is never used;
- binary values are base64url without padding (RFC 4648 §5), canonical (no non-zero trailing bits);
- arrays whose order has no meaning are sorted ascending and contain no duplicates: certificates and revocations by `serial` (as encoded), groups by `group_id`, lists of IDs and roles by value.

A **signed document** is a JSON object with one extra field `sig`: the Ed25519 signature (base64url, 64 bytes) over the canonical encoding of the same object without `sig`, made with the context-bound scheme of `nullgis_core.signing`:

```
signed bytes = "NGS1" | len(context) (1 byte) | context (ASCII) | canonical JSON without "sig"
```

| Document | Context | Signed by |
|---|---|---|
| member certificate | `org-cert` | organisation key |
| directory | `org-directory` | organisation key |
| join or renewal request | `org-enroll` | the requesting device's Ed25519 key |

Parsers MUST accept only the canonical encoding (re-encode and compare bytes), MUST reject unknown fields and MUST reject any `v` other than 2. Anything that fails to decode, including an integer literal too long for the parser (Python 3.11+ refuses more than 4300 digits) or nesting too deep for it, MUST be reported as a malformed document (`InvalidOrgDocument`, since 0.18.0), never as an unexpected error: an application that fails on one item of a mailbox in another way may retry it forever. A parser SHOULD check `v` before the other fields, so that a document of another version is reported as unsupported rather than malformed. Negative vectors are in `tests/vectors/org-v2.json` (`invalid`, `invalid_join_request`). Version 2 has no optional extensions: a new field requires `v: 3`. This makes every document have exactly one byte representation and one digest, and prevents an older client from silently ignoring a field that carries meaning.

## 4. Member certificate

```json
{
  "box_key": "<X25519, 32 B>",
  "issued_at": 1800000000,
  "issuer": "<org_id>",
  "member_id": "<16 B>",
  "name": "Jan Kowalski",
  "not_after": 1831536000,
  "not_before": 1800000000,
  "org_id": "<org_id>",
  "role": "member",
  "serial": "<16 B>",
  "sig": "<64 B>",
  "sign_key": "<Ed25519, 32 B>",
  "title": "Dyżurny SCADA",
  "v": 2
}
```

| Field | Rules |
|---|---|
| `name` | 1–128 characters, no leading or trailing whitespace; assigned by the administrator |
| `role` | `"admin"` or `"member"` |
| `title` | optional, 1–128 characters, display only; omitted when empty |
| `issued_at`, `not_before`, `not_after` | Unix seconds; `not_after` > `not_before` |
| `issuer` | the key that signed the certificate. In v2, as in v1, it MUST equal `org_id`. The field exists so delegated issuers can be added later without a format change |

Maximum encoded size: 8 KiB.

**Validity at time *t*** (revocation aside):

| Status | Condition | Meaning |
|---|---|---|
| not yet valid | *t* + 600 s < `not_before` | not a confirmed member |
| valid | otherwise, *t* ≤ `not_after` | confirmed member |
| expired | `not_after` < *t* ≤ `not_after` + 30 days | still confirmed; the client SHOULD warn |
| lapsed | later | no longer confirmed by the organisation (treated as an unverified contact) |

A certificate names no relay: every member has a mailbox on each relay of the directory ([section 5.4](#54-relays)). Version 1 certificates had a required `relay_url`.

A device has one key and one certificate at a time. A person with two devices has two certificates under one `member_id`. Renewal issues a new certificate (new `serial`) for the same key.

## 5. Directory

```json
{
  "expires_at": 1800604800,
  "groups": [ { "all": true, "group_id": "<16 B>", "name": "Wszyscy" } ],
  "issued_at": 1800000000,
  "members": [ <signed certificate>, ... ],
  "org_id": "<org_id>",
  "org_name": "Ciepłownia Miejska sp. z o.o.",
  "policy": { "allow_external_contacts": true },
  "relays": [ "https://nullgis.example.org", "https://zapas.example.net" ],
  "revoked": [ { "reason": "lost_device", "revoked_at": 1799999940, "serial": "<16 B>" } ],
  "sig": "<64 B>",
  "v": 2,
  "version": 42
}
```

| Field | Rules |
|---|---|
| `org_name` | 1–200 characters, no leading or trailing whitespace |
| `relays` | 1–3 relay URLs, primary first; the order is the priority, so this array is **not** sorted. Each: `http` or `https`, with a host, without user name or password, no surrounding whitespace, at most 2048 characters. No two entries may name the same relay: compared as scheme, lower-case host, port (default 443 or 80) and path without a trailing slash |
| `version` | ≥ 1; grows by at least 1 with every change |
| `issued_at`, `expires_at` | `expires_at` > `issued_at`. The administrator's application re-signs the directory before it expires (default lifetime 7 days) |
| `policy.allow_external_contacts` | whether members may keep manually added contacts outside the organisation (enforced by the member's application) |
| `members` | certificates, sorted by `serial` |
| `revoked` | entries sorted by `serial`; `reason` is one of `device_replaced`, `key_compromise`, `left_organization`, `lost_device`, `other`. Entries for certificates that have lapsed MAY be dropped by the administrator |
| `groups` | sorted by `group_id` ([section 6](#6-groups)) |

Maximum encoded size: 8 MiB (a certificate is about 570 bytes, so 200 members are about 115 KB).

### 5.1. Verification (every client, every time)

A client MUST reject the directory unless all of the following hold, checked against the organisation key pinned from the invitation:

1. it is canonical, well formed and `v` is 2;
2. `org_id` equals `org_id` of the pinned key, and the directory signature verifies;
3. every certificate in `members` has the same `org_id`, `issuer` equal to `org_id`, and a signature that verifies with the organisation key;
4. no `serial` in `revoked` appears in `members`;
5. one key, one person: no `box_key` and no `sign_key` appears under two different `member_id` values, and no `box_key` appears with two different `sign_key` values.

An **expired directory** (`expires_at` in the past) MUST still be used; the client SHOULD show a warning. Withholding new directories therefore hides a revocation for at most the directory lifetime plus the time until users notice the warning.

### 5.2. Updates

Let *P* be the last accepted directory and *N* the one just fetched (already verified as in 5.1):

| Case | Action |
|---|---|
| no *P* (first fetch) | accept *N* |
| *N*.`org_id` ≠ *P*.`org_id` | reject |
| *N*.`version` < *P*.`version` | reject as a rollback (the relay may be replaying an old directory to resurrect a revoked key) |
| equal versions, different bytes | reject as a conflict (two directories with one version mean equivocation) |
| equal versions, identical bytes | nothing changed |
| *N*.`version` > *P*.`version`, but a `serial` revoked in *P* is a member in *N* | reject (a revoked certificate never comes back) |
| *N*.`version` > *P*.`version` | accept *N* and record the events (5.3) |

Clients SHOULD apply an accepted directory atomically together with the resulting changes to their contact store.

### 5.3. Events

The difference between *P* and *N* is reported as events, which a client records in a local key change log and shows to the user. `nullgis_core.org.diff_directories` produces them in a fixed order.

| Event | When |
|---|---|
| `member_added` | a certificate for a `member_id` that had none in *P* |
| `key_added` | a certificate with a key that `member_id` did not have in *P* (new device, or replacement; the old certificate may remain or be revoked) |
| `cert_renewed` | a new certificate for a key the member already had |
| `name_changed`, `title_changed`, `role_changed` | a new certificate whose field differs from the member's newest certificate in *P* |
| `cert_revoked` | a `serial` newly in `revoked` |
| `cert_removed` | a certificate gone from `members` without being revoked |
| `member_removed` | a `member_id` with no certificate left |
| `group_added`, `group_changed`, `group_removed` | by `group_id` |
| `policy_changed`, `org_name_changed` | |
| `relays_changed` | `relays` differs from *P* (entries or order) |

A key change of an organisation member is confirmed by the organisation and SHOULD be shown as neutral information, not as the alarm used for manual contacts.

### 5.4. Relays

The relays in `relays` are the organisation's relays, all equal in what they hold: each keeps a copy of the directory and a mailbox for every member. The relay itself stays untrusted, and a relay that is down or withholds messages is handled by the next one. A client SHOULD:

- **receive** from every relay in the list (a session and a mailbox poll on each). The same envelope arriving through two relays is caught by the replay register ([message-envelope.md](message-envelope.md));
- **send** an envelope to the first relay that accepts it, in list order. On a network error, a timeout or a 5xx answer it tries the next relay. A rate limit (`429`) or a refusal (`4xx`) is not a reason to switch: the next relay would apply the same rules, and a message sent to all relays would double the load and the copies. An envelope is never sent to all relays at once;
- **fetch** the directory from the first relay that answers. A relay serving an older directory cannot cause harm, because of the rollback rule in 5.2; a client MAY try the next relay when the version it got is not newer than one announced by `ORG_DIRECTORY_CHANGED`;
- (administrator) **publish** every new directory to all relays in the new list, and also to those removed from it, so that members who still poll a removed relay learn the new list.

Because the list is signed, a relay cannot redirect members to a relay of its choosing. Changing the relays (a new reserve relay, a new address, a move to another server) is a new directory with a higher `version` and the event `relays_changed`; no certificate changes. Messages waiting on a relay that is down are delivered when it returns, or expire there: the list does not move them.

Which relay serves files sent as short-lived links (relay protocol, section 11) is not part of the directory: the file descriptor names no relay, so the sender uploads a file through the same relay that carries the message announcing it, and the recipient asks that relay for the link.

## 6. Groups

```json
{ "group_id": "<16 B>", "name": "Zespół IR",
  "members": ["<member_id>", "..."],
  "senders": { "members": ["<member_id>"], "roles": ["admin"] } }
```

- Exactly one of `members` (non-empty, sorted, unique `member_id` values) or `"all": true` (every active member, without a list).
- `name`: 1–128 characters.
- Groups list `member_id` values, not keys or serials: a member's key change needs no group change, and a revoked or lapsed certificate simply drops out of the recipients. A listed `member_id` need not currently have a certificate.
- `senders` is optional. Without it, every group member may write to the group. With it, the sender MUST hold an active certificate whose `role` is in `senders.roles` or whose `member_id` is in `senders.members` (at least one of the two lists, each non-empty, sorted, unique). A sender listed in `senders` need not be a group member (for example security writing to an operations team).

**Enforcement is the recipient's job.** The relay cannot see group headers and is not trusted; any member can technically encrypt a message to any other member. A receiving client MUST check the sender, identified by the authenticated sender key of the envelope, against the group definition in its current directory (`Directory.check_group_sender`) and reject a group message from a sender without the right, visibly. Group recipients are the active certificates of the group's members (`Directory.group_recipients`); certificates that are not yet valid or have lapsed are excluded.

Group message sending (a per-recipient envelope with a group header signed by the sender, and receipts) is specified in [group-messages.md](group-messages.md) (`nullgis-core` 0.13.0); the group definition format above did not change for it.

## 7. Invitation (QR type `invite`)

```json
{"v":1,"type":"invite","org":"Ciepłownia Miejska","org_key":"<Ed25519, 32 B>",
 "admin_key":"<X25519, 32 B>","relay_url":"https://...","token":"<16 B>","expires":1800259200}
```

This is a QR payload (`nullgis_core.qr_payload`), not an organisation document: it uses the QR payload rules (compact JSON, ASCII with `\u` escapes so that every scanner reads it in byte mode, unknown fields ignored), with binary values in base64url without padding. All fields are required. `relay_url` is the relay through which the join request goes and the directory is first fetched; the administrator's application SHOULD put a relay of the directory there (the primary by default), and after joining the client uses the directory's `relays`. `org` is 1–200 characters; `admin_key` is the X25519 key of the administrator to whose mailbox the join request goes; `expires` is Unix seconds.

**Text code.** The same JSON, base32 (RFC 4648, upper case, padding removed), in groups of four characters joined by `-`. A parser ignores whitespace, line breaks and `-` and accepts lower case, so a code wrapped by an e-mail client still works. A parser SHOULD also accept the JSON itself.

The code is not signed, like every QR code. It is acceptable because it grants nothing by itself: the joining person MUST compare the organisation fingerprint shown from `org_key` with an independent source before sending a request, and the token only lets one request reach the administrator, who still has to approve it. The joining client pins `org_key` and treats `admin_key` as the (temporary) contact from which the certificate will arrive. The invitation is about 270 characters as JSON with a short relay URL (the text code about 530), which fits a QR code at error correction level H; whether a logo in the middle still leaves enough error correction margin at that length is for the application to check.

## 8. Enrolment

### 8.1. Join request

Created by the joining device, sealed to `admin_key`:

```
wire = standard base64( "NGR1" | 0x01 | SealedBox(admin_key, request JSON) )
```

`NGR1` distinguishes a join request in the administrator's mailbox from an envelope (`NGM1`); `0x01` is the request format version. A sealed box is used because the administrator does not know the new device's key yet (an envelope requires a known sender).

Request JSON (signed document, context `org-enroll`, signed by the device's own Ed25519 key; maximum 8 KiB):

```json
{"box_key":"<X25519>","box_proof":"<proof>","created_at":1800000000,"kind":"join",
 "name":"Jan Kowalski","org_id":"<org_id>","sig":"<64 B>","sign_key":"<Ed25519>",
 "token":"<16 B>","v":2}
```

- `name`: the name the person proposes (1–128 characters); the administrator decides what goes into the certificate.
- `box_proof`: proof that the requester holds the X25519 private key of `box_key`, which a signature by `sign_key` alone does not show:

```
box_proof = base64url( Box(device_x25519_secret, admin_key).encrypt(
    "nullgis:org-enroll:box-proof:v1:" | kind (ASCII) | ":" |
    org_id (32 raw bytes) | sign_key (32 B) | token (16 B) ) )        # 24-byte nonce || ciphertext
```

The administrator MUST:

1. open the sealed box and check that it is canonical, `v` is 2 and `kind` is `join`;
2. check `org_id`, the signature with `sign_key`, and `box_proof` (open it with its own X25519 secret and `box_key`, compare in constant time);
3. reject a request whose `created_at` is more than 10 minutes in the future;
4. check that the token belongs to an open invitation that is not expired and not used, and mark it used. The administrator's application SHOULD store only a hash of the token. Requests with unknown, used or expired tokens SHOULD be dropped silently (and counted), so spam to the administrator's mailbox achieves nothing.

### 8.2. Confirmation code

Both sides show a six-digit code computed independently from the request:

```
shared = crypto_box_beforenm(admin_key, device_x25519_secret)      # device side
       = crypto_box_beforenm(box_key, admin_x25519_secret)         # administrator side
n      = first 8 bytes of SHA-256("nullgis:org-enroll:confirmation-code:v2" |
                                  org_id (32 raw bytes) | token | box_key | sign_key | shared)
         as an unsigned big-endian integer, modulo 1 000 000
code   = n as 6 decimal digits, zero-padded, written "ddd-ddd"
```

`shared` is the 32-byte NaCl Box key of the device and the administrator (the same key that protects `box_proof`). Only these two can compute it.

If someone intercepted the invitation and sent their own request, their keys differ and so does the code the administrator sees from the one the real person sees. Because the code covers `shared`, the attacker cannot compute the real person's code in advance, even with the invitation and the person's public keys, and so cannot search for keys of their own that give the same code. Comparing the codes (by phone) is mandatory for the `admin` role and optional for members, at the administrator's discretion.

Version 1 of the code (without `shared`, label `...:v1`, nullgis-core ≤ 0.16.0) could be matched by such a search in about a minute and is not supported: both sides must use version 2.

### 8.3. Certificate delivery

After approval the administrator signs the certificate, publishes a new directory and sends the certificate to the new device as an envelope ([message-envelope.md](message-envelope.md)) of type `ORG_CERTIFICATE`, whose body is the canonical certificate JSON. The device accepts it because the envelope comes from `admin_key` known from the invitation, then verifies the certificate with the pinned organisation key and checks that `box_key` and `sign_key` are its own.

### 8.4. Renewal request

A member renews a certificate (by default 30 days before `not_after`) by sending, in an envelope of type `ORG_RENEWAL_REQUEST` to the administrator, the same request structure with `"kind": "renew"` and `serial` (the certificate being renewed) in place of `token`. `box_proof` uses `renew` and the serial. The administrator additionally MUST check that `box_key` equals the sender key authenticated by the envelope.

## 9. Message types

New core content types of the message envelope (`nullgis_core.envelope.MessageType`):

| Value | Name | Direction | Body |
|---|---|---|---|
| 4 | `ORG_CERTIFICATE` | administrator → member | canonical signed certificate JSON |
| 5 | `ORG_DIRECTORY_CHANGED` | administrator → members | `{"org_id":"<org_id>","v":2,"version":<n>}` (canonical) |
| 6 | `ORG_RENEWAL_REQUEST` | member → administrator | renewal request JSON (8.4) |

Types 7 (`GROUP_MESSAGE`) and 8 (`GROUP_RECEIPT`), since 0.13.0, are specified in [group-messages.md](group-messages.md).

They are ordinary messages: receive window and replay register apply. `ORG_DIRECTORY_CHANGED` carries no authority; it only tells the client to fetch the directory now instead of at the next poll, for example after an urgent revocation.

## 10. Limits summary

| Item | Limit |
|---|---|
| name, title, group name | 128 characters |
| organisation name | 200 characters |
| relay URL | 2048 characters |
| relays of an organisation | 3 |
| certificate | 8 KiB |
| directory | 8 MiB |
| request | 8 KiB |
| clock skew tolerated | 10 minutes |
| certificate grace period | 30 days |

## 11. Known limitations

- **One organisation key, no rotation.** Losing it means restoring from the mandatory backup; a compromised key means creating a new organisation. Delegated issuers (`issuer`) are reserved but not defined.
- **Revocation is not instant.** It takes effect when a client fetches the new directory (minutes, or longer if the relay is unreachable); a relay can withhold it until the directory expires, after which clients warn.
- **The relay knows the membership.** It stores the directory in clear: names, titles, roles and public keys of all members. Encrypting the directory is not part of v2. Every relay in `relays` knows it, a reserve relay as much as the primary.
- **Each relay keeps its own state.** Mailboxes, sessions, the relay log and retention settings are per relay; nothing is copied between relays. Messages waiting on a relay that is down stay there until it returns or they expire.
- **The invitation is unauthenticated.** Security of joining rests on the organisation fingerprint comparison, once per person.
- **No forward secrecy** and **the signing key is derived from the X25519 key**, as for all of `nullgis-core` (see [SECURITY.md](../SECURITY.md)).

## 12. Test vectors

`packages/nullgis-core/tests/vectors/org-v2.json` contains, for fixed test keys: the organisation key, `org_id` and fingerprint, two certificates, a directory with two relays, a revocation and an "everyone" group and its SHA-256, an invitation as JSON and as a text code, the confirmation code, a `ORG_DIRECTORY_CHANGED` body, and a join request that opens with the given administrator key. Everything except the join request is deterministic and is rebuilt by the test suite (`generate_org_vectors.py`). The keys in the file are published test values and must never be used for anything else.
