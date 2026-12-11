# NULLGIS core 🔐

Open-source end-to-end encryption core used by [NULLGIS](https://nullgis.com). NaCl/Curve25519 keys, no accounts. The relay that carries messages is blind to their content.

This repository contains **`nullgis-core`**, the public, auditable part of the system: key management, the private key file format, the message envelope, contact verification and the relay client with mailbox authentication. Applications, the relay server and storage of chat history are not part of this repository.

## Structure

```
nullgis-core/
└── packages/
    └── nullgis-core/                   # E2E crypto core — Apache-2.0
        ├── nullgis_core/
        │   ├── encryption_manager.py   # NaCl keypairs, contacts, encrypt/decrypt, TOFU
        │   ├── keyfile.py              # Versioned private key file (Argon2id + SecretBox)
        │   ├── envelope.py             # Versioned message envelope, replay protection
        │   ├── sequence.py             # Sequence numbers: loss, reorder and clone detection
        │   ├── qr_payload.py           # Versioned QR code content (contact cards, invitations)
        │   ├── signing.py              # Ed25519 signing key derived from the identity
        │   ├── org.py                  # Organisation certificates, signed directory, groups, enrolment
        │   ├── group.py                # Group messages and receipts (delivered / read / acknowledged)
        │   ├── relay_auth.py           # Relay client: send, mailbox auth, long polling, ACK
        │   └── errors.py               # Domain exceptions
        └── tests/
```

## Security Model

- **NaCl Box** (X25519 + XSalsa20-Poly1305) — authenticated E2E encryption
- Versioned message envelope with message ID, timestamp and sequence number inside the ciphertext; replayed messages are rejected locally, lost and reordered ones are detected (since 0.16.0)
- Private key never leaves the device; optional Argon2id passphrase protection at rest
- Relay server sees only: SHA-256 key hashes + encrypted blobs
- No accounts, no phone numbers, no telemetry

Known limitations and how to report a vulnerability: see [SECURITY.md](SECURITY.md).

Protocol specifications are in [`docs/`](docs/): [message envelope and sequence numbers](docs/message-envelope.md), [relay protocol and mailbox authentication](docs/relay-auth.md), [organisation certificates, directory and enrolment](docs/org-certificates.md), [group messages and receipts](docs/group-messages.md).

## Development

```bash
pip install -e "packages/nullgis-core[dev]"
pytest packages/nullgis-core/tests/ -v
```

Usage examples are in [packages/nullgis-core/README.md](packages/nullgis-core/README.md).

## Historical demo

Earlier versions of this repository also shipped a demo relay server and a demo desktop client. They are preserved under the tag [`legacy-0.3`](https://github.com/tomasz-wydra/nullgis-core/tree/legacy-0.3) for reference only. They are **unmaintained, not covered by the security policy and must not be deployed**; the legacy relay has no mailbox authentication.

## Contributing

Contributions are welcome. Every commit must be signed off under the Developer Certificate of Origin (`git commit -s`). See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

This repository and the `nullgis-core` package are licensed under the **Apache License 2.0** (releases up to and including 0.3.0 were MIT). See [LICENSE](LICENSE) and [NOTICE](NOTICE); the package carries the same files in `packages/nullgis-core/`.
