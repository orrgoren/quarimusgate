# Quarimus Gate

Lightweight, open-source post-quantum TLS gateway in Rust.

## Mission

Make post-quantum transport security a deployment desicion, and not an application development project.

## Design Principles

- Security first.
- Human-maintainable codebase.
- No custom cryptographgic primitives.
- Minimal dependencies and operational overhead.
- Cryptographic agility.
- Backward compatability.
- Predictable resource consumption.

## Cryptographic policies

QuarimusGate supports three TLS 1.3 key exchange policies, configured through the `QUARIMUSGATE_TLS_POLICY` environment variable.

| Policy | Behavior |
|---|---|
| `prefer-pq` (default) | Prefers hybrid post-quantum key exchange while permitting classical negotiation. |
| `require-pq` | Requires X25519MLKEM768 and rejects classical-only negotiation. |
| `classical` | Restricts key exchange to X25519. |

Hybrid-capable clients may still negotiate classical key exchange under `prefer-pq`, depending on their handshake parameters.

Use `require-pq` when hybrid post-quantum key establishment is mandatory.

Post-quantum key establishment does not imply post-quantum certificate authentication. Server authentication currently relies on classical certificates.

## Development Status

QuarimusGate is an early development and is not yet ready for production use.

## Building

`cargo build --release`

## Testing

`cargo test --locked`

## License

Apache License 2.0
