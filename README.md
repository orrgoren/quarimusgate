<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)"
      srcset="docs/images/logo-horizontal-dark.svg">
    <source media="(prefers-color-scheme: light)"
      srcset="docs/images/logo-horizontal-light.svg">
    <img src="docs/images/logo-horizontal-light.svg"
      alt="QuarimusGate" width="550">
  </picture>
</p>

<h3 align="center">
  Open-source post-quantum API gateway
</h3>

<p align="center">
  Secure tomorrow's traffic. Without rewriting today's applications.
</p>

<p align="center">
  <a href="https://github.com/orrgoren/quarimusgate/actions/workflows/ci.yaml">
    <img src="https://github.com/orrgoren/quarimusgate/actions/workflows/ci.yaml/badge.svg" alt="CI">
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="License">
  </a>
  <img src="https://img.shields.io/badge/Rust-000000?logo=rust&logoColor=white" alt="Rust">
  <img src="https://img.shields.io/badge/TLS-1.3-14265F" alt="TLS 1.3">
  <img src="https://img.shields.io/badge/PQC-X25519MLKEM768-6426DC" alt="PQC">
  <img src="https://img.shields.io/badge/Status-Active%20Development-orange" alt="Status">
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> •
  <a href="#configuration">Configuration</a> •
  <a href="#security-and-development-status">Security</a>
</p>

---

## Mission

Make post-quantum transport security a deployment desicion, and not an application development project.

## Architecture

```mermaid
flowchart LR
    C[API Client]
    G[QuarimusGate]
    U[Existing API]

    C -->|Hybrid TLS 1.3| G
    G -->|HTTP/1.1| U

    subgraph Gateway
        G
        P[Cryptographic Policy]
        H[HTTP Processing]
        R[Reverse Proxy]

        G --- P
        P --- H
        H --- R
    end
```

## Quickstart

### Prerequisites

- Linux
- Rust and Cargo
- A C/C++ build toolchain and CMake
- OpenSSL for generating local development certificates
- A curl build supporting X25519MLKEM768 for hybrid TLS testing
- Python 3 for the example upstream server

### 1. Clone and build

```bash
git clone https://github.com/orrgoren/quarimusgate.git
cd quarimusgate
cargo build --release --locked
```

### 2. Generate development certificates

```bash
mkdir -p certs

openssl req -x509 \
    -newkey ec \
    -pkeyopt ec_paramgen_curve:prime256v1 \
    -sha256 \
    -nodes \
    -keyout certs/server.key \
    -out certs/server.crt \
    -days 30 \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost"

chmod 600 certs/server.key
```

These self-signed certificates are intended for local development only. Never commit private keys or use these certificates in production.

### 3. Start an example upstream

```bash
mkdir -p /tmp/quarimusgate-demo

echo '{"status":"ok"}' \
    > /tmp/quarimusgate-demo/index.json

python3 -m http.server 8080 \
    --bind 127.0.0.1 \
    --directory /tmp/quarimusgate-demo
```

### 4. Start QuarimusGate

From another terminal, in the repository root:

```bash
QUARIMUSGATE_TLS_POLICY=require-pq \
QUARIMUSGATE_UPSTREAM=http://127.0.0.1:8080 \
QUARIMUSGATE_ALLOW_PLAINTEXT_UPSTREAM=true \
./target/release/quarimusgate
```

### 5. Make a hybrid post-quantum HTTPS request

```bash
curl -4 \
    --cacert certs/server.crt \
    --curves X25519MLKEM768 \
    --http2 \
    https://localhost:8443/index.json
```

Expected response:

```json
{"status":"ok"}
```

### 6. Verify strict cryptographic enforcement

```bash
curl -4 \
    --cacert certs/server.crt \
    --curves X25519 \
    https://localhost:8443/index.json
```

With the `require-pq` policy enabled, this classical-only handshake must fail.

## Configuration

QuarimusGate currently accepts configuration through environment variables.

| Variable | Required | Default | Description |
|---|---|---|---|
| `QUARIMUSGATE_TLS_POLICY` | No | `prefer-pq` | Inbound TLS key exchange policy |
| `QUARIMUSGATE_UPSTREAM` | Yes | None | Upstream HTTP origin |
| `QUARIMUSGATE_ALLOW_PLAINTEXT_UPSTREAM` | No | `false` | Explicitly authorize plaintext upstream transport |

### Current runtime defaults

| Setting | Value |
|---|---|
| Listen address | `127.0.0.1:8443` |
| TLS certificate | `certs/server.crt` |
| TLS private key | `certs/server.key` |
| Maximum concurrent connections | 128 |
| Maximum concurrent request handlers | 32 |
| Maximum request body | 1 MiB |
| Maximum upstream response body | 1 MiB |
| TLS handshake timeout | 5 seconds |
| Upstream connection timeout | 5 seconds |
| Upstream exchange timeout | 30 seconds |

Certificate paths are relative to the process working directory. These runtime settings are currently fixed and will become configurable in a future milestone.

### Upstream restrictions

- A single upstream origin must be explicitly configured.
- Plaintext HTTP requires explicit authorization.
- HTTPS upstreams are not supported yet and are rejected at startup.
- Credentials, path prefixes, query parameters and fragments are not permitted in upstream configuration.
- Invalid configuration prevents the gateway from starting.

## Security and development status

QuarimusGate currently supports hybrid X25519MLKEM768 key exchange for inbound TLS 1.3 connections. Certificate authentication remains classical.

Outbound connections currently use explicitly authorized plaintext HTTP. This does not provide end-to-end post-quantum transport security.

The project is under active development and is not yet recommended for production deployment.

## Running tests

```bash
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
```

Dependency vulnerability auditing:

```bash
cargo audit
```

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
