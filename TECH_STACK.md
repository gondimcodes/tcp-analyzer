# Technology Stack — TCP/IP Analyzer

This document details the complete technology stack, architectural choices, and external libraries utilized in the **TCP/IP Analyzer** project.

---

## 1. Core Architecture & Language

- **Language**: **Rust** (Edition 2021, minimum version 1.75+)
- **Execution Model**: Fully asynchronous event-driven I/O driven by Tokio.
- **Kernel Interface**: Passive Linux kernel socket inspection via `getsockopt(..., IPPROTO_TCP, TCP_INFO, ...)`.
- **Deployment Paradigm**: Standalone native binary running as a systemd service without external web servers (no Nginx, Apache, or HAProxy). Direct TLS termination preserves authentic client TCP stack parameters.

---

## 2. Backend & Runtime Dependencies

| Crate | Version | Purpose / Architectural Justification |
|---|---|---|
| **`tokio`** | `1` (features: `full`) | Asynchronous runtime providing multi-threaded work-stealing scheduling, asynchronous network I/O, timers, and synchronization primitives. |
| **`tokio-rustls`** | `0.26` (`aws-lc-rs`, `tls12`) | Asynchronous integration of Rustls TLS with Tokio streams for non-blocking secure connections. |
| **`rustls`** | `0.23` (`aws-lc-rs`, `prefer-post-quantum`) | Memory-safe, modern TLS 1.2 and 1.3 implementation in pure Rust with Post-Quantum Cryptography (ML-KEM-768: `X25519MLKEM768` / `SECP256R1MLKEM768`) via `aws-lc-rs`. |
| **`rustls-pki-types`** | `1.9` (features: `std`) | Standard PKI type system and PEM certificate/key deserialization (`PemObject`). |
| **`socket2`** | `0.5` (features: `all`) | Low-level socket configuration and binding (explicit dual-stack separation, `SO_REUSEADDR`, `IPV6_V6ONLY`). |
| **`libc`** | `0.2` | FFI bindings to Linux kernel C structures (`tcp_info`) and POSIX socket constants (`IPPROTO_TCP`, `TCP_INFO`, `SOL_IP`, `IP_MTU`). |
| **`serde`** / **`serde_json`** | `1` (features: `derive`) | Efficient compile-time serialization of connection metrics and diagnostic findings for the `/api/analyze` REST endpoint. |
| **`anyhow`** | `1` | Ergonomic and contextual error handling across application lifecycle and server initialization. |
| **`tracing`** | `0.1` | Structured application telemetry, span instrumentation, and diagnostic logging. |
| **`tracing-subscriber`** | `0.3` (features: `env-filter`) | Terminal formatting and runtime log level filtering via `RUST_LOG`. |
| **`rcgen`** | `0.13` (`aws_lc_rs`, `pem`) | Automatic fallback generation of self-signed X.509 TLS certificates in memory when certificates are not supplied on disk. |

---

## 3. Frontend & User Interface

- **Engine**: Zero-template embedded HTML/CSS/JS engine written in pure Rust (`src/html.rs`).
- **Styling**: Modern Vanilla CSS with dark mode aesthetics, glassmorphism, responsive grid layout, and CSS custom properties (`:root`).
- **Data Visualization**: Native inline SVGs for interactive gauge meters (MSS Quality Gauge & TCP Score Gauge).
- **Internationalization (i18n)**: Real-time bilingual engine (Português/Inglês) executed client-side via DOM data attributes (`data-i18n`), eliminating page reloads.
- **Client Latency Testing**: JavaScript-driven real-time network probing with jitter estimation and dynamic alert generation.
- **Embedded Assets**: Official site logo statically compiled into the binary (`src/logo.rs`) as an RFC 4648 Base64 Data URI, requiring zero disk I/O at runtime.

---

## 4. Operating System & Networking Requirements

- **Operating System**: Linux (Kernel 3.8+ for core `TCP_INFO`; Kernel 5.x+ recommended for enhanced TCP statistics).
- **Networking Stack**:
  - Independent IPv4 (`0.0.0.0`) and IPv6 (`::`) dual-stack sockets to prevent IPv4-mapped IPv6 address distortion in path MTU discovery.
  - Capability-based execution (`CAP_NET_BIND_SERVICE`) allowing non-root binding to privileged ports (80 and 443).

---

## 5. Security Architecture

- **Protocol Constraints**: Strict TLS 1.2+ baseline (legacy SSLv3, TLS 1.0, and TLS 1.1 disabled).
- **HTTP Redirect Hardening**: Open Redirect mitigation (CWE-601) validating `Host` headers strictly against authorized system addresses.
- **Resource Protection**:
  - Sliding-window in-memory IP rate limiter (`src/ratelimit.rs`).
  - Read timeouts on TLS handshake and HTTP header consumption to mitigate Slowloris attacks.
  - Request buffer caps (`16 KB`).
- **HTTP Security Headers**:
  - `HSTS`: `max-age=31536000; includeSubDomains`
  - `CSP`: `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'`
  - `X-Frame-Options`: `DENY`
  - `Referrer-Policy`: `no-referrer`
  - `Permissions-Policy`: `geolocation=(), camera=(), microphone=()`

---

## 6. Build & Release Profile

- **Compiler**: `rustc` with `Cargo`.
- **Release Profile Optimizations**:
  - Optimization Level: `opt-level = 3` (Maximum optimization).
  - Link-Time Optimization: `lto = true` (Full inter-crate link-time optimization).
  - Codegen Units: `codegen-units = 1` (Global compiler optimizations).
  - Symbol Stripping: `strip = true` (Eliminates debug symbols and minimizes binary footprint).
  - Panic Strategy: `panic = "abort"` (Removes stack unwinding overhead for smaller binary size).
