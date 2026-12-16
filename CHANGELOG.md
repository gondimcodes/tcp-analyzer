# Changelog

All notable changes to the **TCP/IP Analyzer** project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.4.0] - 2026-12-16

### Added & Changed
- **TLS 1.3 Post-Quantum Cryptography (NIST FIPS 203 — ML-KEM)**:
  - Migrated `rustls`, `tokio-rustls`, and `rcgen` completely from `ring` to `aws-lc-rs` with `prefer-post-quantum` (zero `ring` dependency across the entire dependency tree).
  - Added `build_pqc_crypto_provider()` and `install_pqc_crypto_provider()` in `src/tls.rs`, prioritizing hybrid post-quantum key exchange groups (`X25519MLKEM768` primary, `SECP256R1MLKEM768` fallback) ahead of classical curves (`X25519`, `SECP256R1`, `SECP384R1`).
  - Added startup logging of active `kx_groups` (`Provedor TLS 1.3 Pós-Quântico (aws-lc-rs) ativo — kx_groups: [...]`).

### Security
- **Zero Vulnerabilities (`cargo audit`)**: Upgraded `serde_json` (`>= 1.0.157`, resolving **RUSTSEC-2026-0649**, **RUSTSEC-2026-0650**, and **RUSTSEC-2026-0659**) and replaced yanked `serde` / `pin-project-lite` crates.

### Tests
- Added unit tests in `src/tls.rs` (`test_pqc_crypto_provider_prioritizes_mlkem768` and `test_pqc_provider_install_default_is_idempotent`) verifying `X25519MLKEM768` prioritization and `SECP256R1MLKEM768` availability.

## [2.3.3] - 2026-11-25

### Fixed
- **Path MTU vs. MSS Clamping (`src/analyzer.rs`, `src/html.rs`)**:
  - Added `compute_mtu_path` using `pmtu.min(inferred_mtu)` so route-level `IP_MTU`/`IPV6_MTU` (`1500`) no longer masks real MSS Clamping reductions (e.g. PPPoE `1492` or VPN tunnels) in `mtu_path` and `mtu_gap`.
  - Updated the HTML `mtu_path` detail label to accurately distinguish PMTUD-discovered values from `snd_mss`-inferred values.
- **`mtu_implied` Calculation & Range Ordering (`src/tcp_info.rs`, `src/analyzer.rs`)**:
  - Fixed `classify_mss_v4` (`1460+`, `1452..=1459`) and `classify_mss_v6` (`1440+`, `1432..=1439`) to use `+40` / `+60` instead of `+52` / `+72` for `timestamps OFF` scenarios, eliminating false `1512` `mtu_implied` values in `/api/analyze`.
  - Ordered MSS classification match arms monotonically descending and synced `tcp_mss_grade.mtu_implied` with `inferred_mtu`.
- **Documentation Alignment (`src/analyzer.rs`, `src/tcp_info.rs`)**:
  - Updated `measure_passive` docstring (`tcpi_snd_mss`) and `tcpi_snd_wscale_rcv_wscale` nibble layout comment to match `/usr/include/linux/tcp.h`.
- **Regression Tests**:
  - Expanded unit test suite to 12/12 passing tests covering MSS Clamping with `IP_MTU = 1500`, lower PMTUD precedence, and `mtu_implied` without timestamps.

## [2.3.2] - 2026-11-13

### Fixed & Remediated (Architecture & Diagnostics Audit)
- **Path MTU Estimation & MSS Accuracy**:
  - Decoupled "Estimated Path MTU" from server interface `tcpi_advmss`, eliminating false 1500-byte reports on degraded/PPPoE/VPN links.
  - Reconstituted path MTU directly from measured `tcpi_snd_mss` and PMTUD (`IP_MTU`/`IPV6_MTU`), providing true path gap calculations.
  - Eliminated `max(snd_mss, rcv_mss)` heuristic which previously masked client MSS reductions.
  - Eliminated false 97% "Excellent" score when `TCP_INFO` readings fail (`snd_mss == 0`), classifying it honestly as "Indeterminado".
- **Real HTTP/1.1 Keep-Alive for Web Ping**:
  - Implemented persistent connection reuse for `/health` requests with `Connection: keep-alive` and `Keep-Alive: timeout=5, max=100`, eliminating 11 consecutive TLS renegotiations during Web Ping and delivering genuine network latency/jitter measurements.
  - Maintained `Connection: close` on root HTML pages to ensure fresh TCP parameter capture on reloads.
- **Rate Limiting Hardening**:
  - Increased `RATE_LIMIT_REQ` from 60 to 180 req/60s, preventing self-denial of service on rapid page reloads and shared CGNAT networks.
- **Privacy & CSP Compliance**:
  - Removed external Google Fonts links (`fonts.googleapis.com`), adopting high-performance native system font stacks (`-apple-system`, `system-ui`, `Segoe UI`, `ui-monospace`).
  - Resolved Content Security Policy (CSP) blocking warnings in browser dev consoles and stopped visitor IP leakage.
- **IPv6 Classification & Dynamic PMTUD**:
  - Segregated ULA (`fc00::/7`), NAT64 (`64:ff9b::/96`), and Link-local (`fe80::/10`) addresses into dedicated diagnostic findings rather than generic "Global Unicast".
  - Rendered dynamic PMTUD chip reflecting RFC 8201 on IPv6 connections.
- **HTTP Robustness & Method Support**:
  - Fully enabled `HEAD` method support across `/`, `/index.html`, `/api/analyze`, and `/health` returning valid headers without body.
  - Added strict validation in `parse_request_line`, rejecting malformed or invalid UTF-8 requests with HTTP 400 Bad Request.
  - Added structured warning logging for TLS certificate disk write errors.
- **Test Suite Expansion**:
  - Expanded automated regression tests to 9/9 passing tests covering MSS classification edges ("Ruim", "Indeterminado"), IPv6 NAT64/ULA classification, and HTTP parser robustness.

---

## [2.3.1] - 2026-11-02

### Security & Dependency Hardening
- **RustSec Security Advisory Remediation (Zero Vulnerabilities)**:
  - Upgraded TLS and runtime dependencies to resolve 5 security advisories:
    - `rustls` (`0.23.45` -> `0.23.46` / RUSTSEC-2026-0349, RUSTSEC-2026-0347, RUSTSEC-2026-0346, RUSTSEC-2026-0348).
    - `rustls-webpki` (`0.103.15` -> `0.103.16` / RUSTSEC-2026-0382).
    - `tokio` (`1.53.1` -> `1.54.1` / RUSTSEC-2026-0386: I/O safety enhancement).
  - Maintained 100% compliance with `cargo test` (4/4 passed) and `cargo clippy -- -D warnings`.

---

## [2.3.0] - 2026-09-14

### Added
- **Dynamic Version Display**: Integrated dynamic version badge (`v2.3.0`) extracted at compile time via `env!("CARGO_PKG_VERSION")` into the web interface header and system startup logs.
- **Unit Test Suite (`src/analyzer.rs`)**: Comprehensive automated unit tests (`cargo test`) covering:
  - IPv4 MSS classification boundary ranges (`1460`, `1448`, `1452`, `1440`, `1428`, `1400`, `1390`, `1200`).
  - IPv6 MSS classification boundary ranges (`1440`, `1428`, `1432`, `1420`, `1410`, `1370`, `1200`).
  - Verification of bracket formatting (`[...]`) specifically in `ss` commands for IPv6 destinations and absence of brackets in IPv4, Windows, and macOS commands.
- **Static Asset In-Memory Caching (`src/html.rs`)**:
  - `html::init_assets()` utilizing `std::sync::OnceLock` for pre-loading and caching Base64 Data URIs of site and hosting provider logos on application boot.

### Changed
- **Logo Optimization & Header Spacing**:
  - Cropped artificial vertical transparent/black padding (~287px) from `logo.png` (dimensions reduced from `1536x1024` to `1473x522`).
  - Re-calibrated `LOGO_HEIGHT` to `64px` for sharp, clean proportions.
  - Reduced header bottom padding (`padding-bottom: 12px; margin-bottom: 24px`) to bring the logo and navigation closer to the horizontal divider rule.

### Security & Performance
- **Open Redirect Remediation (SEC-01 / CWE-601)**:
  - Removed overly permissive arbitrary IP parsing in `handle_redirect_stream` (`src/server.rs`).
  - Restricted redirect targets exclusively to `CERT_HOSTNAME`, `localhost`, `127.0.0.1`, `::1`, `BIND_HOST_V4`, and `BIND_HOST_V6`.
- **Slowloris DoS Mitigation (SEC-02 / CWE-400)**:
  - Added strict 5-second timeout for first-line HTTP header reception, preventing slow-rate attacks from exhausting concurrent connection slots.
- **Eliminated Synchronous I/O in Async Runtime (PERF-02 & PERF-03)**:
  - Replaced per-request `std::fs::read` and repeated Base64 heap allocations with static in-memory references, preventing worker thread stalling in Tokio.
- **Safe Cryptographic Initialization (RUST-01)**:
  - Replaced unconditional `.expect()` in `rustls::crypto::ring` initialization with structured error logging (`tracing::error!`) and graceful failure reporting.
- **Codebase Cleanliness (CODE-01)**:
  - Removed dead code (`dr()` helper) and resolved all Clippy strict lint warnings (`cargo clippy -- -D warnings`).
- **Dependency Audit**:
  - Audited 91 crate dependencies with `cargo audit` (0 vulnerabilities found).

---

## [2.2.0] - 2026-09-13

### Added
- **Multi-OS Diagnostic Tabs**: Split the "How to Verify" and "How to Fix" commands in findings into dedicated tabs for Linux, Windows, and macOS.
- **Real Server IP Interpolation**: Replaced generic placeholder strings (`<SERVER-IP>`) with the actual listening IP address (`local_addr`) normalized across all recommended commands.
- **IPv6 Bracket Handling**: Added conditional bracket wrapping (`[...]`) for IPv6 addresses exclusively where required by utilities (e.g. `ss -tin dst [IPv6]`), while keeping plain IP syntax for `ping`, `ip route`, and PowerShell `Get-NetTCPConnection`.
- **Modern macOS Timestamps Validation**: Replaced deprecated `sysctl` checks on newer macOS releases with active packet inspection via `tcpdump -i any -nn -vvv 'host <IP> and tcp[tcpflags] & tcp-syn != 0'` looking for `TS val`.

---

## [2.1.0] - 2026-09-10

### Added
- **Real-Time Web Ping & Jitter Detection**: Interactive JavaScript diagnostics measuring round-trip latency and jitter via 10 consecutive keep-alive requests to `/health`.
- **Dynamic Score Penalization**: Automatic adjustment of overall TCP score and generation of jitter finding cards when high latency variance (>50%) is detected.
- **SVG Flag Switcher**: Replaced regional indicator flag emojis with embedded SVG flags (Brazil and USA) to guarantee consistent rendering across Windows and Linux systems without emoji fonts.

---

## [2.0.0] - 2026-09-01

### Added
- **Complete Passive Measurement Architecture**:
  - Direct integration with Linux kernel via `getsockopt(..., IPPROTO_TCP, TCP_INFO, ...)`.
  - Non-intrusive extraction of `tcpi_snd_mss`, `tcpi_rcv_mss`, `tcpi_advmss`, RTT, RTTVAR, window scaling factors, SACK, Timestamps, and ECN status.
- **Physical IPv4/IPv6 Socket Separation**:
  - Independent socket listeners for `AF_INET` (0.0.0.0) and `AF_INET6` ([::] with `IPV6_V6ONLY=true`) to eliminate kernel header overhead distortion (40 vs 60 bytes).
- **HTTP/1.1 Strict Enforcing**:
  - Deliberately disabled HTTP/2 multiplexing to guarantee isolated, clean TCP metric capture per client connection.
- **Bilingual Internationalization (i18n)**:
  - Dynamic client-side language toggle (Portuguese / English) without page reload.
- **Production Hardening**:
  - Systemd service template with non-root user (`analyzer`), `CAP_NET_BIND_SERVICE`, filesystem sandboxing, and rate limiting by IP.

---

## [1.0.0] - 2026-08-15

### Added
- Initial proof-of-concept release.
- Basic web server providing active connection diagnostics and TCP parameter inspection.
