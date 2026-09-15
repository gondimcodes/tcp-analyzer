
> Adjusted version: primary analysis focus on TCP MSS, using MTU as a derived metric.

# TCP/IP Analyzer — Rust

A TCP/IP analysis server similar to SpeedGuide.net/analyzer.php,
written in pure Rust. No nginx, no proxy — the Rust server handles incoming connections
directly and inspects real client TCP parameters via Linux `getsockopt(TCP_INFO)`.

## Features

- **HTTP/1.1** over TLS (port 443)
- **HTTP → HTTPS redirect** (port 80)
- **Separate IPv4 and IPv6 sockets** (`0.0.0.0` and `::`) ensuring accurate TCP metrics per IP version
- **Real TCP analysis** via Linux `getsockopt(TCP_INFO)`: MSS, RWIN, Window Scaling, Timestamps, SACK, ECN, RTT, retransmissions
- **Detailed IPv6 analysis**: address type, Teredo/6to4/NAT64 detection, /64 prefix
- **IP-based Rate Limiting** with a sliding time window (default: 60 req/min)
- **Security Headers**: HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy
- **Self-signed TLS** automatically generated via `rcgen` if no certificate exists on disk
- **Let's Encrypt support** (place `cert.pem` and `key.pem` in `certs/`)
- **JSON API** at `/api/analyze`
- **Embedded logo asset**: pre-encoded static Base64 image in binary, zero runtime disk I/O
- Configurable maximum concurrent connections
- Read timeouts on all I/O operations (TLS handshake and HTTP request)

## Requirements

- Linux (kernel 3.8+ for complete `TCP_INFO`; 5.x+ recommended)
- Rust 1.75+
- Port 443 available (requires root or `CAP_NET_BIND_SERVICE`)

## Build

```bash
# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Build release binary
cargo build --release

# Generated binary location:
# target/release/tcp-analyzer
```

## Running

```bash
# Running as root (access to privileged ports 80/443)
sudo ./target/release/tcp-analyzer

# Running without root — via Linux capability
sudo setcap 'cap_net_bind_service=+ep' target/release/tcp-analyzer
./target/release/tcp-analyzer
```

## Using Let's Encrypt Certificates

Place the certificate and key files in the `certs/` directory before starting:

```text
certs/
  cert.pem    ← certbot fullchain.pem
  key.pem     ← certbot privkey.pem
```

The server automatically detects and loads these files.

For automatic renewal with certbot:
```bash
certbot certonly --standalone -d your.domain.com
cp /etc/letsencrypt/live/your.domain.com/fullchain.pem certs/cert.pem
cp /etc/letsencrypt/live/your.domain.com/privkey.pem   certs/key.pem
```

## Configuration

All configuration parameters are defined in `src/config.rs` as compile-time constants. There are no environment variables.
Edit the file and rebuild the project:

| Constant                  | Default          | Description                                    |
|---------------------------|------------------|------------------------------------------------|
| `BIND_HOST_V4`            | `0.0.0.0`        | IPv4 bind address                              |
| `BIND_HOST_V6`            | `::`             | IPv6 bind address                              |
| `HTTPS_PORT_V4`           | `443`            | HTTPS port (IPv4)                              |
| `HTTPS_PORT_V6`           | `443`            | HTTPS port (IPv6)                              |
| `HTTP_PORT_V4`            | `80`             | HTTP port (IPv4 redirect to HTTPS)             |
| `HTTP_PORT_V6`            | `80`             | HTTP port (IPv6 redirect to HTTPS)             |
| `CERT_HOSTNAME`           | `analyzer.local` | Hostname for self-signed certificate           |
| `RATE_LIMIT_REQ`          | `60`             | Max requests per IP per window                 |
| `RATE_LIMIT_SECS`         | `60`             | Rate limit window duration (seconds)           |
| `MAX_REQUEST_BYTES`       | `16384`          | Max HTTP request buffer size (bytes)           |
| `READ_TIMEOUT_SECS`       | `15`             | Read timeout (seconds)                         |
| `MAX_CONCURRENT_CONNS`    | `1024`           | Max simultaneous concurrent connections        |

## API

### GET /
Returns the complete interactive HTML diagnostic report page.

### GET /api/analyze
Returns a JSON object containing all measured parameters.

Response example:
```json
{
  "client_ip": "203.0.113.42",
  "client_port": 54321,
  "ip_version": 4,
  "is_ipv6": false,
  "protocol": "HTTP/1.1",
  "mtu_estimated": 1500,
  "mss": 1460,
  "rwin_scaled": 1310720,
  "rwin_scale_bits": 7,
  "rwin_scale_factor": 128,
  "timestamps_enabled": true,
  "sack_enabled": true,
  "ecn_enabled": false,
  "rtt_ms": 12.3,
  "connection_quality": "Excelente",
  "bdp_at_100ms_mbps": 104.85
}
```

### GET /health
Returns `ok` — suitable for uptime checks and monitoring.

## Systemd Service Unit

```ini
[Unit]
Description=TCP/IP Analyzer
After=network.target

[Service]
Type=simple
User=analyzer
ExecStart=/opt/tcp-analyzer/tcp-analyzer
WorkingDirectory=/opt/tcp-analyzer
Restart=always
RestartSec=5
# Allow binding to privileged ports without root
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
# Hardening
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/opt/tcp-analyzer/certs

[Install]
WantedBy=multi-user.target
```

## Known Limitations

1. **Client TTL and ToS**: Not available via `TCP_INFO` following the TLS handshake.
   Measuring these parameters would require raw sockets and packet capture prior to TLS connection binding.
   In environments where TLS termination occurs, this packet-level metadata is lost.

2. **Linux-only TCP_INFO**: The server uses Linux-specific `getsockopt` parameters.
   It does not compile on macOS/Windows without modifications (macOS provides `TCP_CONNECTION_INFO` with a different set of fields).

3. **Reverse Proxy Considerations**: Placing a reverse proxy (e.g. nginx, HAProxy) in front of this server causes the measured TCP metrics to reflect the proxy's connection rather than the client's. The server must terminate connections directly from client machines.

## Security

- TLS 1.2 minimum (powered by `rustls`, TLS 1.0/1.1 disabled)
- Strict HTTP redirect validation against authorized hostnames (prevents Open Redirect, CWE-601)
- Sliding window IP rate limiting
- Hard connection limits (`MAX_CONCURRENT_CONNS`)
- Timeouts on all read and handshake operations (mitigates Slowloris attacks)
- Bounded request size (`MAX_REQUEST_BYTES`)
- Safe URL path handling
- Restricted HTTP methods (`GET` and `HEAD` only)
- Comprehensive security headers on all responses
- HSTS with 1-year duration
- Restrictive CSP policy
- Systemd sandboxing and hardening guidelines
