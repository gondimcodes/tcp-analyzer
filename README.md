
> Adjusted version: primary analysis focus on TCP MSS, using MTU as a derived metric.

# TCP/IP Analyzer — Rust

A TCP/IP analysis server similar to SpeedGuide.net/analyzer.php,
written in pure Rust. No nginx, no proxy — the Rust server handles incoming connections
directly and inspects real client TCP parameters via Linux `getsockopt(TCP_INFO)`.

---

### ☕ Support the Project

If **TCP/IP Analyzer** is useful for your network diagnostics, consider supporting the continuous development and maintenance of the tool:

#### 🌐 Donate via PayPal (International / Credit Card)
[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-00457C?style=for-the-badge&logo=paypal&logoColor=white)](https://www.paypal.com/donate/?business=7LD8SPXNF2KH2&no_recurring=0&item_name=Support+TCP+Analyzer+development&currency_code=BRL)

#### ⚡ Donate via PIX (Brazil - Instant Payment)

<img src="pix_qr.png" width="220" alt="PIX QR Code — gondim@gmail.com" />

* **PIX Key (Email):** `gondim@gmail.com`
* **Beneficiary:** Marcelo Gondim

<details>
<summary>📋 <i>Click to reveal and copy the raw <b>PIX Copy and Paste code</b> (EMV payload)</i></summary>

```text
00020126380014br.gov.bcb.pix0116gondim@gmail.com5204000053039865802BR5914MARCELO GONDIM6014RIO DE JANEIRO62070503***6304AF6F
```
</details>

---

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
| `RATE_LIMIT_REQ`          | `180`            | Max requests per IP per window                 |
| `RATE_LIMIT_SECS`         | `60`             | Rate limit window duration (seconds)           |
| `MAX_REQUEST_BYTES`       | `16384`          | Max HTTP request buffer size (bytes)           |
| `READ_TIMEOUT_SECS`       | `15`             | Read timeout (seconds)                         |
| `MAX_CONCURRENT_CONNS`    | `1024`           | Max simultaneous concurrent connections        |

## API

### GET / and HEAD /
Returns the complete interactive HTML diagnostic report page (`HEAD` returns headers only).

### GET /api/analyze and HEAD /api/analyze
Returns a JSON object containing the complete `FullAnalysis` diagnostic payload (passive metrics, diagnostic findings, and calculated score).

Response example:
```json
{
  "passive": {
    "client_ip": "203.0.113.42",
    "client_port": 54321,
    "is_ipv6": false,
    "ip_version": 4,
    "protocol": "HTTP/1.1",
    "tcp_mss": 1448,
    "tcp_mss_grade": {
      "mss": 1448,
      "label": "Excelente",
      "emoji": "🟢",
      "percent": 97,
      "mtu_implied": 1500,
      "description": "MTU 1500, timestamps ON — mais comum."
    },
    "raw_snd_mss": 1448,
    "raw_rcv_mss": 1448,
    "raw_adv_mss": 1460,
    "mtu_path": 1500,
    "mtu_server": 1500,
    "mtu_expected": 1500,
    "mtu_gap": 0,
    "path_mtu_pmtud": null,
    "opt_timestamps": true,
    "opt_sack": true,
    "opt_wscale": true,
    "opt_ecn": false,
    "client_wscale": 7,
    "server_wscale": 7,
    "client_rwin_max": 8388480,
    "rtt_us": 12300,
    "rtt_ms": 12.3,
    "rttvar_us": 1000,
    "rttvar_ms": 1.0,
    "bdp_mbps": 5455.92,
    "total_retrans": 0,
    "ipv6_type": null,
    "server_host": "203.0.113.1",
    "tls_version": "TLS1.3",
    "tls_cipher": "TLS_AES_256_GCM_SHA384"
  },
  "findings": [
    {
      "severity": "Ok",
      "category": "TCP MSS",
      "title": "TCP MSS Otimizado",
      "title_en": "Optimized TCP MSS",
      "description": "MTU 1500, timestamps ON — mais comum.",
      "description_en": "MTU 1500, timestamps ON — most common.",
      "fix_linux": null,
      "fix_linux_en": null,
      "fix_windows": null,
      "fix_windows_en": null,
      "fix_macos": null,
      "fix_macos_en": null,
      "verify_linux": "ss -tin dst 203.0.113.1",
      "verify_linux_en": "ss -tin dst 203.0.113.1",
      "verify_windows": "Get-NetTCPConnection -RemoteAddress 203.0.113.1",
      "verify_windows_en": "Get-NetTCPConnection -RemoteAddress 203.0.113.1",
      "verify_macos": "netstat -s -p tcp",
      "verify_macos_en": "netstat -s -p tcp"
    }
  ],
  "score": 100
}
```

### GET /health and HEAD /health
Returns `ok` with HTTP Keep-Alive support — suitable for uptime checks and latency Web Ping tests.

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
