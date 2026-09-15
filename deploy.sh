#!/bin/bash
# deploy.sh — installs tcp-analyzer as a systemd service
# Run as root: sudo bash deploy.sh

set -euo pipefail

BINARY="target/release/tcp-analyzer"
INSTALL_DIR="/opt/tcp-analyzer"
SERVICE_USER="analyzer"
SERVICE_FILE="/etc/systemd/system/tcp-analyzer.service"

echo "=== TCP/IP Analyzer — Deploy ==="

# Check if binary has been compiled
if [ ! -f "$BINARY" ]; then
    echo "Error: binary not found. Run 'cargo build --release' first."
    exit 1
fi

# Create service user (no shell, no home directory)
if ! id "$SERVICE_USER" &>/dev/null; then
    useradd --system --no-create-home --shell /bin/false "$SERVICE_USER"
    echo "User '$SERVICE_USER' created."
fi

# Create installation directory
mkdir -p "$INSTALL_DIR/certs"
cp "$BINARY" "$INSTALL_DIR/tcp-analyzer"
# Copy image assets from current directory to service working directory
cp *.png "$INSTALL_DIR/" 2>/dev/null || true
cp *.jpg "$INSTALL_DIR/" 2>/dev/null || true
cp *.jpeg "$INSTALL_DIR/" 2>/dev/null || true
cp *.svg "$INSTALL_DIR/" 2>/dev/null || true
chmod 750 "$INSTALL_DIR/tcp-analyzer"
chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"

# Capability to bind to privileged ports without root
setcap 'cap_net_bind_service=+ep' "$INSTALL_DIR/tcp-analyzer"

# Copy certificates if they exist locally
if [ -d "certs" ]; then
    cp -v certs/*.pem "$INSTALL_DIR/certs/" 2>/dev/null || true
    chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR/certs"
    chmod 640 "$INSTALL_DIR/certs"/*.pem 2>/dev/null || true
fi

# Systemd service unit definition
cat > "$SERVICE_FILE" << 'EOF'
[Unit]
Description=TCP/IP Analyzer — Rust
Documentation=https://github.com/sua-empresa/tcp-analyzer
After=network.target
Wants=network.target

[Service]
Type=simple
User=analyzer
Group=analyzer
ExecStart=/opt/tcp-analyzer/tcp-analyzer
WorkingDirectory=/opt/tcp-analyzer
Restart=on-failure
RestartSec=5
TimeoutStopSec=10

# Minimal capabilities
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

# Hardening
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=no
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

# Write access restricted to certs directory (for auto-generated certificates)
ReadWritePaths=/opt/tcp-analyzer/certs

# Resource limits
LimitNOFILE=65536
LimitNPROC=512

[Install]
WantedBy=multi-user.target
EOF

echo "Systemd unit created at $SERVICE_FILE"

systemctl daemon-reload
systemctl enable tcp-analyzer
systemctl restart tcp-analyzer

echo ""
echo "=== Deploy completed ==="
echo "Status: $(systemctl is-active tcp-analyzer)"
echo ""
echo "Useful commands:"
echo "  journalctl -u tcp-analyzer -f    # real-time logs"
echo "  systemctl status tcp-analyzer    # service status"
echo "  systemctl restart tcp-analyzer   # restart service"
