#!/bin/bash
#
# SMTP Tunnel Proxy (Rust) - Server Installation Script
#
# One-liner installation:
#   curl -sSL https://raw.githubusercontent.com/sodas-cheddar/smtp-tunnel-proxy/main/install.sh | sudo bash
#
# This installer:
#   1. Installs the prebuilt Rust binaries (or builds from source if cargo is present)
#   2. Asks for your domain name and creates config.yaml
#   3. Generates TLS certificates (Ed25519 CA + server cert)
#   4. Optionally creates your first user + client ZIP
#   5. Opens firewall on port 587/tcp
#   6. Installs and starts the systemd service
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

INSTALL_DIR="/opt/smtp-tunnel"
CONFIG_DIR="/etc/smtp-tunnel"
BIN_DIR="/usr/local/bin"
SBIN_DIR="/opt/smtp-tunnel/bin"

print_info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
print_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
print_error() { echo -e "${RED}[ERROR]${NC} $1"; }
print_step()  { echo -e "${BLUE}[STEP]${NC} $1"; }
print_ask()   { echo -e "${CYAN}[?]${NC} $1"; }

check_root() {
    if [ "$EUID" -ne 0 ]; then
        print_error "Please run as root (use sudo)"
        exit 1
    fi
}

detect_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS=$ID
        print_info "Detected OS: $ID $VERSION_ID"
    else
        print_error "Cannot detect OS"
        exit 1
    fi
}

install_prebuilt_binaries() {
    print_step "Installing Rust binaries..."

    mkdir -p "$SBIN_DIR"

    # Try to copy prebuilt binaries from the source tree if present
    # (i.e. when the admin cloned the repo and ran `cargo build --release`
    # locally). Otherwise, fall back to building from source.
    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    RELEASE_DIR=""
    for candidate in "$SCRIPT_DIR/target/release" "$SCRIPT_DIR/smtp-tunnel-rs/target/release" "$(pwd)/target/release"; do
        if [ -x "$candidate/smtp-tunnel-server" ]; then
            RELEASE_DIR="$candidate"
            break
        fi
    done

    if [ -n "$RELEASE_DIR" ]; then
        print_info "Found prebuilt binaries in $RELEASE_DIR"
        for bin in smtp-tunnel-server smtp-tunnel-client smtp-tunnel-gen-certs \
                   smtp-tunnel-adduser smtp-tunnel-deluser smtp-tunnel-listusers; do
            cp "$RELEASE_DIR/$bin" "$SBIN_DIR/$bin"
            chmod +x "$SBIN_DIR/$bin"
        done
    elif command -v cargo &> /dev/null; then
        print_info "Building from source with cargo (this may take a few minutes)..."
        cd "$SCRIPT_DIR"
        cargo build --release
        cp "$SCRIPT_DIR/target/release/smtp-tunnel-server"  "$SBIN_DIR/"
        cp "$SCRIPT_DIR/target/release/smtp-tunnel-client"  "$SBIN_DIR/"
        cp "$SCRIPT_DIR/target/release/smtp-tunnel-gen-certs" "$SBIN_DIR/"
        cp "$SCRIPT_DIR/target/release/smtp-tunnel-adduser" "$SBIN_DIR/"
        cp "$SCRIPT_DIR/target/release/smtp-tunnel-deluser" "$SBIN_DIR/"
        cp "$SCRIPT_DIR/target/release/smtp-tunnel-listusers" "$SBIN_DIR/"
        chmod +x "$SBIN_DIR/"*
    else
        print_error "No prebuilt binaries found and cargo is not installed."
        print_error "Please install Rust (https://rustup.rs) and re-run, OR"
        print_error "build on another machine and copy the binaries into $SBIN_DIR"
        exit 1
    fi

    # Symlink management scripts into /usr/local/bin for convenience
    for cmd in adduser deluser listusers; do
        ln -sf "$SBIN_DIR/smtp-tunnel-$cmd" "$BIN_DIR/smtp-tunnel-$cmd"
    done

    print_info "Binaries installed in $SBIN_DIR"
}

create_directories() {
    mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$SBIN_DIR"
    chmod 755 "$INSTALL_DIR"
    chmod 700 "$CONFIG_DIR"
}

install_systemd_service() {
    cat > /etc/systemd/system/smtp-tunnel.service << EOF
[Unit]
Description=SMTP Tunnel Proxy Server (Rust)
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=$CONFIG_DIR
ExecStart=$SBIN_DIR/smtp-tunnel-server -c $CONFIG_DIR/config.yaml
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
LimitNOFILE=65536
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$CONFIG_DIR
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    print_info "Service installed: smtp-tunnel.service"
}

create_uninstall_script() {
    cat > "$INSTALL_DIR/uninstall.sh" << 'EOF'
#!/bin/bash
echo "Stopping service..."
systemctl stop smtp-tunnel 2>/dev/null || true
systemctl disable smtp-tunnel 2>/dev/null || true

echo "Removing files..."
rm -f /etc/systemd/system/smtp-tunnel.service
rm -f /usr/local/bin/smtp-tunnel-adduser
rm -f /usr/local/bin/smtp-tunnel-deluser
rm -f /usr/local/bin/smtp-tunnel-listusers
rm -rf /opt/smtp-tunnel

echo ""
echo "Note: Configuration in /etc/smtp-tunnel was NOT removed"
echo "Remove manually if needed: rm -rf /etc/smtp-tunnel"

systemctl daemon-reload
echo ""
echo "SMTP Tunnel Proxy (Rust) uninstalled successfully"
EOF
    chmod +x "$INSTALL_DIR/uninstall.sh"
}

interactive_setup() {
    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}  Interactive Setup${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo ""

    print_ask "Enter your domain name (e.g., myserver.duckdns.org):"
    read -p "    Domain: " DOMAIN_NAME < /dev/tty

    if [ -z "$DOMAIN_NAME" ]; then
        print_error "Domain name is required!"
        exit 1
    fi
    print_info "Using domain: $DOMAIN_NAME"

    cat > "$CONFIG_DIR/config.yaml" << EOF
# SMTP Tunnel Proxy Configuration (Rust port)
server:
  host: "0.0.0.0"
  port: 587
  hostname: "$DOMAIN_NAME"
  cert_file: "$CONFIG_DIR/server.crt"
  key_file: "$CONFIG_DIR/server.key"
  users_file: "$CONFIG_DIR/users.yaml"
  log_users: true

client:
  server_host: "$DOMAIN_NAME"
  server_port: 587
  socks_port: 1080
  socks_host: "127.0.0.1"
  ca_cert: "ca.crt"
EOF
    chmod 600 "$CONFIG_DIR/config.yaml"
    print_info "Created: $CONFIG_DIR/config.yaml"

    cat > "$CONFIG_DIR/users.yaml" << 'EOF'
# SMTP Tunnel Users
users: {}
EOF
    chmod 600 "$CONFIG_DIR/users.yaml"
    print_info "Created: $CONFIG_DIR/users.yaml"

    echo ""
    print_step "Generating TLS certificates for $DOMAIN_NAME..."
    if "$SBIN_DIR/smtp-tunnel-gen-certs" --hostname "$DOMAIN_NAME" --output-dir "$CONFIG_DIR"; then
        print_info "Certificates generated"
    else
        print_error "Failed to generate certificates"
    fi

    echo ""
    print_ask "Would you like to create your first user now? [Y/n]: "
    read -p "    " CREATE_USER < /dev/tty
    if [ -z "$CREATE_USER" ] || [ "$CREATE_USER" = "y" ] || [ "$CREATE_USER" = "Y" ]; then
        print_ask "Enter username for the first user:"
        read -p "    Username: " FIRST_USER < /dev/tty
        if [ -n "$FIRST_USER" ]; then
            if "$SBIN_DIR/smtp-tunnel-adduser" "$FIRST_USER" \
                  -c "$CONFIG_DIR/config.yaml" \
                  -u "$CONFIG_DIR/users.yaml" \
                  --ca-cert "$CONFIG_DIR/ca.crt" \
                  --client-binary "$SBIN_DIR/smtp-tunnel-client"; then
                print_info "User '$FIRST_USER' created."
                print_info "Client package: $INSTALL_DIR/${FIRST_USER}.zip"
            else
                print_warn "Failed to create user."
            fi
        fi
    fi

    echo ""
    print_step "Configuring firewall..."
    if command -v ufw &> /dev/null; then
        ufw allow 587/tcp && print_info "Opened port 587/tcp (ufw)" || print_warn "ufw failed"
    elif command -v firewall-cmd &> /dev/null; then
        firewall-cmd --permanent --add-port=587/tcp && firewall-cmd --reload \
            && print_info "Opened port 587/tcp (firewalld)" || print_warn "firewalld failed"
    else
        print_warn "No firewall detected. Make sure port 587/tcp is open!"
    fi

    echo ""
    print_step "Starting SMTP Tunnel service..."
    systemctl enable smtp-tunnel >/dev/null 2>&1 || true
    systemctl start smtp-tunnel 2>&1 || true
    sleep 2
    if systemctl is-active --quiet smtp-tunnel; then
        print_info "Service started successfully!"
    else
        print_warn "Service may not have started. Check with:"
        echo "    systemctl status smtp-tunnel"
        echo "    journalctl -u smtp-tunnel -n 50"
    fi
}

print_summary() {
    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}  Installation Complete!${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo ""
    echo "Your SMTP Tunnel Proxy (Rust) is now running!"
    echo ""
    echo -e "${BLUE}Service Status:${NC}"
    echo "   systemctl status smtp-tunnel"
    echo ""
    echo -e "${BLUE}View Logs:${NC}"
    echo "   journalctl -u smtp-tunnel -f"
    echo ""
    echo -e "${BLUE}User Management:${NC}"
    echo "   smtp-tunnel-adduser <username>    Add user + generate client ZIP"
    echo "   smtp-tunnel-deluser <username>    Remove user"
    echo "   smtp-tunnel-listusers             List all users"
    echo ""
    echo -e "${BLUE}Configuration Files:${NC}"
    echo "   $CONFIG_DIR/config.yaml"
    echo "   $CONFIG_DIR/users.yaml"
    echo ""
    echo -e "${BLUE}To Uninstall:${NC}"
    echo "   $INSTALL_DIR/uninstall.sh"
    echo ""
}

main() {
    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}  SMTP Tunnel Proxy (Rust) Installer    ${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo ""
    check_root
    detect_os
    create_directories
    install_prebuilt_binaries
    install_systemd_service
    create_uninstall_script
    interactive_setup
    print_summary
}

main "$@"
