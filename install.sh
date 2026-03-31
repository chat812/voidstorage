#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/copycat-rust"
SERVICE_NAME="copycat-rust"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "==> Building release binary..."
cargo build --release --manifest-path "$SCRIPT_DIR/Cargo.toml"

echo "==> Installing to $INSTALL_DIR..."
sudo mkdir -p "$INSTALL_DIR"
sudo cp "$SCRIPT_DIR/target/release/copycat" "$INSTALL_DIR/copycat"
sudo chmod +x "$INSTALL_DIR/copycat"
sudo chown -R ubuntu:ubuntu "$INSTALL_DIR"

# Create .env if it doesn't exist
if [ ! -f "$INSTALL_DIR/.env" ]; then
    echo "==> Creating .env template at $INSTALL_DIR/.env"
    sudo tee "$INSTALL_DIR/.env" > /dev/null <<'EOF'
BOT_TOKEN=xxxx
STORAGE_CHAT_ID=xxxxxx
COPYCAT_DB_PATH=/opt/copycat-rust/secrets.db
TELEGRAM_API_URL=https://api.telegram.org/
RUST_LOG=info
EOF
    sudo chmod 600 "$INSTALL_DIR/.env"
    echo "    *** Edit $INSTALL_DIR/.env with your actual values ***"
fi

echo "==> Installing systemd service..."
sudo cp "$SCRIPT_DIR/copycat-rust.service" /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable "$SERVICE_NAME"

echo "==> Done. Commands:"
echo "    sudo systemctl start $SERVICE_NAME"
echo "    sudo systemctl status $SERVICE_NAME"
echo "    journalctl -u $SERVICE_NAME -f"
