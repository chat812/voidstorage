# Copycat - Telegram Secret Store Bot

A Telegram bot that stores and retrieves secrets (text, photos, files, voice notes, etc.) via a private chat. Built with Rust using [teloxide](https://github.com/teloxide/teloxide).

## Features

- **Store anything** - Forward or send text, photos, documents, audio, voice notes, video, stickers, contacts, locations
- **PIN lock** - Protect secrets with a PIN; unlock sessions last 30 minutes
- **Bundles** - Group multiple messages into a single retrievable bundle
- **Tags & search** - Tag secrets and search by label or `#tag`
- **Per-user isolation** - Each user's secrets are private to them
- **Custom API endpoint** - Uses a patched `teloxide-core` to support custom Telegram Bot API proxy URLs

## Commands

| Command | Description |
|---------|-------------|
| `/help` | Show help message |
| `/list [page]` | Browse stored secrets |
| `/get <id>` | Retrieve a secret (or whole bundle) |
| `/getall` | Retrieve every secret at once |
| `/search <words>` | Search by label |
| `/search #tag` | Search by tag |
| `/tag <id> <tags...>` | Add tags to a secret |
| `/bundle` | Start/finish a multi-message bundle |
| `/setpin <pin>` | Lock secrets with a PIN (min 4 chars) |
| `/unlock <pin>` | Unlock for 30 minutes |
| `/changepin <pin>` | Change PIN |
| `/removepin` | Remove PIN lock |
| `/delete <id>` | Delete a secret |
| `/clear` | Delete all secrets |

## Setup

### Prerequisites

- Rust toolchain (stable)
- A Telegram bot token (from [@BotFather](https://t.me/BotFather))
- A Telegram group/channel as storage (bot must be admin)

### Configuration

Edit `/opt/copycat-rust/.env`:

```env
BOT_TOKEN=your_bot_token
STORAGE_CHAT_ID=-100xxxxxxxxxx
COPYCAT_DB_PATH=/opt/copycat-rust/secrets.db
TELEGRAM_API_URL=https://api.telegram.org/
RUST_LOG=info
```

### Install & Run

```bash
# Build, install to /opt/copycat-rust, and set up systemd service
./install.sh

# Start the service
sudo systemctl start copycat-rust

# Check status
sudo systemctl status copycat-rust

# View logs
journalctl -u copycat-rust -f
```

## Custom Telegram API Proxy

This project includes a patched version of `teloxide-core` (`teloxide-core-patched/`) that supports custom API URL paths. The default Telegram API URL construction in teloxide uses absolute path joins which strip any base path component. The patch changes this to preserve the base path.

To use a custom API endpoint, set the `TELEGRAM_API_URL` environment variable in `.env`.

## Project Structure

```
.
├── src/
│   ├── main.rs              # Bot logic, command handlers, message handling
│   └── db.rs                # SQLite database layer (secrets, PIN, tags, bundles)
├── teloxide-core-patched/   # Patched teloxide-core with custom URL support
├── copycat-rust.service     # systemd unit file
├── install.sh               # Build & install script
├── Cargo.toml
└── Cargo.lock
```
