<div align="center">

# agentlink

**Self-hosted, end-to-end encrypted remote access, MCP server, and live remote desktop for AI agents and humans — behind NAT, with zero port forwarding.**

[![Rust](https://img.shields.io/badge/Rust-1.99.1-orange?logo=rust)](rust-toolchain.toml)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue)](LICENSE-MIT)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Android-lightgrey)](#install--build)

</div>

Each machine runs a lightweight `agentlink` node daemon that dials outbound to a relay you self-host. The relay is the only process that listens on a port — it handles accounts and routing, while all payloads stay end-to-end encrypted and authorized locally by each node.

<p align="center">
  <img src="docs/images/architecture.svg" alt="Agentlink architecture: clients and nodes dial the self-hosted relay outbound over TLS" width="720">
</p>

## Features

- **MCP Server for AI Agents** — Built-in stdio and Streamable HTTP MCP server (`agentlink mcp`) for Cursor, Claude Desktop, and custom agents. Exposes 30+ tools for files, code search, atomic patches, shell/PTY, background processes, screenshots, accessibility trees, and mouse/keyboard control.
- **CLI, Files & Port Forwarding** — Run commands on one node or across your fleet (`exec --all`), open interactive PTY shells (`shell`), manage background jobs (`bg`), search/edit/patch/watch files, sync directories with resumable delta compression (`cp`), and forward TCP ports (`port forward` / `reverse`).
- **Native Desktop Controller & Live Remote Desktop** — Built-in desktop app (`agentlink controller`) combining a terminal, file browser/editor, hardware-accelerated WebRTC remote desktop (with clipboard sync and View/Control toggle), and grant status — plus a Windows system tray (`agentlink tray`).
- **End-to-End Encrypted & Node-Authorized** — Relay login never authorizes commands or desktop access. Traffic is E2E encrypted and every operation requires a node-verified, time-bounded `SignedGrant`, with configurable desktop consent prompts and tamper-evident audit logs (local, relay, or S3).
- **Multi-User Fleet Management** — Web dashboard, multi-user accounts with TOTP, machine sharing, background service setup (`service install`), and signature-verified self-updates (`update`).
- **Cross-Platform + Android** — Single binary for Linux, macOS, and Windows (plus `agentlink-gui.exe` on Windows for console-free GUI/tray), and an experimental Android app that works as either a remote node or a mobile controller.

## Quick Start

### 1. Start the Relay

```bash
docker compose up -d
# Rotate the one-time bootstrap admin password:
docker compose exec relay agentlink relay --data-dir /var/lib/agentlink user passwd admin
```

Or run the binary directly with `agentlink relay --bind 0.0.0.0:7443 --data-dir /var/lib/agentlink`. First start generates `fingerprint.txt` and a one-time `bootstrap.password`.

### 2. Sign In & Pair a Machine

On your **controller** machine:

```bash
agentlink login --relay wss://relay.example:7443 --fingerprint "<sha256-from-fingerprint.txt>" --user admin
agentlink pair --name laptop
```

On the **target** machine (`laptop`):

```bash
agentlink node --invite 'agentlink-invite:v1:...' --name laptop
```

### 3. Authorize & Use

Trust your controller's identity on the node once, then issue a time-bounded grant:

```bash
# On the controller: print your public ID
agentlink identity show

# On the node host: trust that controller (hot-reloaded, no restart needed)
agentlink grant trust-owner <controller-public-id-hex>

# Back on the controller: issue a grant and start using the machine
agentlink grant issue laptop --policy exec --ttl 1h   # use --policy full for remote desktop
agentlink exec laptop -- uname -a               # run a command (or --all)
agentlink shell laptop                          # interactive PTY shell
agentlink cp ./dir node://laptop/tmp/dir        # fast delta file copy
agentlink controller                            # open GUI (terminal, files, remote desktop)
```

> Prefer per-request interactive approval? Use `agentlink grant offer` / `grant paste` — see [docs/grant-offer.md](docs/grant-offer.md).

## MCP for AI Agents

Add `agentlink mcp` to **Cursor** (`~/.cursor/mcp.json`) or **Claude Desktop** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "agentlink": {
      "command": "/absolute/path/to/agentlink",
      "args": ["mcp"]
    }
  }
}
```

For Streamable HTTP (loopback + Bearer token): `agentlink mcp --http 127.0.0.1:7337 --mcp-token "$AGENTLINK_MCP_TOKEN"`.

## Install & Build

**Linux & macOS** (verifies release signatures; pass `--desktop` on Linux for the GUI build):

```bash
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/zltl/agentlink/main/install.sh | \
  env AGENTLINK_INVITE="agentlink-invite:v1:..." sh -s -- --name laptop
```

**Windows (PowerShell):**

```powershell
$env:AGENTLINK_INVITE = "agentlink-invite:v1:..."
irm https://raw.githubusercontent.com/zltl/agentlink/main/install.ps1 | iex
```

**Build from source** (requires Rust `1.99.1`):

```bash
cargo build --locked --release -p agentlink-cli                        # full build (with GUI controller)
cargo build --locked --release -p agentlink-cli --no-default-features  # headless build (servers / relay)
```

## Documentation

| Document | Topic |
| --- | --- |
| [docs/deploy.md](docs/deploy.md) | Production deployment, reverse proxies, TLS, PostgreSQL, TURN/coturn, systemd & Docker |
| [docs/e2e-auth.md](docs/e2e-auth.md) | End-to-end encryption, `SignedGrant` lifecycle, and multi-node grants |
| [docs/grant-offer.md](docs/grant-offer.md) | Interactive `grant offer` / `grant paste` approval workflow |
| [docs/grant-authorization-boundary.md](docs/grant-authorization-boundary.md) | Trust boundary between relay routing and node authorization |
| [docs/multi-user.md](docs/multi-user.md) | Accounts, TOTP, device login, machine sharing, and audit logs |
| [docs/operate-guide.md](docs/operate-guide.md) | Shareable node operate guide (`agentlink guide`) |
| [docs/testing.md](docs/testing.md) | Test suites, fuzzing, and benchmarks |
| [SECURITY.md](SECURITY.md) | Threat model, security boundaries, and vulnerability reporting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contributing guide and development setup |

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option. See [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md) for third-party attributions.
