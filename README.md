# maze

Encrypted, local-first MCP server and terminal UI for managing multiple email accounts.

Connect Gmail, Outlook / Microsoft 365, iCloud, Fastmail, Yahoo, Proton Bridge, or any IMAP/SMTP mailbox to AI agents without sending credentials or mail through a third-party aggregator.

## Features

- **Encrypted local vault** — Credentials live in `~/.config/maze/vault.enc` encrypted with Argon2id and AES-256-GCM (`0600`).
- **Stateless mail engine** — Fetches messages directly over TLS IMAP/SMTP (and Microsoft Graph for Outlook sending) with no local mail database.
- **Per-account permissions** — Access tiers (`read_only`, `read_draft`, `read_write`, `full`), recipient allowlists/denylists, automatic draft fallback for unlisted recipients, folder allow/hide rules, attachment toggle, and per-account rate limits.
- **Prompt-injection defenses** — Strips control/ANSI sequences and wraps untrusted message bodies and text attachments in randomized boundary markers.
- **Tamper-evident audit log** — SHA-256 hash-chained JSONL log (`~/.config/maze/audit.jsonl`) recording tool call metadata without storing credentials or email bodies.
- **Bubble Tea TUI** — Manage accounts, permissions, live IMAP folder rules, settings, and the audit log from the terminal (Catppuccin Mocha / Latte auto-detected).
- **Flexible MCP transports** — `stdio` (default) or loopback-only Streamable HTTP with bearer token authentication and cross-origin protection.

## Installation

Requires Go 1.27 or newer.

```bash
git clone https://github.com/HACKE-RC/maze.git
cd maze
go build -o ~/.local/bin/maze ./cmd/maze
```

## Quick Start

### 1. Add an email account

```bash
maze
```

On first launch, set a vault passphrase, then press `a` to connect a mailbox.

| Provider | Authentication | Notes |
|---|---|---|
| Gmail / Google Workspace | App password | Requires 2-Step Verification |
| Outlook / Microsoft 365 | OAuth2 device code | Reads via IMAP (`XOAUTH2`), sends via Microsoft Graph (`Mail.Send`) |
| iCloud Mail | App-specific password | Requires two-factor authentication |
| Fastmail | App password | Requires Standard or higher plan |
| Yahoo Mail | App password | Generated under Account Security → External connections |
| Proton Mail | Bridge password | Requires Proton Mail Bridge running locally |
| Other IMAP / SMTP | Password / app password | Custom hosts, ports, and TLS/STARTTLS |

### 2. Enable unattended unlock

`stdio` MCP servers cannot prompt for a passphrase interactively. Open `maze` → `s` (**Settings**) and enable either:

- **OS keyring** — Stores the passphrase in the system keyring (macOS Keychain / Linux Secret Service).
- **Key file** — Writes `~/.config/maze/vault.key` (`0600`). Can also be managed from the CLI with `maze keyfile` and `maze keyfile --remove`.

Unlock precedence for `maze serve`:

1. `--key-file PATH` or `$MAZE_KEY_FILE`
2. `vault.key` adjacent to the vault file
3. `$MAZE_PASSPHRASE`
4. OS keyring

### 3. Connect an MCP client

**stdio (recommended)** — No listening ports; the client manages the server lifecycle:

```bash
# Claude Code
claude mcp add maze -- ~/.local/bin/maze serve

# OpenAI Codex CLI
codex mcp add maze -- ~/.local/bin/maze serve
```

Or configure manually:

```json
{
  "mcpServers": {
    "maze": {
      "command": "/home/<user>/.local/bin/maze",
      "args": ["serve"]
    }
  }
}
```

```toml
# ~/.codex/config.toml
[mcp_servers.maze]
command = "/home/<user>/.local/bin/maze"
args = ["serve"]
```

**Streamable HTTP** — Loopback-only (`127.0.0.1:8787/mcp`) with a per-vault bearer token:

```bash
maze serve --http
```

The startup output prints the endpoint URL, `Authorization: Bearer` header, and ready-to-use `claude mcp add` command. For Codex (`~/.codex/config.toml`), set `MAZE_HTTP_TOKEN` in your environment and add:

```toml
[mcp_servers.maze]
url = "http://127.0.0.1:8787/mcp"
bearer_token_env_var = "MAZE_HTTP_TOKEN"
```

## Agent Skill

A reusable [Agent Skill](.agents/skills/maze-mail/SKILL.md) (`maze-mail`) is included to guide Codex and Claude Code on safe triage, untrusted email framing, draft fallback, and policy errors.

- **Repository-scoped (Codex):** discovered automatically from `.agents/skills/maze-mail/` inside this repo.
- **Global install (Codex):**
  ```bash
  mkdir -p ~/.agents/skills
  ln -s "$(pwd)/.agents/skills/maze-mail" ~/.agents/skills/maze-mail
  ```
- **Global install (Claude Code):**
  ```bash
  mkdir -p ~/.claude/skills
  ln -s "$(pwd)/.agents/skills/maze-mail" ~/.claude/skills/maze-mail
  ```

## Permissions

Press `enter` or `p` on an account in `maze` to configure its policy. Changes apply on the next MCP call without restarting `maze serve`.

| Setting | Description |
|---|---|
| **Access** | `read_only`, `read_draft`, `read_write` (mark/move/trash), or `full` (send) |
| **Always allow** | Addresses (`alice@example.com`) or domains (`@company.com`) agents can send to directly (`m` adds your own address) |
| **Never allow** | Explicit denylist that overrides domain allowlists and draft fallback |
| **Everyone else** | Action for unlisted recipients: `deny`, `draft` (save to Drafts for review), or `allow` |
| **Hidden folders** | Folders hidden from `list_folders` and blocked from read, search, move, and delete (supports `Prefix/*`; `f` fetches live IMAP folders) |
| **Only folders** | Optional folder allowlist restricting agents to matching folders only |
| **Attachments** | Allow or block `get_attachment` downloads |
| **Permanent delete** | Off by default; when off, deletes move messages to Trash |
| **Rate limits** | Per-account caps for sends/hour, max recipients/message, deletes/hour, and reads/minute |

## MCP Tools

| Category | Tools |
|---|---|
| **Read** | `list_accounts`, `list_folders`, `list_messages`, `search_messages`, `get_message`, `get_thread`, `get_attachment` |
| **Draft & Organize** | `save_draft`, `mark_messages`, `move_messages`, `delete_messages` |
| **Send** | `send_email`, `reply_email`, `forward_email` |

`search_messages` searches a single account or merges results across all enabled accounts when `account` is omitted. `list_accounts` exposes allowlists and limits while omitting credentials and denylists.

## CLI Reference

```text
maze                            Launch the terminal UI
maze serve                      Run the MCP server over stdio
maze serve --http [--listen A]  Run the MCP server over loopback HTTP (default 127.0.0.1:8787)
maze keyfile [--remove]         Create or delete vault.key (mode 0600)
maze audit [-n 20]              Print recent audit entries and verify the hash chain
maze version                    Print version
```

### Environment Variables

| Variable | Description |
|---|---|
| `MAZE_VAULT_PATH` | Override vault file path (default `~/.config/maze/vault.enc`) |
| `MAZE_KEY_FILE` | Path to a `0600` key file holding the vault passphrase |
| `MAZE_PASSPHRASE` | Vault passphrase for headless startup |
| `MAZE_MS_CLIENT_ID` | Override the Microsoft Entra public-client ID for Outlook / M365 |
| `MAZE_MS_TENANT` | Override the Microsoft Entra tenant (default `common`) |

## TUI Keybindings

- **Accounts:** `p`/`enter` permissions · `e` edit credentials · `a` add · `space` enable/disable · `t` check sign-in · `d` remove · `l` audit log · `s` settings · `q` quit
- **Rule lists:** `a` add rule · `m` add own address (recipient lists) · `f` fetch IMAP folders (folder lists) · `d` delete rule · `esc` save & back
- **Microsoft accounts (Edit):** `ctrl+r` re-authenticate mailbox · `ctrl+t` authorize Graph sending

## Architecture

```text
cmd/maze/           CLI entrypoint (tui, serve, keyfile, audit)
internal/crypto/    Argon2id key derivation and AES-256-GCM vault envelope
internal/vault/     Encrypted vault store, file locking, presets, keyring/keyfile unlock
internal/security/  Policy engine, recipient/folder rules, rate limits, sanitization, audit chain
internal/mail/      TLS IMAP/SMTP clients, MIME parser/builder, Microsoft OAuth2 & Graph send
internal/mcpserver/ MCP server, authorization gate, stdio & Streamable HTTP transports
internal/tui/       Bubble Tea v2 interface (Catppuccin Mocha & Latte)
```

## Limitations

- Outgoing mail (drafts, sends, replies, forwards) is UTF-8 plain text (`quoted-printable`); HTML composition and outgoing attachments are not supported.
- Microsoft / Outlook accounts with `full` access require two device-code approvals during setup (one for IMAP reading, one for Graph `Mail.Send`) because Microsoft's device-code endpoint issues tokens for one resource per grant.
- Using `vault.key` instead of an OS keyring trades at-rest passphrase protection for unattended startup on headless machines.

## Development

```bash
go vet ./...
go test ./...
```
