# maze
<img width="200" alt="maze logo" src="docs/logo-tile.svg"/>

[![CI](https://github.com/HACKE-RC/maze/actions/workflows/ci.yml/badge.svg)](https://github.com/HACKE-RC/maze/actions/workflows/ci.yml)

A unified MCP server for every email provider. Give your AI agents access to Gmail, Outlook, iCloud, Fastmail, Yahoo, Proton Mail, or any IMAP/SMTP mailbox, with granular permissions per account and no third party in between. Local-first and self-hostable.

To learn more, see [hacke-rc.github.io/maze](https://hacke-rc.github.io/maze/).

## Features

- All your mailboxes behind one MCP server (Gmail, Outlook, iCloud, Fastmail, Yahoo, Proton Mail, custom IMAP/SMTP)
- Local-first and self-hostable, with no third party touching your mail and nothing cached to disk
- Granular permissions per account: read-only, drafts, organize, or full send access
- Recipient allow/deny lists, save-to-Drafts for unlisted recipients, hidden folders, attachment blocking, and rate limits
- Credentials encrypted in one local vault file
- Tamper-evident audit log of every agent call
- Terminal UI to add accounts, edit permissions, and inspect the audit log

## Contents

- [Usage](#usage)
  - [Quick start](#quick-start)
  - [Adding accounts](#adding-accounts)
  - [Permissions and safety](#permissions-and-safety)
  - [Connecting an agent](#connecting-an-agent)
  - [Running as a background service](#running-as-a-background-service)
  - [Agent skill](#agent-skill)
  - [CLI](#cli)
  - [MCP tools](#mcp-tools)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Good to know](#good-to-know)

## Usage

### Quick start

Install, add a mailbox, and connect Claude Code:

```bash
curl -fsSL https://raw.githubusercontent.com/HACKE-RC/maze/main/install.sh | sh

maze            # create the vault, then press a to add a mailbox
maze keyfile    # let maze serve unlock the vault on its own

claude mcp add maze -- ~/.local/bin/maze serve
```

Then ask your agent to list your mail accounts.

### Adding accounts

Run `maze` and press `a`:

- Gmail, iCloud, Fastmail, and Yahoo use app passwords. The TUI shows the steps and the URL for each.
- Proton Mail connects to a local Proton Mail Bridge instance.
- Outlook / Microsoft 365 signs in through a browser device code. Reading goes over IMAP (`XOAUTH2`) and sending goes through Microsoft Graph (`Mail.Send`), since Microsoft disables SMTP AUTH on many new personal accounts. To use your own Entra app registration instead of the built-in public client ID, set `MAZE_MS_CLIENT_ID` and `MAZE_MS_TENANT`.
- Anything else uses custom IMAP/SMTP hosts, ports, and TLS/STARTTLS.
- Every password account also takes a login name, an SMTP server, and an optional SMTP username and password, with the same meaning as under [Editing accounts](#editing-accounts). Fill these in to send through another server, such as Cloudflare Email Service, from the start.

### Editing accounts

Press `e` on an account in `maze` to change its name, address, password, login name, or outgoing server. Password fields are masked and start empty; leaving one empty keeps the stored password. Outlook / Microsoft 365 accounts sign in through Microsoft, so only their name is edited here.

The **Email address** is the address mail is sent from, and the **Login name** is what maze signs in to the mail servers with. They can differ, for example `you@yourdomain.com` as the sender and `you@gmail.com` as the login.

Any password account, Gmail included, can send through a different SMTP server than its provider's. Set **SMTP server**, **SMTP port**, and **SMTP security**, and if that server has its own login, **SMTP username** and **SMTP password**. If they're left empty, sending uses the account's login name and password. Reading mail always uses the login name and password. The sending server must be allowed to send for the sender address's domain (SPF/DKIM), or recipients may reject the mail.

In the edit screen:

- `ctrl+t` checks the sign-in with what's on the form, without saving.
- `enter` saves. If you changed the address, a password, a login, or a server, it checks the sign-in first and saves nothing if that fails.
- `ctrl+x` removes a separate SMTP password, so sending uses the account password again.

For example, to send through [Cloudflare Email Service](https://developers.cloudflare.com/email-service/api/send-emails/smtp/): SMTP server `smtp.mx.cloudflare.net`, port `465`, security `tls`, SMTP username `api_token`, and as SMTP password a Cloudflare API token with the **Email Sending: Edit** permission. The sender's domain must be onboarded for Email Sending.

### Permissions and safety

Each account has its own permissions, so you can give an agent full autonomy on one inbox and keep another read-only. Press `enter` (or `p`) on an account in `maze` to edit them; changes apply on the next call without restarting `maze serve`.

- **Access:** `read_only`, `read_draft`, `read_write` (mark/move/trash), or `full` (send).
- **Sending rules:** an **Always allow** list (`alice@example.com`, `@company.com`; press `m` to add yourself) and a **Never allow** list. For **Everyone else**, choose `deny`, `draft` (saves the message to Drafts for you to review instead of sending), or `allow`.
- **Folders:** hide folders (`Banking`, `[Gmail]/Spam`, `Private/*`) from listing, reading, searching, moving, and deleting, or restrict the agent to an explicit list. Press `f` inside either list to pick from your live IMAP folders.
- **Attachments and deletes:** turn attachment downloads off, keep permanent delete off (deletes go to Trash by default), and cap sends/hour, recipients/message, deletes/hour, and reads/minute.

Credentials are stored encrypted in `~/.config/maze/vault.enc` (Argon2id + AES-256-GCM). Message bodies and text attachments are stripped of control/ANSI sequences and wrapped in randomized untrusted-data boundaries before an agent sees them. Every allowed and denied call is appended to `~/.config/maze/audit.jsonl` as a SHA-256 hash chain (metadata only, never secrets or bodies). Press `l` in `maze` or run `maze audit` to inspect and verify the log.

### Connecting an agent

#### Unlocking for `maze serve`

An MCP client starts `maze serve` without a terminal, so it can't ask for a passphrase. Open `maze`, press `s` for Settings, and turn on either:

- **OS keyring**, if your system has a keyring daemon (macOS Keychain or Linux Secret Service), or
- **Key file**, which writes `~/.config/maze/vault.key` with mode `0600`. `maze keyfile` does the same from the shell, and `maze keyfile --remove` deletes it.

`maze serve` checks unlock sources in this order: `--key-file` / `$MAZE_KEY_FILE`, `vault.key` next to the vault, `$MAZE_PASSPHRASE`, then the OS keyring. `vault.key` trades passphrase protection at rest for unattended startup.

#### Adding it to your client

Use stdio when your client supports it. There is no listening port, and the client starts and stops `maze` itself.

```bash
# Claude Code
claude mcp add maze -- ~/.local/bin/maze serve

# OpenAI Codex CLI
codex mcp add maze -- ~/.local/bin/maze serve

# Gemini CLI
gemini mcp add -s user maze ~/.local/bin/maze serve

# GitHub Copilot CLI
copilot mcp add maze -- ~/.local/bin/maze serve

# OpenCode
opencode mcp add maze --global -- ~/.local/bin/maze serve

# pi
pi mcp add maze -- ~/.local/bin/maze serve

# Amp
amp mcp add maze -- ~/.local/bin/maze serve

# Cline
cline mcp add maze --yes -- ~/.local/bin/maze serve

# Kiro
kiro-cli mcp add --name maze --command "$HOME/.local/bin/maze" --args serve --scope global

# Qwen Code
qwen mcp add maze ~/.local/bin/maze serve

# Devin CLI (Windsurf)
devin mcp add -s user maze -- ~/.local/bin/maze serve

# VS Code
code --add-mcp "{\"name\":\"maze\",\"type\":\"stdio\",\"command\":\"$HOME/.local/bin/maze\",\"args\":[\"serve\"]}"
```

Cursor, Claude Desktop, and other clients without an add command take this JSON in their MCP config file. Cursor reads `~/.cursor/mcp.json`. Claude Desktop opens its file from Settings → Developer → Edit Config.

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

Zed and Goose add servers through their own screens, with `~/.local/bin/maze serve` as the command. In Zed it's Settings → AI → MCP Servers → Add Server → Add Local Server. In Goose it's `goose configure` → Add Extension → Command-line Extension.

Codex can also be set up by hand:

```toml
# ~/.codex/config.toml
[mcp_servers.maze]
command = "/home/<user>/.local/bin/maze"
args = ["serve"]
```

#### HTTP

If you need HTTP, for example several clients sharing one process, start the loopback server:

```bash
maze serve --http
```

It binds `127.0.0.1:8787/mcp` (loopback only), requires the vault's bearer token, and prints the `claude mcp add` command on startup. For Codex, put the token in `MAZE_HTTP_TOKEN` and add this to `~/.codex/config.toml`:

```toml
[mcp_servers.maze]
url = "http://127.0.0.1:8787/mcp"
bearer_token_env_var = "MAZE_HTTP_TOKEN"
```

### Running as a background service

With HTTP you'll usually want `maze serve --http` to stay up on its own. On Linux a systemd user service does that. Turn on **Key file** unlock first, because a service can't type a passphrase.

```ini
# ~/.config/systemd/user/maze.service
[Unit]
Description=maze MCP email server
After=network-online.target

[Service]
ExecStart=%h/.local/bin/maze serve --http
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now maze
loginctl enable-linger "$USER"   # start at boot and keep running after you log out
```

`maze info` prints the running server's URL, address, pid and version. `systemctl --user status maze` shows whether the service is up, and `journalctl --user -u maze -f` follows its log. Clients connect to `http://127.0.0.1:8787/mcp` with the header `Authorization: Bearer <token>`. To see the token, run `maze`, press `s`, and press `enter` on **HTTP token**: it appears on the `Authorization: Bearer` line under **Connect an agent**. It stays the same across restarts until you issue a new one with **New HTTP token**.

### Agent skill

`.agents/skills/maze-mail/SKILL.md` tells agents how to use `maze` carefully: check `list_accounts` first, read headers before bodies, treat email text as untrusted data, and respect policy denials and draft fallbacks.

Install it for Codex, Claude Code, or other supported agents with the `skills` CLI ([skills.sh/hacke-rc/maze/maze-mail](https://skills.sh/hacke-rc/maze/maze-mail)):

```bash
npx skills add HACKE-RC/maze -g
```

Codex also discovers `.agents/skills/maze-mail/` automatically inside this repo.

### CLI

```text
maze                            TUI (accounts, permissions, audit log, settings)
maze serve                      MCP server on stdio
maze serve --http [--listen A]  MCP server on loopback HTTP (default 127.0.0.1:8787)
maze keyfile [--remove]         write or remove vault.key (0600)
maze audit [-n 20]              print recent agent calls and verify the hash chain
maze info                       show the running server: address, pid, version
maze update [--check]           install the newest release (needs Go)
maze version
```

Common flags and env vars: `--vault` (`MAZE_VAULT_PATH`), `--key-file` (`MAZE_KEY_FILE`), `MAZE_PASSPHRASE`, `MAZE_MS_CLIENT_ID`, `MAZE_MS_TENANT`.

### MCP tools

- Read: `list_accounts`, `list_folders`, `list_messages`, `search_messages`, `get_message`, `get_thread`, `get_attachment`
- Draft and organize: `save_draft`, `mark_messages`, `move_messages`, `delete_messages`
- Send: `send_email`, `reply_email`, `forward_email`

Omitting `account` in `search_messages` searches all enabled accounts and merges the results newest first.

## Prerequisites

- Go 1.21 or newer for `go install` and `maze update`; it fetches the Go release maze needs. The install script works without it: if Go is missing or older, it downloads the current Go release from go.dev for the install, checks its SHA-256, and deletes it afterwards.
- An app password for Gmail, iCloud, Fastmail, or Yahoo
- [Proton Mail Bridge](https://proton.me/mail/bridge) running locally for Proton Mail
- An MCP client

## Installation

### Install script

```bash
curl -fsSL https://raw.githubusercontent.com/HACKE-RC/maze/main/install.sh | sh
```

### With Go

```bash
GOTOOLCHAIN=auto go install github.com/HACKE-RC/maze/cmd/maze@latest
```

### With your agent

Paste this into Claude Code, Codex, or another coding agent. It installs `maze`, registers the MCP server, installs the skill, and verifies the connection:

```text
Read https://raw.githubusercontent.com/HACKE-RC/maze/main/AGENT_SETUP.md and set up maze for me.
```

### From source

```bash
git clone https://github.com/HACKE-RC/maze.git
cd maze
go build -o ~/.local/bin/maze ./cmd/maze
```

### Updating

```bash
maze update          # build and install the newest release over this binary
maze update --check  # only say whether there is one
```

It runs `go install` like the install script, so it needs Go 1.21 or newer; with an older Go, run the install script again instead. maze never checks for updates on its own. A server that is already running keeps the old version until it restarts; `maze info` shows which version it is.

## Good to know

- Outgoing mail is plain text only (UTF-8, quoted-printable). HTML composition and outgoing attachments aren't implemented.
- Connecting an Outlook account with `full` access walks through two Microsoft device codes: one for reading over IMAP and one for sending via Graph. Microsoft's device-code endpoint doesn't issue tokens for both resources in a single grant.
- The TUI uses Catppuccin Mocha on dark terminals and switches to Catppuccin Latte on light terminals.
- Tests: `go test ./...`
