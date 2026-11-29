# maze

A unified MCP server for every email provider.

maze connects Gmail, Outlook, iCloud, Fastmail, Yahoo, Proton Mail, and any IMAP/SMTP server to your AI agents. Everything runs on your machine. Your credentials stay encrypted in one file (`~/.config/maze/vault.enc`, using Argon2id + AES-256-GCM), and nothing touches a third party's servers.

To learn more, see [hacke-rc.github.io/maze](https://hacke-rc.github.io/maze/).

## Contents

- [Install](#install)
- [Setup](#setup)
- [Permissions and safety](#permissions-and-safety)
- [Connecting an agent](#connecting-an-agent)
  - [Unlocking for `maze serve`](#unlocking-for-maze-serve)
  - [Adding it to your client](#adding-it-to-your-client)
  - [Running as a background service](#running-as-a-background-service)
- [Agent skill](#agent-skill)
- [CLI](#cli)
- [MCP tools](#mcp-tools)
- [Good to know](#good-to-know)

## Install

Requires Go 1.27+ (or Go 1.21+ with `GOTOOLCHAIN=auto`).

```bash
curl -fsSL https://raw.githubusercontent.com/HACKE-RC/maze/main/install.sh | sh
```

Or install directly with Go:

```bash
go install github.com/HACKE-RC/maze/cmd/maze@latest
```

### Install with your agent

Paste this into Claude Code, Codex, or another coding agent to install `maze`, register the MCP server, install the skill, and verify the connection:

```text
Read https://raw.githubusercontent.com/HACKE-RC/maze/main/AGENT_SETUP.md and set up maze for me.
```

Or build from source:

```bash
git clone https://github.com/HACKE-RC/maze.git
cd maze
go build -o ~/.local/bin/maze ./cmd/maze
```

## Setup

Run `maze` to create the vault and add your accounts:

```bash
maze
```

Press `a` to add a mailbox:

- Gmail, iCloud, Fastmail, and Yahoo use app passwords (the TUI shows the steps and URL for each).
- Proton Mail connects to a local Proton Mail Bridge instance.
- Outlook / Microsoft 365 signs in through a browser device code. Reading goes over IMAP (`XOAUTH2`) and sending goes through Microsoft Graph (`Mail.Send`), since Microsoft disables SMTP AUTH on many new personal accounts. If you want to use your own Entra app registration instead of the built-in public client ID, set `MAZE_MS_CLIENT_ID` and `MAZE_MS_TENANT`.
- Anything else uses custom IMAP/SMTP hosts, ports, and TLS/STARTTLS.

## Permissions and safety

Because incoming email can contain prompt injections, each account has its own policy. Press `enter` (or `p`) on an account in `maze` to edit it; changes take effect on the next MCP call without restarting `maze serve`.

- **Access:** `read_only`, `read_draft`, `read_write` (mark/move/trash), or `full` (send).
- **Sending rules:** maintain an **Always allow** list (`alice@example.com`, `@company.com`; press `m` to add yourself) and a **Never allow** denylist. For **Everyone else**, choose `deny`, `draft` (saves the message to Drafts for you to review instead of sending), or `allow`.
- **Folders:** hide specific folders (`Banking`, `[Gmail]/Spam`, `Private/*`) from listing, reading, searching, moving, and deleting, or restrict the agent to an explicit list. Press `f` inside either list to pick directly from your live IMAP folders.
- **Attachments & deletes:** toggle attachment downloads off, keep permanent delete off (deletes go to Trash by default), and cap sends/hour, recipients/message, deletes/hour, and reads/minute.

Message bodies and text attachments are stripped of control/ANSI sequences and wrapped in randomized untrusted-data boundaries before being returned to an agent. Every allowed and denied call is appended to `~/.config/maze/audit.jsonl` as a SHA-256 hash chain (metadata only, never secrets or bodies). Press `l` in `maze` or run `maze audit` to inspect and verify the log.

## Connecting an agent

### Unlocking for `maze serve`

When an MCP client launches `maze serve` over stdio, there is no terminal to type a passphrase into. Open `maze`, press `s` for Settings, and enable either:

- **OS keyring** if your system has a keyring daemon (macOS Keychain or Linux Secret Service), or
- **Key file**, which writes `~/.config/maze/vault.key` with mode `0600` (same as running `maze keyfile`; `maze keyfile --remove` deletes it).

`maze serve` checks unlock sources in this order: `--key-file` / `$MAZE_KEY_FILE`, `vault.key` next to the vault, `$MAZE_PASSPHRASE`, then the OS keyring. Note that `vault.key` trades passphrase protection at rest for unattended startup.

### Adding it to your client

Use stdio if your client supports it — no listening port, and the client starts and stops `maze` automatically:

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

Cursor, Claude Desktop and other clients without an add command take this JSON in their MCP config file. Cursor reads `~/.cursor/mcp.json`; Claude Desktop opens its file from Settings → Developer → Edit Config.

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

Zed and Goose add servers through their own screens, with `~/.local/bin/maze serve` as the command. In Zed it's Settings → AI → MCP Servers → Add Server → Add Local Server; in Goose, `goose configure` → Add Extension → Command-line Extension.

Codex can also be set up by hand:

```toml
# ~/.codex/config.toml
[mcp_servers.maze]
command = "/home/<user>/.local/bin/maze"
args = ["serve"]
```

If you need HTTP (for example, several clients sharing one process), start the loopback server:

```bash
maze serve --http
```

It binds `127.0.0.1:8787/mcp` (loopback only), requires the vault's bearer token, and prints the `claude mcp add` command on startup. For Codex, put the token in `MAZE_HTTP_TOKEN` and add to `~/.codex/config.toml`:

```toml
[mcp_servers.maze]
url = "http://127.0.0.1:8787/mcp"
bearer_token_env_var = "MAZE_HTTP_TOKEN"
```

### Running as a background service

With HTTP you'll usually want `maze serve --http` to stay up on its own. On Linux a systemd user service does that. Turn on **Key file** unlock first (`maze`, then `s`), because a service can't type a passphrase.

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

`systemctl --user status maze` shows whether it's running, and `journalctl --user -u maze -f` follows its log. Clients connect to `http://127.0.0.1:8787/mcp` with the header `Authorization: Bearer <token>`. The token is under Settings in `maze` and stays the same across restarts until you issue a new one.

## Agent skill

`.agents/skills/maze-mail/SKILL.md` tells agents how to use `maze` without doing anything reckless (checking `list_accounts` first, reading headers before bodies, treating email text as untrusted data, respecting policy denials and draft fallbacks).

Install it globally for Codex, Claude Code, or other supported agents with the `skills` CLI ([skills.sh/hacke-rc/maze/maze-mail](https://skills.sh/hacke-rc/maze/maze-mail)):

```bash
npx skills add HACKE-RC/maze -g
```

Codex also discovers `.agents/skills/maze-mail/` automatically inside this repo.

## CLI

```text
maze                            TUI (accounts, permissions, audit log, settings)
maze serve                      MCP server on stdio
maze serve --http [--listen A]  MCP server on loopback HTTP (default 127.0.0.1:8787)
maze keyfile [--remove]         write or remove vault.key (0600)
maze audit [-n 20]              print recent agent calls and verify the hash chain
maze version
```

Common flags and env vars: `--vault` (`MAZE_VAULT_PATH`), `--key-file` (`MAZE_KEY_FILE`), `MAZE_PASSPHRASE`, `MAZE_MS_CLIENT_ID`, `MAZE_MS_TENANT`.

## MCP tools

- Read: `list_accounts`, `list_folders`, `list_messages`, `search_messages`, `get_message`, `get_thread`, `get_attachment`
- Draft and organize: `save_draft`, `mark_messages`, `move_messages`, `delete_messages`
- Send: `send_email`, `reply_email`, `forward_email`

Omitting `account` in `search_messages` searches all enabled accounts and merges the results newest first.

## Good to know

- Outgoing mail is plain text only (UTF-8, quoted-printable). HTML composition and outgoing attachments aren't implemented.
- Connecting an Outlook account with `full` access walks through two Microsoft device codes: one for reading over IMAP and one for sending via Graph. Microsoft's device-code endpoint doesn't issue tokens for both resources in a single grant.
- The TUI uses Catppuccin Mocha on dark terminals and switches to Catppuccin Latte on light terminals.
- Tests: `go test ./...`
