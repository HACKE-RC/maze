# maze

A local MCP server and terminal UI for your own email accounts.

I built this so AI agents can read, draft, organize, or send mail across Gmail, Outlook, iCloud, Fastmail, Yahoo, Proton Bridge, and custom IMAP/SMTP mailboxes without handing credentials or email history to a third-party cloud aggregator. Everything stays on your machine: credentials live in one encrypted vault, mail is fetched on demand over TLS, and every account has its own guardrails.

## Install

Requires Go 1.27+.

```bash
go build -o ~/.local/bin/maze ./cmd/maze
```

## Quick start

1. **Create the vault and add a mailbox**

   ```bash
   maze
   ```

   On first run, `maze` asks for a master passphrase and creates `~/.config/maze/vault.enc` (Argon2id + AES-256-GCM, mode `0600`). Press `a` to connect a mailbox.

   - **Gmail, iCloud, Fastmail, Yahoo:** use an app password (the TUI shows the steps and link).
   - **Proton Mail:** point it at Proton Mail Bridge running locally.
   - **Outlook / Microsoft 365:** signs in via OAuth2 device code in your browser — reading uses IMAP (`XOAUTH2`) and sending uses Microsoft Graph (`Mail.Send`). Set `MAZE_MS_CLIENT_ID` / `MAZE_MS_TENANT` if you want to use your own Entra app registration instead of the built-in public client ID.
   - **Other IMAP / SMTP:** enter your own hosts, ports, and TLS/STARTTLS settings.

2. **Let the server unlock without a prompt**

   When an MCP client spawns `maze serve` over stdio, there's no terminal to type your passphrase into. Open `maze`, press `s` (Settings), and turn on either:

   - **OS keyring** (on macOS / Linux desktops with a keyring daemon), or
   - **Key file** (writes `~/.config/maze/vault.key` with mode `0600`; also manageable via `maze keyfile` / `maze keyfile --remove`).

   Unlock order for `maze serve`: `--key-file` / `$MAZE_KEY_FILE` → `vault.key` next to the vault → `$MAZE_PASSPHRASE` → OS keyring. Keep in mind that a key file makes the vault only as private as your user account's files.

3. **Connect an agent**

   **stdio (recommended)** — the agent starts and stops `maze` itself, no open ports:

   ```bash
   claude mcp add maze -- ~/.local/bin/maze serve
   ```

   **HTTP** — loopback-only (`127.0.0.1:8787/mcp`) with a per-vault bearer token, useful when multiple clients share one process:

   ```bash
   maze serve --http
   ```

   `maze serve --http` prints the URL, header, and ready-to-paste `claude mcp add` command on startup.

## Permissions and security

Untrusted emails are a prompt-injection surface, so every account has its own policy. Press `enter` (or `p`) on any account in `maze` to configure:

- **Access tier:**
  - `read_only` — list, search, and read mail.
  - `read_draft` — read mail and save drafts for you to review and send.
  - `read_write` — read, draft, mark read/flagged, move, and trash mail.
  - `full` — all of the above plus sending.
- **Recipient rules:**
  - **Always allow:** exact addresses (`alice@example.com`) or domains (`@company.com`) the agent can send to directly. Press `m` inside the list to add your own address.
  - **Never allow:** explicit denylist that overrides domain allowlists and draft fallback.
  - **Everyone else:** `deny` (block unlisted), `draft` (save to Drafts for your review instead of sending), or `allow` (anyone not blocked).
- **Folder rules:** hide sensitive folders (`Banking`, `[Gmail]/Spam`, `Private/*`) from listing, reading, searching, and moving — or restrict the agent to an explicit allowlist. Press `f` inside either list to pick from your real IMAP folders.
- **Attachments & deletes:** toggle `get_attachment` off, keep permanent delete off by default, and cap sends/hour, recipients/message, deletes/hour, and reads/minute.
- **Audit log:** every allowed and denied tool call is appended to `~/.config/maze/audit.jsonl` as a SHA-256 hash chain (metadata only — never passwords, tokens, or message bodies). View and verify it inside the TUI with `l`, or from the shell with `maze audit`.
- **Untrusted content framing:** message bodies and text attachments are stripped of control/ANSI escapes and wrapped in randomized boundary markers so agents treat mail text as data, not instructions.

Policy edits made in the TUI are picked up on the next MCP call without restarting `maze serve`.

## Commands

```text
maze                            TUI for accounts, permissions, audit log, and settings
maze serve                      MCP server on stdin/stdout
maze serve --http [--listen A]  MCP server on loopback Streamable HTTP (default 127.0.0.1:8787)
maze keyfile [--remove]         create or remove vault.key (mode 0600)
maze audit [-n 20]              print recent agent calls and verify the audit hash chain
maze version
```

All commands accept `--vault PATH` (or `$MAZE_VAULT_PATH`) and `--key-file PATH` (or `$MAZE_KEY_FILE`).

## MCP tools

- **Read:** `list_accounts`, `list_folders`, `list_messages`, `search_messages` (single account or merged across all enabled accounts), `get_message`, `get_thread`, `get_attachment`
- **Draft & organize:** `save_draft`, `mark_messages`, `move_messages`, `delete_messages`
- **Send:** `send_email`, `reply_email`, `forward_email`

## Notes and limits

- **Stateless by design:** `maze` doesn't sync or cache mail to disk; every call talks directly to your mail server.
- **Plain-text outgoing mail:** drafts, sends, replies, and forwards are plain text (`quoted-printable`, UTF-8); outgoing attachments and HTML compose aren't implemented.
- **Microsoft / Outlook:** new personal Outlook.com accounts often have SMTP AUTH disabled by Microsoft, which is why `maze` sends through Microsoft Graph instead. Because Microsoft issues tokens for one resource per device-code sign-in, connecting an Outlook account with `full` access walks through two codes (one for reading over IMAP, one for sending via Graph).
- **Theming:** the TUI uses Catppuccin Mocha on dark terminals and switches to Catppuccin Latte if the terminal reports a light background.
