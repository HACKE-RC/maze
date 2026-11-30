# Installing and Setting Up maze (Agent Instructions)

Follow these steps to install `maze`, wire it into the user's MCP client, and verify the connection.

## Rules

- Never ask the user to paste email passwords, app passwords, or their vault passphrase into chat. All secret entry happens interactively in the user's own terminal via `maze`.
- Do not read or dump `~/.config/maze/vault.key` or email message bodies during setup.

## 1. Install the binary

Check if `maze` is already on `PATH` (`command -v maze`). If not:

1. Check `go version`. Go is optional: if it is missing or older than 1.21, the installer downloads the current Go release from go.dev for the install (about 70 MB, checked against its SHA-256, deleted afterwards). Tell the user before running it when that will happen.
2. Run the installer:
   ```sh
   curl -fsSL https://raw.githubusercontent.com/HACKE-RC/maze/main/install.sh | sh
   ```
   (Equivalent with Go 1.21 or newer: `GOBIN="$HOME/.local/bin" GOTOOLCHAIN=auto go install github.com/HACKE-RC/maze/cmd/maze@latest`.)
3. Confirm the binary path and version:
   ```sh
   BIN="$(command -v maze || echo "$HOME/.local/bin/maze")"
   "$BIN" version
   ```
   If `"$HOME/.local/bin"` is not in `PATH`, tell the user to add it to their shell profile.

## 2. User creates the vault and adds accounts (interactive)

Check whether `~/.config/maze/vault.enc` already exists. If not (or if the user wants to add another mailbox), pause and ask the user to run `maze` in their terminal:

1. Create a vault passphrase when prompted.
2. Press `a` to connect a mailbox (Gmail/iCloud/Fastmail/Yahoo use app passwords; Outlook/Microsoft 365 uses browser device-code sign-in; Proton uses local Bridge).
3. Choose permissions right on the add form (or press `enter` / `p` on an account afterward to configure **Access**, **Always allow**, **Everyone else**, **Hidden folders**, and rate limits).
4. Press `s` (**Settings**) and enable unattended unlock so `maze serve` can start without a terminal prompt:
   - **OS keyring** on macOS / desktop Linux, or
   - **Key file** (`~/.config/maze/vault.key`, mode `0600`) on headless Linux servers.

Wait for the user to confirm they've added their account and enabled unlock before continuing.

## 3. Register the MCP server

Ask or detect which MCP client the user runs, then register stdio mode (recommended — no open ports):

- **Claude Code:**
  ```sh
  claude mcp add maze -- "$BIN" serve
  ```
- **OpenAI Codex CLI:**
  ```sh
  codex mcp add maze -- "$BIN" serve
  ```
- **Manual JSON config (Cursor, Windsurf, Claude Desktop, etc.):**
  ```json
  {
    "mcpServers": {
      "maze": {
        "command": "<absolute path to maze>",
        "args": ["serve"]
      }
    }
  }
  ```

Only use Streamable HTTP (`"$BIN" serve --http`) if the user specifically needs a persistent local HTTP endpoint (`http://127.0.0.1:8787/mcp` with a bearer token the user sees in `maze`: press `s`, then `enter` on **HTTP token**).

## 4. Install the agent skill

If `npx` (Node 22.20+) is available, install the `maze-mail` skill so agents follow safe triage and prompt-injection rules:

```sh
npx --yes skills add HACKE-RC/maze --skill maze-mail -g -y
```

## 5. Verify (read-only, no message bodies)

Verify that `maze serve` unlocks and responds to `list_accounts` over stdio without touching any message bodies:

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"setup","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_accounts","arguments":{}}}' \
  | timeout 15 "$BIN" serve 2>/tmp/maze-setup.err
```

Confirm:
- The JSON response for `"id":2` lists the user's configured account ID(s), permission modes, and `"enabled": true`.
- If stderr reports `the vault is locked`, remind the user to turn on **OS keyring** or **Key file** in `maze` → `s` (or run `maze keyfile`).
- Clean up `/tmp/maze-setup.err` after checking, and tell the user which account IDs and permission modes are active.
