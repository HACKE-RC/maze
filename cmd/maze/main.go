// Command maze keeps mail accounts in an encrypted local vault and serves them to MCP agents.
//
//	maze                 manage accounts (TUI)
//	maze serve           MCP server on stdin/stdout
//	maze serve --http    MCP server on loopback HTTP with a bearer token
//	maze keyfile         store the passphrase for unattended serve
//	maze audit           show and verify the audit log
//	maze info            the server that is running now
//	maze update          install the newest release
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"

	mazecrypto "github.com/HACKE-RC/maze/internal/crypto"
	"github.com/HACKE-RC/maze/internal/mcpserver"
	"github.com/HACKE-RC/maze/internal/security"
	"github.com/HACKE-RC/maze/internal/tui"
	"github.com/HACKE-RC/maze/internal/vault"
	"github.com/HACKE-RC/maze/internal/version"
)

const usage = `maze: your mail accounts, encrypted on this machine, served to MCP agents.

Usage:
  maze                            add and edit accounts, settings (TUI)
  maze serve                      MCP server on stdin/stdout: an agent starts it
  maze serve --http [--listen A]  MCP server on http://127.0.0.1:8787/mcp: you start it
  maze keyfile [--remove]         let maze serve unlock by itself (see Unlocking)
  maze audit [-n 20]              recent agent activity, and a check of the audit log
  maze info                       the server running now: address, pid, version
  maze update [--check]           install the newest release (builds it with Go)
  maze version

Every command takes --vault PATH (default $MAZE_VAULT_PATH or ~/.config/maze/vault.enc).

Unlocking:
  The vault is encrypted with your passphrase. maze serve, when an agent starts it, cannot
  ask for it, so it looks in this order for:
    1. a key file: --key-file PATH, else $MAZE_KEY_FILE, else vault.key next to the vault.
       maze keyfile writes vault.key (mode 0600) after checking the passphrase.
    2. $MAZE_PASSPHRASE
    3. the OS keyring, when turned on in maze settings (needs a desktop keyring)
  maze serve --http in a terminal asks for the passphrase when none of these is there.
  A key file keeps the vault only as safe as your account's files.

Microsoft:
  Outlook.com and Microsoft 365 mailboxes sign in with a code you type into a Microsoft page.
  Sending from them takes a second approval: edit the account in maze and press ctrl+t.
  $MAZE_MS_CLIENT_ID and $MAZE_MS_TENANT replace the app registration and tenant maze uses.
`

func main() {
	// Secrets live in this process's memory: keep them out of core dumps.
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})

	cmd, args := "tui", os.Args[1:]
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}

	var err error
	switch cmd {
	case "tui":
		err = runTUI(args)
	case "serve":
		err = runServe(args)
	case "keyfile":
		err = runKeyfile(args)
	case "audit":
		err = runAudit(args)
	case "info":
		err = runInfo(args)
	case "update":
		err = runUpdate(args)
	case "version":
		fmt.Println(mcpserver.Name, version.Current)
	case "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "maze: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "maze:", err)
		os.Exit(1)
	}
}

type commonFlags struct {
	vault   string
	keyFile string
}

func newFlagSet(name string, c *commonFlags) *flag.FlagSet {
	flags := flag.NewFlagSet("maze "+name, flag.ContinueOnError)
	flags.StringVar(&c.vault, "vault", "", "vault file")
	flags.StringVar(&c.keyFile, "key-file", "", "file holding the passphrase (mode 0600)")
	flags.Usage = func() { fmt.Fprint(flags.Output(), usage) }
	return flags
}

func (c *commonFlags) vaultPath() (string, error) {
	if c.vault != "" {
		return c.vault, nil
	}
	return vault.DefaultVaultPath()
}

func runTUI(args []string) error {
	var c commonFlags
	if err := newFlagSet("tui", &c).Parse(args); err != nil {
		return err
	}
	path, err := c.vaultPath()
	if err != nil {
		return err
	}

	// Unlock without a prompt when a key source is available; otherwise the TUI asks.
	var store *vault.Store
	if vault.Exists(path) {
		if pass, source, err := vault.ResolveHeadlessPassphrase(path, c.keyFile); err == nil {
			store, _ = vault.Open(path, pass, source)
			mazecrypto.ZeroBytes(pass)
		}
	}
	store, err = tui.Run(path, store)
	if store != nil {
		store.Close()
	}
	return err
}

func runServe(args []string) error {
	var c commonFlags
	flags := newFlagSet("serve", &c)
	useHTTP := flags.Bool("http", false, "serve Streamable HTTP on loopback instead of stdio")
	listen := flags.String("listen", "", "loopback address for --http (default from the vault, 127.0.0.1:8787)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *listen != "" && !*useHTTP {
		return errors.New("--listen needs --http")
	}
	path, err := c.vaultPath()
	if err != nil {
		return err
	}
	if !vault.Exists(path) {
		return fmt.Errorf("no vault at %s: run maze first to create it and add accounts", path)
	}

	stdinTTY := term.IsTerminal(int(os.Stdin.Fd()))
	pass, source, err := vault.ResolveHeadlessPassphrase(path, c.keyFile)
	if err != nil {
		if !errors.Is(err, vault.ErrLocked) {
			return err
		}
		// stdio cannot prompt: stdin and stdout carry the protocol.
		if !*useHTTP || !stdinTTY {
			return lockedError(path)
		}
		fmt.Fprint(os.Stderr, "Vault passphrase: ")
		pass, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		source = vault.UnlockSourceInteractive
	}
	store, err := vault.Open(path, pass, source)
	mazecrypto.ZeroBytes(pass)
	if errors.Is(err, mazecrypto.ErrDecryptionFailed) {
		return fmt.Errorf("the passphrase from the %s does not open %s", describeSource(source, path, c.keyFile), path)
	}
	if err != nil {
		return err
	}
	defer store.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Everything goes to stderr: stdout belongs to the stdio transport.
	out := os.Stderr
	logger := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{ReplaceAttr: clockTime}))
	snap := store.Snapshot()
	auditPath := vault.DefaultAuditPath(path)
	audit := security.NewAuditLogger(auditPath, snap.Security.AuditLogEnabled)
	transport := "stdio"
	if *useHTTP {
		transport = "http"
	}
	svc := mcpserver.New(store, audit, transport, logger)

	fmt.Fprintf(out, "maze %s, MCP mail server\n", version.Current)
	fmt.Fprintf(out, "  vault     %s, unlocked with the %s\n", path, describeSource(source, path, c.keyFile))
	printAccounts(out, snap.Accounts)
	if snap.Security.AuditLogEnabled {
		fmt.Fprintf(out, "  audit     %s\n", auditPath)
	} else {
		fmt.Fprintln(out, "  audit     off")
	}

	if *useHTTP {
		ln, err := svc.ListenHTTP(*listen)
		if err != nil {
			return err
		}
		url := "http://" + ln.Addr().String() + mcpserver.EndpointPath
		token := snap.HTTP.BearerToken
		if !term.IsTerminal(int(out.Fd())) {
			token = "TOKEN" // kept out of log files; maze settings shows it
		}
		fmt.Fprintf(out, "  url       %s\n", url)
		fmt.Fprintf(out, "  header    Authorization: Bearer %s\n", token)
		fmt.Fprintf(out, "  e.g.      claude mcp add --transport http maze %s --header \"Authorization: Bearer %s\"\n", url, token)
		fmt.Fprintln(out, "Listening. Agent calls are logged below; ctrl+c stops.")
		defer recordServer(path, thisServer("http", ln.Addr().String(), describeSource(source, path, c.keyFile)), logger)()
		return svc.RunHTTP(ctx, ln)
	}

	exe, err := os.Executable()
	if err != nil {
		exe = "maze"
	}
	fmt.Fprintf(out, "  stdio     agents start %s serve and talk MCP on its stdin and stdout\n", exe)
	fmt.Fprintf(out, "  claude    claude mcp add maze -- %s serve\n", exe)
	fmt.Fprintf(out, "  codex     codex mcp add maze -- %s serve\n", exe)
	if stdinTTY {
		fmt.Fprintln(out, "Started by hand, this only waits for an agent on stdin; ctrl+c stops. To run a server yourself, use maze serve --http.")
	} else {
		fmt.Fprintln(out, "Ready. Agent calls are logged below.")
	}
	defer recordServer(path, thisServer("stdio", "", describeSource(source, path, c.keyFile)), logger)()
	err = svc.RunStdio(ctx)
	if ctx.Err() != nil {
		return nil // interrupted
	}
	return err
}

// lockedError explains how to let maze serve unlock without a prompt.
func lockedError(vaultPath string) error {
	return fmt.Errorf(`the vault is locked, and maze serve cannot ask for the passphrase here.
Give it the passphrase in one of these ways:
  maze keyfile           saves it to %s (mode 0600), where serve finds it
  MAZE_PASSPHRASE=...    set in the environment that starts maze serve
  OS keyring             turn it on in maze settings (needs a desktop keyring)
Or run maze serve --http in a terminal and type it`, vault.DefaultKeyFilePath(vaultPath))
}

func describeSource(source vault.UnlockSource, vaultPath, keyFile string) string {
	switch source {
	case vault.UnlockSourceKeyFile:
		return "key file " + vault.KeyFileFor(vaultPath, keyFile)
	case vault.UnlockSourceEnv:
		return "MAZE_PASSPHRASE variable"
	case vault.UnlockSourceKeyring:
		return "OS keyring"
	}
	return "passphrase typed here"
}

func printAccounts(w io.Writer, accounts []vault.Account) {
	if len(accounts) == 0 {
		fmt.Fprintln(w, "  accounts  none yet: add them with maze")
		return
	}
	label := "accounts"
	for _, acc := range accounts {
		state := string(acc.Policy.PermissionMode)
		if !acc.Enabled {
			state = "off"
		} else if acc.Policy.PermissionMode == vault.PermFull {
			state = fmt.Sprintf("full (always-allow=%d, unlisted=%s)", len(acc.Policy.AllowedRecipients), acc.Policy.EffectiveUnlistedAction())
		}
		fmt.Fprintf(w, "  %-9s %-24s %-32s %s\n", label, acc.ID, acc.Email, state)
		label = ""
	}
}

// clockTime shortens log timestamps to the time of day.
func clockTime(groups []string, a slog.Attr) slog.Attr {
	if a.Key == slog.TimeKey && len(groups) == 0 {
		return slog.String(slog.TimeKey, a.Value.Time().Format("15:04:05"))
	}
	return a
}

func runKeyfile(args []string) error {
	var c commonFlags
	flags := newFlagSet("keyfile", &c)
	remove := flags.Bool("remove", false, "delete the key file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	path, err := c.vaultPath()
	if err != nil {
		return err
	}
	keyFile := vault.DefaultKeyFilePath(path)

	if *remove {
		err := os.Remove(keyFile)
		if errors.Is(err, fs.ErrNotExist) {
			fmt.Println("There is no key file at", keyFile)
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Printf("Removed %s. maze serve now needs MAZE_PASSPHRASE or the OS keyring to unlock.\n", keyFile)
		return nil
	}

	if !vault.Exists(path) {
		return fmt.Errorf("no vault at %s: run maze first to create it", path)
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("maze keyfile asks for the passphrase: run it in a terminal")
	}
	fmt.Fprint(os.Stderr, "Vault passphrase: ")
	pass, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return err
	}
	defer mazecrypto.ZeroBytes(pass)

	store, err := vault.Open(path, pass, vault.UnlockSourceInteractive)
	if errors.Is(err, mazecrypto.ErrDecryptionFailed) {
		return errors.New("that passphrase does not open the vault")
	}
	if err != nil {
		return err
	}
	store.Close()
	if err := vault.WriteKeyFile(keyFile, pass); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (mode 0600). maze serve now unlocks by itself.\n", keyFile)
	fmt.Println("Anyone who can read that file as you can open the vault. maze keyfile --remove deletes it.")
	return nil
}

func runAudit(args []string) error {
	var c commonFlags
	flags := newFlagSet("audit", &c)
	limit := flags.Int("n", 20, "number of recent entries to show")
	if err := flags.Parse(args); err != nil {
		return err
	}
	path, err := c.vaultPath()
	if err != nil {
		return err
	}
	auditPath := vault.DefaultAuditPath(path)

	entries, err := security.ReadRecentAuditEntries(auditPath, *limit)
	if err != nil {
		return err
	}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		verdict := "allow"
		if !e.Allowed {
			verdict = "DENY "
		}
		fmt.Printf("%s  %s  %-5s  %-16s  %-16s  %s", e.Timestamp.Local().Format("2006-01-02 15:04:05"),
			verdict, e.Transport, e.Tool, e.AccountID, e.TargetSummary)
		if e.DenyReason != "" {
			fmt.Printf("  (%s)", e.DenyReason)
		}
		fmt.Println()
	}

	n, intact, err := security.VerifyAuditLog(auditPath)
	if err != nil || !intact {
		return fmt.Errorf("audit log %s is damaged after %d valid entries: %v", auditPath, n, err)
	}
	fmt.Printf("%d entries in %s, hash chain intact\n", n, auditPath)
	return nil
}
