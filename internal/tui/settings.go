package tui

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	mazecrypto "github.com/HACKE-RC/maze/internal/crypto"
	"github.com/HACKE-RC/maze/internal/vault"
)

type settingID int

const (
	setKeyFile settingID = iota
	setKeyring
	setAudit
	setCopyStdio
	setRevealToken
	setRotateToken
	setPassphrase
)

// settingsModel is the settings screen. pass is non-nil while the passphrase is being changed:
// current, new, repeat.
type settingsModel struct {
	cursor    int
	reveal    bool
	pass      []field
	passFocus int
}

// rows lists the settings shown on this machine; OS keyring is omitted when none is running
// and it is not already enabled.
func (s *settingsModel) rows(a *App) []settingID {
	out := []settingID{setKeyFile}
	if a.keyringOK || a.snap.Security.KeyringEnabled {
		out = append(out, setKeyring)
	}
	return append(out, setAudit, setCopyStdio, setRevealToken, setRotateToken, setPassphrase)
}

func (a *App) updateSettings(msg tea.Msg) tea.Cmd {
	s := &a.settings
	if s.pass != nil {
		return a.updatePassphrase(msg)
	}
	km, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return nil
	}
	rows := s.rows(a)
	s.cursor = max(0, min(s.cursor, len(rows)-1))
	switch {
	case key.Matches(km, keys.Back):
		a.settings = settingsModel{}
		a.gotoScreen(screenAccounts)
	case key.Matches(km, keys.Up):
		s.cursor = max(0, s.cursor-1)
	case key.Matches(km, keys.Down):
		s.cursor = min(len(rows)-1, s.cursor+1)
	case key.Matches(km, keys.Enter, keys.Toggle):
		return a.applySetting(rows[s.cursor])
	}
	return nil
}

func (a *App) applySetting(which settingID) tea.Cmd {
	store := a.store
	switch which {
	case setKeyFile:
		keyFile := vault.DefaultKeyFilePath(a.vaultPath)
		enable := !fileExists(keyFile)
		return a.run("Updating key file…", func() doneMsg {
			if err := store.SetKeyFileEnabled(enable); err != nil {
				return doneMsg{err: err}
			}
			if enable {
				return doneMsg{status: fmt.Sprintf("Wrote %s (mode 0600). maze serve now unlocks by itself.", keyFile)}
			}
			return doneMsg{status: "Removed " + keyFile + "."}
		})

	case setKeyring:
		enable := !a.snap.Security.KeyringEnabled
		return a.run("Updating the OS keyring…", func() doneMsg {
			if err := store.SetKeyringEnabled(enable); err != nil {
				return doneMsg{err: fmt.Errorf("OS keyring: %w", err)}
			}
			status := "Passphrase removed from the OS keyring."
			if enable {
				status = "Passphrase stored in the OS keyring: maze serve unlocks by itself."
			}
			return doneMsg{status: status, apply: reloadApply}
		})

	case setAudit:
		cfg := a.snap.Security
		cfg.AuditLogEnabled = !cfg.AuditLogEnabled
		return a.run("Saving…", func() doneMsg {
			if err := store.SetSecurityConfig(cfg); err != nil {
				return doneMsg{err: err}
			}
			return doneMsg{apply: reloadApply}
		})

	case setCopyStdio:
		cmd := stdioCommand("claude")
		a.status, a.statusErr = "Copied: "+cmd+" (if nothing arrives, select the line below instead).", false
		return tea.SetClipboard(cmd)

	case setRevealToken:
		a.settings.reveal = !a.settings.reveal

	case setRotateToken:
		a.clearStatus()
		a.confirm = &confirmState{
			prompt: "Issue a new HTTP token? Agents using the current one are locked out.",
			yes: func(a *App) tea.Cmd {
				return a.run("Issuing a new token…", func() doneMsg {
					if _, err := store.RotateHTTPToken(); err != nil {
						return doneMsg{err: err}
					}
					return doneMsg{status: "New HTTP token issued.", apply: func(a *App) tea.Cmd {
						a.settings.reveal = true
						a.reload()
						return nil
					}}
				})
			},
		}

	case setPassphrase:
		a.clearStatus()
		a.settings.pass = []field{
			textField("Current", "", "", true),
			textField("New", "", "at least 10 characters", true),
			textField("Repeat new", "", "the same again", true),
		}
		a.settings.passFocus = 0
		return focusField(a.settings.pass, 0)
	}
	return nil
}

func (a *App) updatePassphrase(msg tea.Msg) tea.Cmd {
	s := &a.settings
	move := func(delta int) tea.Cmd {
		s.passFocus = (s.passFocus + delta + len(s.pass)) % len(s.pass)
		return focusField(s.pass, s.passFocus)
	}
	if km, ok := msg.(tea.KeyPressMsg); ok {
		switch {
		case key.Matches(km, keys.Back):
			s.pass = nil
			a.clearStatus()
			return nil
		case key.Matches(km, keys.Next):
			return move(1)
		case key.Matches(km, keys.Prev):
			return move(-1)
		case key.Matches(km, keys.Enter):
			if s.passFocus < len(s.pass)-1 {
				return move(1)
			}
			return a.submitPassphrase()
		}
	}
	return s.pass[s.passFocus].update(msg)
}

func (a *App) submitPassphrase() tea.Cmd {
	s := &a.settings
	current, next := []byte(s.pass[0].input.Value()), []byte(s.pass[1].input.Value())
	if err := mazecrypto.ValidatePassphrase(next); err != nil {
		a.setError(err)
		return nil
	}
	if s.pass[1].input.Value() != s.pass[2].input.Value() {
		a.setError(errors.New("The two new passphrases do not match."))
		return nil
	}
	store := a.store
	return a.run("Re-encrypting the vault…", func() doneMsg {
		if err := store.ChangePassphrase(current, next); err != nil {
			if errors.Is(err, mazecrypto.ErrDecryptionFailed) {
				err = errors.New("The current passphrase is wrong.")
			}
			return doneMsg{err: err}
		}
		return doneMsg{status: "Passphrase changed.", apply: func(a *App) tea.Cmd {
			a.settings.pass = nil
			return nil
		}}
	})
}

func (a *App) viewSettings(width int) page {
	s := &a.settings
	sec := a.snap.Security

	if s.pass != nil {
		var b strings.Builder
		b.WriteString(headingStyle.Render("Change the passphrase") + "\n\n")
		for i := range s.pass {
			b.WriteString(s.pass[i].render(i == s.passFocus) + "\n")
		}
		b.WriteString("\n" + mutedStyle.Width(width).Render("The vault is re-encrypted under the new passphrase. Any key file or keyring entry is updated too."))
		return page{title: "settings", body: b.String(), focus: 2 + s.passFocus, hints: bindings{keys.Next, keys.Enter, keys.Back}}
	}

	keyFile := vault.DefaultKeyFilePath(a.vaultPath)
	hasKeyFile := fileExists(keyFile)

	token, reveal := strings.Repeat("•", 16), "hidden"
	if s.reveal {
		token, reveal = a.snap.HTTP.BearerToken, "shown"
	}
	onOff := func(on bool) (string, lipgloss.Style) {
		if on {
			return "on", okStyle
		}
		return "off", mutedStyle
	}

	rows := s.rows(a)
	s.cursor = max(0, min(s.cursor, len(rows)-1))
	var b strings.Builder
	for i, id := range rows {
		var label, val, desc string
		valStyle := mutedStyle
		switch id {
		case setKeyFile:
			label, desc = "Key file", "lets maze serve unlock by itself (vault.key, 0600)"
			val, valStyle = onOff(hasKeyFile)
		case setKeyring:
			label, desc = "OS keyring", "stores the passphrase in your desktop keyring"
			val, valStyle = onOff(sec.KeyringEnabled)
		case setAudit:
			label, desc = "Audit log", "records every agent call"
			val, valStyle = onOff(sec.AuditLogEnabled)
		case setCopyStdio:
			label, desc = "Copy agent command", "copies the stdio command for Claude / MCP clients"
		case setRevealToken:
			label, val, desc = "HTTP token", reveal, "for agents that connect over HTTP"
		case setRotateToken:
			label, desc = "New HTTP token", "the current one stops working"
		case setPassphrase:
			label, desc = "Change passphrase", "re-encrypts the vault"
		}
		labelSt := plainStyle
		if i == s.cursor {
			labelSt = focusStyle
		}
		b.WriteString(listRow(i == s.cursor, width,
			seg{pad(label, 20), labelSt},
			seg{pad(val, 8), valStyle},
			seg{desc, mutedStyle},
		) + "\n")
	}

	unlock := "off (turn on Key file above for unattended serve)"
	switch {
	case hasKeyFile:
		unlock = "key file " + keyFile
	case sec.KeyringEnabled:
		unlock = "OS keyring"
	}
	kv := func(k, v string) string { return "  " + labelStyle.Render(pad(k, 10)) + fit(v, width-12) + "\n" }

	b.WriteString("\n" + headingStyle.Render("Connect an agent") + "\n")
	b.WriteString(kv("claude", stdioCommand("claude")))
	b.WriteString(kv("codex", stdioCommand("codex")))
	b.WriteString(kv("HTTP", "maze serve --http  →  http://"+a.snap.HTTP.DefaultListen+"/mcp"))
	b.WriteString(kv("", "header Authorization: Bearer "+token))
	b.WriteString(kv("unlock", unlock))
	b.WriteString("\n" + headingStyle.Render("Files") + "\n")
	b.WriteString(kv("vault", a.vaultPath))
	b.WriteString(kv("audit", vault.DefaultAuditPath(a.vaultPath)))

	return page{title: "settings", body: b.String(), focus: s.cursor, hints: bindings{keys.Up, keys.Select, keys.Back}}
}

func stdioCommand(client string) string {
	exe, err := os.Executable()
	if err != nil {
		exe = "maze"
	}
	return client + " mcp add maze -- " + exe + " serve"
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
