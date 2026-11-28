package tui

import (
	"context"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/HACKE-RC/maze/internal/mail"
	"github.com/HACKE-RC/maze/internal/vault"
)

func (a *App) updateAccounts(msg tea.Msg) tea.Cmd {
	km, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return nil
	}
	switch {
	case key.Matches(km, keys.Quit, keys.Back):
		return tea.Quit
	case key.Matches(km, keys.Add):
		a.add = addModel{}
		a.gotoScreen(screenProvider)
		return nil
	case key.Matches(km, keys.Settings):
		a.settings = settingsModel{}
		a.gotoScreen(screenSettings)
		return nil
	case key.Matches(km, keys.Audit):
		a.audit = auditModel{}
		a.gotoScreen(screenAudit)
		return a.loadAudit()
	}
	if len(a.snap.Accounts) == 0 {
		return nil
	}

	acc := a.snap.Accounts[a.cursor]
	store := a.store
	switch {
	case key.Matches(km, keys.Up):
		a.cursor = max(0, a.cursor-1)
	case key.Matches(km, keys.Down):
		a.cursor = min(len(a.snap.Accounts)-1, a.cursor+1)

	case key.Matches(km, keys.Perms):
		a.perm = newPerm(acc)
		a.gotoScreen(screenPermissions)
		return nil

	case key.Matches(km, keys.Edit):
		a.edit = newEdit(acc)
		a.gotoScreen(screenEdit)
		return a.edit.focusCmd()

	case key.Matches(km, keys.Toggle):
		return a.run("Saving…", func() doneMsg {
			enabled, err := store.ToggleAccount(acc.ID)
			if err != nil {
				return doneMsg{err: err}
			}
			state := "is off: agents no longer see it."
			if enabled {
				state = "is on again."
			}
			return doneMsg{status: acc.Label + " " + state, apply: reloadApply}
		})

	case key.Matches(km, keys.Test):
		preset := vault.PresetByID(acc.Provider)
		return a.run("Checking sign-in for "+acc.Label+"…", func() doneMsg {
			acc, err := mail.FreshAccount(context.Background(), store, acc)
			if err != nil {
				return doneMsg{err: err}
			}
			res := mail.TestConnection(context.Background(), acc)
			if !res.OK() {
				return doneMsg{err: signInError(preset, acc, res)}
			}
			switch {
			case !acc.UsesOAuth():
				return doneMsg{status: "✓ " + acc.Label + ": IMAP and SMTP sign-in works."}
			case !acc.SendAllowed():
				return doneMsg{status: "✓ " + acc.Label + ": reading works. Sending is not allowed yet: e, then ctrl+t."}
			}
			if _, err := mail.FreshSender(context.Background(), store, acc); err != nil {
				return doneMsg{err: err}
			}
			return doneMsg{status: "✓ " + acc.Label + ": reading works, and Microsoft lets maze send."}
		})

	case key.Matches(km, keys.Delete):
		a.clearStatus()
		a.confirm = &confirmState{
			prompt: fmt.Sprintf("Remove %s? Its password is erased from the vault.", acc.Label),
			yes: func(a *App) tea.Cmd {
				return a.run("Removing…", func() doneMsg {
					if err := store.RemoveAccount(acc.ID); err != nil {
						return doneMsg{err: err}
					}
					return doneMsg{status: "Removed " + acc.Label + ".", apply: reloadApply}
				})
			},
		}
	}
	return nil
}

func (a *App) viewAccounts(width int) page {
	accs := a.snap.Accounts
	if len(accs) == 0 {
		body := headingStyle.Render("No mailboxes yet") + "\n" +
			mutedStyle.Width(width).Render("Press a to connect Gmail, iCloud, Fastmail, Yahoo, Proton Mail or any other IMAP mailbox.")
		return page{title: "accounts", body: body, hints: bindings{keys.Add, keys.Audit, keys.Settings, keys.Quit}}
	}

	nameWidth := min(28, max(14, (width-32)/2))
	addrWidth := max(12, width-nameWidth-30)
	var b strings.Builder
	for i, acc := range accs {
		dot, dotStyle := "● ", okStyle
		access, accessStyle := policyShort(acc.Policy)
		if !acc.Enabled {
			dot, dotStyle = "○ ", mutedStyle
			access, accessStyle = "off", mutedStyle
		}
		nameStyle := plainStyle
		if i == a.cursor {
			nameStyle = focusStyle
		}
		address := ""
		if acc.Email != acc.Label {
			address = acc.Email
		}
		b.WriteString(listRow(i == a.cursor, width,
			seg{dot, dotStyle},
			seg{pad(acc.Label, nameWidth), nameStyle},
			seg{" " + pad(address, addrWidth) + " ", mutedStyle},
			seg{access, accessStyle},
		) + "\n")
	}

	sel := accs[a.cursor]
	meta := []string{
		vault.PresetByID(sel.Provider).Name,
		fmt.Sprintf("agents call it %q", sel.ID),
	}
	if n := len(sel.Policy.BlockedFolders); n > 0 {
		meta = append(meta, plural(n, "hidden folder"))
	}
	if n := len(sel.Policy.AllowedFolders); n > 0 {
		meta = append(meta, plural(n, "allowed folder"))
	}
	if sel.Policy.BlockAttachments {
		meta = append(meta, "no attachments")
	}
	b.WriteString("\n" + mutedStyle.Render(fit("  "+strings.Join(meta, " · "), width)))

	return page{
		title: "accounts",
		body:  b.String(),
		focus: a.cursor,
		hints: bindings{keys.Perms, keys.Edit, keys.Add, keys.Toggle, keys.Test, keys.Delete, keys.Audit, keys.Settings, keys.Quit},
	}
}

// policyShort summarizes an account's active permission policy for the account list.
func policyShort(p vault.AccountPolicy) (string, lipgloss.Style) {
	switch p.PermissionMode {
	case vault.PermReadOnly:
		return "read only", mutedStyle
	case vault.PermReadDraft:
		return "read, draft", mutedStyle
	case vault.PermReadWrite:
		return "read, organize", warnStyle
	case vault.PermFull:
		n := len(p.AllowedRecipients)
		switch p.EffectiveUnlistedAction() {
		case vault.UnlistedAllow:
			return "send: anyone", riskStyle
		case vault.UnlistedDraft:
			if n == 0 {
				return "send: draft all", warnStyle
			}
			return fmt.Sprintf("send: %d, else draft", n), warnStyle
		default:
			if n == 0 {
				return "send: none listed", mutedStyle
			}
			return fmt.Sprintf("send: %d trusted", n), okStyle
		}
	}
	return string(p.PermissionMode), mutedStyle
}

// describeMode says what agents may do in a mode.
func describeMode(mode vault.PermissionMode) string {
	switch mode {
	case vault.PermReadOnly:
		return "read mail, nothing else"
	case vault.PermReadDraft:
		return "read mail and save drafts"
	case vault.PermReadWrite:
		return "read, draft, mark, move and trash mail"
	case vault.PermFull:
		return "read, draft, organize and send mail"
	}
	return string(mode)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
