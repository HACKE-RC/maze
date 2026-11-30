package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	"github.com/HACKE-RC/maze/internal/mail"
	"github.com/HACKE-RC/maze/internal/vault"
)

// Fields of the account edit form (name, credentials, and servers). Agent permissions live on
// the dedicated Permissions screen (p / enter).
const (
	eName = iota
	eEmail
	ePassword
	eLogin
	eSMTPUser
	eSMTPPassword
	eServers // first of six, see serverFields
)

const editFields = eServers + 6

// editModel edits an existing account's identity, credentials, and servers.
type editModel struct {
	preset        vault.ProviderPreset
	base          vault.Account // values the form does not edit: ID, folders, policy
	fields        [editFields]field
	focus         int  // index into visible()
	clearSMTPPass bool // user cleared the stored separate SMTP password
}

func smtpPasswordPlaceholder(hasStored, cleared bool) string {
	switch {
	case cleared:
		return "cleared (will use incoming password)"
	case hasStored:
		return "unchanged (separate)"
	default:
		return "same as incoming password"
	}
}

func newEdit(acc vault.Account) editModel {
	preset := vault.PresetByID(acc.Provider)
	e := editModel{preset: preset, base: acc}
	e.fields[eName] = textField("Name", acc.Label, "e.g. Work", false)
	e.fields[eEmail] = textField("Email address", acc.Email, "you@example.com", false)
	e.fields[ePassword] = textField(preset.PasswordLabel(), "", "unchanged", true)
	e.fields[eLogin] = textField("Login name", acc.Username, "same as the email address", false)
	e.fields[eSMTPUser] = textField("SMTP username", acc.SMTPUsername, "same as incoming login", false)
	e.fields[eSMTPPassword] = textField("SMTP password", "", smtpPasswordPlaceholder(acc.SMTPPassword != "", false), true)
	servers := serverFields(acc.IMAP, acc.SMTP)
	copy(e.fields[eServers:], servers[:])
	return e
}

// hasCustomSMTPPassword reports whether the edited account currently has a stored or typed
// separate SMTP password that can be cleared back to the incoming password fallback.
func (e *editModel) hasCustomSMTPPassword() bool {
	return (e.base.SMTPPassword != "" && !e.clearSMTPPass) || e.fields[eSMTPPassword].input.Value() != ""
}

// visible lists the fields on screen: outgoing SMTP server and credentials are editable on all
// password accounts (including fixed-IMAP presets like Gmail), IMAP servers only for AskServers
// presets, and only the name for Microsoft OAuth accounts.
func (e *editModel) visible() []int {
	if e.base.UsesOAuth() {
		return []int{eName}
	}
	v := []int{eName, eEmail, ePassword, eLogin}
	if e.preset.AskServers {
		v = append(v, eServers, eServers+1, eServers+2)
	}
	v = append(v, eServers+3, eServers+4, eServers+5, eSMTPUser, eSMTPPassword)
	return v
}

func (e *editModel) focusCmd() tea.Cmd {
	vis := e.visible()
	e.focus = max(0, min(e.focus, len(vis)-1))
	return focusField(e.fields[:], vis[e.focus])
}

func cleanSMTPPassword(p vault.ProviderPreset, acc vault.Account, typed string) string {
	if p.GroupedPassword && acc.SMTP.Host == p.SMTP.Host {
		return cleanPassword(p, typed)
	}
	return strings.TrimSpace(typed)
}

// account builds the validated account from the form.
func (e *editModel) account() (vault.Account, error) {
	acc := e.base
	acc.Email = e.fields[eEmail].text()
	if acc.Email == "" {
		return acc, errors.New("Enter the email address.")
	}
	acc.Label = cmp.Or(e.fields[eName].text(), acc.Email)
	if password := cleanPassword(e.preset, e.fields[ePassword].input.Value()); password != "" {
		acc.Password = password
	}
	if !e.base.UsesOAuth() {
		acc.Username = e.fields[eLogin].text() // empty falls back to Email in Validate
		var err error
		if e.preset.AskServers {
			if acc.IMAP, err = readEndpoint(e.fields[eServers : eServers+3]); err != nil {
				return acc, err
			}
		}
		if acc.SMTP, err = readEndpoint(e.fields[eServers+3 : eServers+6]); err != nil {
			return acc, err
		}
		acc.SMTPUsername = e.fields[eSMTPUser].text() // empty means "same as incoming login"
		if smtpPass := cleanSMTPPassword(e.preset, acc, e.fields[eSMTPPassword].input.Value()); smtpPass != "" {
			acc.SMTPPassword = smtpPass
		} else if e.clearSMTPPass {
			acc.SMTPPassword = ""
		}
	}
	return acc, acc.Validate()
}

func (e *editModel) clearSMTPPassword() {
	e.fields[eSMTPPassword].input.SetValue("")
	if e.base.SMTPPassword != "" {
		e.clearSMTPPass = true
	}
	e.fields[eSMTPPassword].input.Placeholder = smtpPasswordPlaceholder(e.base.SMTPPassword != "", e.clearSMTPPass)
}

func (a *App) updateEdit(msg tea.Msg) tea.Cmd {
	e := &a.edit
	move := func(delta int) tea.Cmd {
		n := len(e.visible())
		e.focus = (e.focus + delta + n) % n
		return e.focusCmd()
	}
	if km, ok := msg.(tea.KeyPressMsg); ok {
		switch {
		case key.Matches(km, keys.Back):
			a.edit = editModel{} // drops typed passwords
			a.gotoScreen(screenAccounts)
			return nil
		case key.Matches(km, keys.SaveEnter):
			return a.saveEdit()
		case key.Matches(km, keys.Copy):
			return a.copyLink(e.preset)
		case e.base.UsesOAuth() && key.Matches(km, keys.Reauth):
			return a.reauth()
		case e.base.UsesOAuth() && key.Matches(km, keys.AllowSend):
			return a.allowSending(e.base)
		case !e.base.UsesOAuth() && key.Matches(km, keys.TestEdit):
			return a.testEdit()
		case !e.base.UsesOAuth() && e.hasCustomSMTPPassword() && key.Matches(km, keys.ClearSMTP):
			e.clearSMTPPassword()
			a.status, a.statusErr = "SMTP password cleared (save to fall back to incoming password).", false
			return nil
		case key.Matches(km, keys.Next):
			return move(1)
		case key.Matches(km, keys.Prev):
			return move(-1)
		}
	}
	vis := e.visible()
	idx := vis[e.focus]
	cmd := e.fields[idx].update(msg)
	if idx == eSMTPPassword && e.clearSMTPPass && e.fields[eSMTPPassword].input.Value() != "" {
		e.clearSMTPPass = false
		e.fields[eSMTPPassword].input.Placeholder = smtpPasswordPlaceholder(e.base.SMTPPassword != "", false)
	}
	return cmd
}

// testEdit verifies the form's current credentials (including unsaved SMTP credentials) without saving.
func (a *App) testEdit() tea.Cmd {
	acc, err := a.edit.account()
	if err != nil {
		a.setError(err)
		return nil
	}
	preset := a.edit.preset
	return a.run("Testing "+acc.Email+"…", func() doneMsg {
		res := mail.TestConnection(context.Background(), acc)
		if !res.OK() {
			return doneMsg{err: signInError(preset, acc, res)}
		}
		status := "✓ IMAP and SMTP sign-in works (not saved yet)."
		if acc.HasCustomSMTPCredentials() {
			status = "✓ IMAP and separate SMTP sign-in works (not saved yet)."
		}
		return doneMsg{status: status}
	})
}

// saveEdit stores the changes. A changed address, password, login, SMTP credential, or server is
// signed in with first, and nothing is saved when that fails.
func (a *App) saveEdit() tea.Cmd {
	acc, err := a.edit.account()
	if err != nil {
		a.setError(err)
		return nil
	}
	base := a.edit.base
	signIn := acc.Email != base.Email || acc.Password != base.Password || acc.Username != base.Username ||
		acc.SMTPUsername != base.SMTPUsername || acc.SMTPPassword != base.SMTPPassword ||
		acc.IMAP != base.IMAP || acc.SMTP != base.SMTP
	preset, store := a.edit.preset, a.store
	label := "Saving…"
	if signIn {
		label = "Signing in as " + acc.Email + "…"
	}
	return a.run(label, func() doneMsg {
		if signIn {
			if res := mail.TestConnection(context.Background(), acc); !res.OK() {
				return doneMsg{err: fmt.Errorf("Not saved. %w", signInError(preset, acc, res))}
			}
		}
		if err := store.UpdateAccount(acc); err != nil {
			return doneMsg{err: err}
		}
		return doneMsg{
			status: fmt.Sprintf("Saved %s.", acc.Label),
			apply: func(a *App) tea.Cmd {
				a.edit = editModel{}
				a.screen = screenAccounts
				a.reload()
				return nil
			},
		}
	})
}

// reauth signs in to Microsoft again for the mailbox being edited and replaces its stored
// sign-in, for when Microsoft has stopped accepting the old one.
func (a *App) reauth() tea.Cmd {
	base, preset, store := a.edit.base, a.edit.preset, a.store
	app := vault.OAuthCredentials{ClientID: base.OAuth.ClientID, Tenant: base.OAuth.Tenant}
	return a.signInMicrosoft(base.Email, app, mail.MailboxAccess, func(a *App, cred vault.OAuthCredentials) tea.Cmd {
		acc := base
		acc.OAuth = cred
		return a.run("Signing in as "+acc.Email+"…", func() doneMsg {
			if res := mail.TestConnection(context.Background(), acc); !res.OK() {
				return doneMsg{err: fmt.Errorf("Not saved. %w", signInError(preset, acc, res))}
			}
			if err := store.UpdateAccountTokens(acc.ID, cred); err != nil {
				return doneMsg{err: err}
			}
			return doneMsg{
				status: "Signed in to Microsoft again as " + acc.Email + ".",
				apply: func(a *App) tea.Cmd {
					a.reload()
					a.edit.base.OAuth = cred
					return nil
				},
			}
		})
	})
}

// allowSending asks Microsoft to let maze send from a mailbox. That is a sign-in of its own,
// to the same Microsoft account as the mailbox.
func (a *App) allowSending(acc vault.Account) tea.Cmd {
	store := a.store
	app := vault.OAuthCredentials{ClientID: acc.OAuth.ClientID, Tenant: acc.OAuth.Tenant}
	return a.signInMicrosoft(acc.Email, app, mail.SendAccess, func(a *App, cred vault.OAuthCredentials) tea.Cmd {
		// Mail goes out from whoever signed in here: it has to be the owner of the mailbox.
		if owner := acc.OAuth.SignedInAs; owner != "" && cred.SignedInAs != "" && !strings.EqualFold(owner, cred.SignedInAs) {
			a.setError(fmt.Errorf("You signed in as %s, but this mailbox belongs to %s. Sending was not set up: press e, then ctrl+t, and sign in as %s.", cred.SignedInAs, owner, owner))
			return nil
		}
		return a.run("Saving…", func() doneMsg {
			if err := store.UpdateSendTokens(acc.ID, cred); err != nil {
				return doneMsg{err: err}
			}
			status := "Microsoft now lets maze send from " + acc.Email + "."
			if acc.Policy.PermissionMode != vault.PermFull {
				status += " Agents can send once its access is set to full under permissions."
			}
			return doneMsg{
				status: status,
				apply: func(a *App) tea.Cmd {
					a.reload()
					if a.edit.base.ID == acc.ID {
						a.edit.base.Send = cred
					}
					return nil
				},
			}
		})
	})
}

func (a *App) viewEdit(width int) page {
	e := &a.edit
	vis := e.visible()
	var b strings.Builder
	b.WriteString(headingStyle.Render(e.base.Label) + "\n\n")
	focus := 0
	for i, idx := range vis {
		if i == e.focus {
			focus = lines(&b)
		}
		b.WriteString(fit(e.fields[idx].render(i == e.focus), width) + "\n")
	}
	hints := bindings{keys.Next, keys.TestEdit, keys.SaveEnter}
	if e.fields[vis[e.focus]].options != nil {
		hints = bindings{keys.Left, keys.Next, keys.TestEdit, keys.SaveEnter}
	}
	if !e.base.UsesOAuth() && e.hasCustomSMTPPassword() {
		hints = append(hints, keys.ClearSMTP)
	}
	switch {
	case e.base.UsesOAuth():
		sending := "Sending: not allowed yet. ctrl+t asks Microsoft to let maze send from this mailbox."
		if e.base.SendAllowed() {
			sending = "Sending: allowed by Microsoft. Whether agents may send is set under permissions."
		}
		b.WriteString("\n" + mutedStyle.Width(width).Render("Reading: signed in through Microsoft as "+e.base.Username+". ctrl+r signs in again if Microsoft stops accepting it.") + "\n")
		b.WriteString(mutedStyle.Width(width).Render(sending))
		hints = bindings{keys.SaveEnter, keys.Reauth, keys.AllowSend}
	case e.preset.PasswordURL != "":
		b.WriteString("\n" + mutedStyle.Render("New "+e.preset.PasswordName+": ") + link(e.preset))
		hints = append(hints, keys.Copy)
	}
	return page{title: "edit", body: b.String(), focus: focus, hints: append(hints, keys.Back)}
}
