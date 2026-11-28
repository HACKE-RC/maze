package tui

import (
	"errors"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	mazecrypto "github.com/HACKE-RC/maze/internal/crypto"
	"github.com/HACKE-RC/maze/internal/vault"
)

// unlockModel asks for the passphrase of an existing vault, or sets one for a new vault.
type unlockModel struct {
	create bool
	fields []field // passphrase, plus its repetition when creating
	focus  int
}

func newUnlock(create bool) unlockModel {
	if create {
		return unlockModel{create: true, fields: []field{
			textField("Passphrase", "", "at least 10 characters", true),
			textField("Repeat", "", "the same again", true),
		}}
	}
	return unlockModel{fields: []field{textField("Passphrase", "", "", true)}}
}

func (a *App) updateUnlock(msg tea.Msg) tea.Cmd {
	u := &a.unlock
	move := func(delta int) tea.Cmd {
		u.focus = (u.focus + delta + len(u.fields)) % len(u.fields)
		return focusField(u.fields, u.focus)
	}
	if km, ok := msg.(tea.KeyPressMsg); ok {
		switch {
		case key.Matches(km, keys.Back):
			return tea.Quit
		case key.Matches(km, keys.Enter):
			if u.focus < len(u.fields)-1 {
				return move(1)
			}
			return a.submitUnlock()
		case key.Matches(km, keys.Next):
			return move(1)
		case key.Matches(km, keys.Prev):
			return move(-1)
		}
	}
	return u.fields[u.focus].update(msg)
}

func (a *App) submitUnlock() tea.Cmd {
	u := &a.unlock
	path := a.vaultPath
	pass := []byte(u.fields[0].input.Value())

	if !u.create {
		if len(pass) == 0 {
			a.setError(errors.New("Enter the vault passphrase."))
			return nil
		}
		return a.run("Unlocking…", func() doneMsg {
			store, err := vault.Open(path, pass, vault.UnlockSourceInteractive)
			if errors.Is(err, mazecrypto.ErrDecryptionFailed) {
				err = errors.New("That passphrase does not open the vault.")
			}
			if err != nil {
				return doneMsg{err: err}
			}
			return doneMsg{apply: func(a *App) tea.Cmd { return a.unlocked(store) }}
		})
	}

	if err := mazecrypto.ValidatePassphrase(pass); err != nil {
		a.setError(err)
		return nil
	}
	if u.fields[0].input.Value() != u.fields[1].input.Value() {
		a.setError(errors.New("The two passphrases do not match."))
		return nil
	}
	return a.run("Creating the vault…", func() doneMsg {
		// With an OS keyring, maze serve can unlock by itself; Settings turns that off.
		// Create returns the store together with an error when only the keyring step failed.
		store, err := vault.Create(path, pass, vault.KeyringAvailable(path))
		if store == nil {
			return doneMsg{err: err}
		}
		status := "Vault created. Press a to connect a mailbox."
		if err != nil {
			status = err.Error()
		}
		return doneMsg{status: status, apply: func(a *App) tea.Cmd { return a.unlocked(store) }}
	})
}

func (a *App) unlocked(store *vault.Store) tea.Cmd {
	a.store = store
	a.unlock = unlockModel{} // drops the typed passphrase
	a.screen = screenAccounts
	a.reload()
	return nil
}

func (a *App) viewUnlock(width int) page {
	u := &a.unlock
	var b strings.Builder
	title := "locked"
	if u.create {
		title = "new vault"
		b.WriteString(headingStyle.Render("Choose a passphrase") + "\n")
		b.WriteString(mutedStyle.Width(width).Render("It encrypts the file that holds your mail passwords (Argon2id, AES-256-GCM). Nobody can recover it if you forget it.") + "\n\n")
	} else {
		b.WriteString(headingStyle.Render("Enter your passphrase") + "\n\n")
	}
	focus := 0
	for i := range u.fields {
		if i == u.focus {
			focus = lines(&b)
		}
		b.WriteString(u.fields[i].render(i == u.focus) + "\n")
	}
	b.WriteString("\n" + mutedStyle.Render(a.vaultPath))
	return page{title: title, body: b.String(), focus: focus, hints: bindings{keys.Enter}}
}
