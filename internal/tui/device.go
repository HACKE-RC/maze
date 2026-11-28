package tui

import (
	"context"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	"github.com/HACKE-RC/maze/internal/mail"
	"github.com/HACKE-RC/maze/internal/vault"
)

// deviceModel is a Microsoft sign-in under way: the user types a code into a Microsoft page
// while maze waits for the outcome.
type deviceModel struct {
	auth   *mail.DeviceAuth
	access mail.Access
	email  string
	back   screen // where to return to
	cancel context.CancelFunc
	done   func(a *App, cred vault.OAuthCredentials) tea.Cmd
}

// deviceDoneMsg ends the wait of a deviceModel.
type deviceDoneMsg struct {
	device *deviceModel
	cred   vault.OAuthCredentials
	err    error
}

// signInMicrosoft asks Microsoft for a code that gives app the access, shows it and waits for
// the user to use it in a browser. It then returns to the current screen and passes the tokens
// to done.
func (a *App) signInMicrosoft(email string, app vault.OAuthCredentials, access mail.Access, done func(a *App, cred vault.OAuthCredentials) tea.Cmd) tea.Cmd {
	back := a.screen
	return a.run("Asking Microsoft for a sign-in code…", func() doneMsg {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		auth, err := mail.StartDeviceAuth(ctx, app, access)
		if err != nil {
			return doneMsg{err: err}
		}
		return doneMsg{apply: func(a *App) tea.Cmd {
			ctx, cancel := context.WithCancel(context.Background())
			d := &deviceModel{auth: auth, access: access, email: email, back: back, cancel: cancel, done: done}
			a.device = d
			a.screen = screenDevice
			return func() tea.Msg {
				cred, err := auth.Wait(ctx, app)
				return deviceDoneMsg{device: d, cred: cred, err: err}
			}
		}}
	})
}

func (a *App) finishDevice(msg deviceDoneMsg) tea.Cmd {
	d := msg.device
	if a.device != d {
		return nil // cancelled meanwhile
	}
	d.cancel()
	a.device = nil
	a.screen = d.back
	if msg.err != nil {
		a.setError(msg.err)
		return nil
	}
	return d.done(a, msg.cred)
}

func (a *App) updateDevice(msg tea.Msg) tea.Cmd {
	km, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return nil
	}
	d := a.device
	switch {
	case key.Matches(km, keys.Back):
		d.cancel()
		a.device = nil
		a.gotoScreen(d.back)
	case key.Matches(km, keys.Copy):
		return a.copy("Link", d.auth.URL)
	case key.Matches(km, keys.CopyCode):
		return a.copy("Code", d.auth.UserCode)
	}
	return nil
}

func (a *App) viewDevice(width int) page {
	d := a.device
	heading, approve := "Sign in to Microsoft", "approve the request to read your mail."
	if d.access == mail.SendAccess {
		heading, approve = "Let maze send from this mailbox", "approve the request to send mail."
	}
	step := func(n, text string) string { return mutedStyle.Render(n+". ") + text + "\n" }
	var b strings.Builder
	b.WriteString(headingStyle.Render(heading) + "\n\n")
	b.WriteString(step("1", "Open  "+linkStyle.Hyperlink(d.auth.URL).Render(d.auth.URL)))
	b.WriteString(step("2", "Enter the code  "+focusStyle.Render(d.auth.UserCode)))
	b.WriteString(step("3", fit("Sign in as "+d.email+" and "+approve, width-3)))
	if d.access == mail.SendAccess {
		b.WriteString("\n" + mutedStyle.Width(width).Render(
			"The mailbox is connected for reading. Microsoft approves sending separately, with this second code. esc skips it; e on the account, then ctrl+t, asks again.") + "\n")
	}
	b.WriteString("\n" + mutedStyle.Width(width).Render(
		"Waiting for you to finish in the browser. The code works until "+d.auth.Expires.Format("15:04")+"."))
	return page{title: "sign in", body: b.String(), hints: bindings{keys.Copy, keys.CopyCode, keys.Back}}
}
