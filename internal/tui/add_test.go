package tui

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"charm.land/bubbles/v2/help"
	"charm.land/bubbles/v2/spinner"

	"github.com/HACKE-RC/maze/internal/mail"
	"github.com/HACKE-RC/maze/internal/vault"
)

func formFor(t *testing.T, providerID string) *addModel {
	t.Helper()
	m := &addModel{provider: slices.IndexFunc(vault.Presets, func(p vault.ProviderPreset) bool { return p.ID == providerID })}
	m.start()
	return m
}

// The mail servers are signed in to before the account is stored, so the account built from
// the form and the Microsoft sign-in has to carry a login name already.
func TestMicrosoftAccountHasLoginName(t *testing.T) {
	m := formFor(t, "outlook")
	m.field(addEmail).input.SetValue(" me@contoso.example ")
	m.field(addName).input.SetValue("Work")
	acc, err := m.account()
	if err != nil {
		t.Fatal(err)
	}

	cred := acc.OAuth
	cred.AccessToken, cred.RefreshToken = "access", "refresh"
	got, err := signedIn(acc, cred)
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != "me@contoso.example" || got.Label != "Work" {
		t.Fatalf("login name %q, label %q; want the address and Work", got.Username, got.Label)
	}

	// Microsoft may know the user under another name than the mailbox address.
	cred.SignedInAs = "me@contoso.onmicrosoft.example"
	if got, _ = signedIn(acc, cred); got.Username != cred.SignedInAs || got.Email != "me@contoso.example" {
		t.Fatalf("login name %q for %q, want the name Microsoft signed in", got.Username, got.Email)
	}
}

func TestAddFormPermissions(t *testing.T) {
	// Outlook starts with sending; the recipient rules typed on the form end up in the policy.
	m := formFor(t, "outlook")
	m.field(addEmail).input.SetValue("me@outlook.example")
	m.perm[permAllow].input.SetValue("Bob@Example.com, company.example")
	m.perm[permOthers].choice = slices.Index(vault.AllUnlistedActions, vault.UnlistedDraft)
	acc, err := m.account()
	if err != nil {
		t.Fatal(err)
	}
	policy := acc.Policy
	if policy.PermissionMode != vault.PermFull || policy.UnlistedRecipients != vault.UnlistedDraft ||
		!slices.Equal(policy.AllowedRecipients, []string{"bob@example.com", "@company.example"}) {
		t.Fatalf("policy = %+v, want full, draft, and the two normalized rules", policy)
	}

	m.perm[permAllow].input.SetValue("not a rule")
	if _, err := m.account(); err == nil {
		t.Fatal("a recipient rule that is no address or domain was accepted")
	}

	// Lowering the access drops the recipient rules: they are not on screen any more.
	m.perm[permMode].choice = slices.Index(vault.AllPermissionModes, vault.PermReadOnly)
	if acc, err = m.account(); err != nil || acc.Policy.PermissionMode != vault.PermReadOnly || len(acc.Policy.AllowedRecipients) != 0 {
		t.Fatalf("read-only account: %+v, %v", acc.Policy, err)
	}
	if n := len(m.visible()); n != len(m.fields)+1 {
		t.Fatalf("%d fields on screen, want the credentials and the access only", n)
	}

	// Other providers keep the careful default.
	gmail := formFor(t, "gmail")
	gmail.field(addPassword).input.SetValue("abcd efgh ijkl mnop")
	gmail.field(addEmail).input.SetValue("me@gmail.example")
	if acc, err = gmail.account(); err != nil || acc.Policy.PermissionMode != vault.PermReadDraft {
		t.Fatalf("gmail account: %+v, %v", acc.Policy, err)
	}
}

// setEndpoint fills a host, port and security triple built by serverFields.
func setEndpoint(f []field, ep vault.ServerEndpoint) {
	f[0].input.SetValue(ep.Host)
	f[1].input.SetValue(strconv.Itoa(ep.Port))
	f[2].choice = slices.Index(f[2].options, string(ep.TLSMode))
}

func TestAddFormOutgoingServerAndCredentials(t *testing.T) {
	// Gmail: the IMAP server is fixed, the login name and everything for sending can be changed.
	gmail := formFor(t, "gmail")
	vis := gmail.visible()
	if slices.Contains(vis, gmail.field(addServers)) {
		t.Fatal("gmail shows its fixed IMAP server")
	}
	for _, i := range []int{addLogin, addServers + 3, addServers + 4, addServers + 5, addSMTPUser, addSMTPPassword} {
		if !slices.Contains(vis, gmail.field(i)) {
			t.Fatalf("gmail hides field %q", gmail.field(i).label)
		}
	}
	gmail.field(addPassword).input.SetValue("abcd efgh ijkl mnop")
	gmail.field(addEmail).input.SetValue("rc@rcx86.me")
	gmail.field(addLogin).input.SetValue("cr.retsim@gmail.com")
	cloudflare := vault.ServerEndpoint{Host: "smtp.mx.cloudflare.net", Port: 465, TLSMode: vault.TLSModeImplicit}
	setEndpoint(gmail.fields[addServers+3:addServers+6], cloudflare)
	gmail.field(addSMTPUser).input.SetValue("api_token")
	gmail.field(addSMTPPassword).input.SetValue(" cf-api-token ")
	acc, err := gmail.account()
	if err != nil {
		t.Fatal(err)
	}
	gmailPreset := vault.PresetByID("gmail")
	if acc.Email != "rc@rcx86.me" || acc.Username != "cr.retsim@gmail.com" || acc.Password != "abcdefghijklmnop" {
		t.Fatalf("identity = (%q, %q, %q)", acc.Email, acc.Username, acc.Password)
	}
	if acc.IMAP != gmailPreset.IMAP || acc.SMTP != cloudflare {
		t.Fatalf("servers = %+v / %+v, want Gmail's IMAP and %+v", acc.IMAP, acc.SMTP, cloudflare)
	}
	if acc.SMTPUsername != "api_token" || acc.SMTPPassword != "cf-api-token" {
		t.Fatalf("SMTP login = (%q, %q), want (api_token, cf-api-token)", acc.SMTPUsername, acc.SMTPPassword)
	}

	// Left alone, the sending fields keep the preset's server and the account's own login.
	plain := formFor(t, "gmail")
	plain.field(addPassword).input.SetValue("abcd efgh ijkl mnop")
	plain.field(addEmail).input.SetValue("me@gmail.example")
	if acc, err = plain.account(); err != nil {
		t.Fatal(err)
	}
	if acc.SMTP != gmailPreset.SMTP || acc.HasCustomSMTPCredentials() || acc.Username != "me@gmail.example" {
		t.Fatalf("default gmail account: SMTP %+v, custom %v, login %q", acc.SMTP, acc.HasCustomSMTPCredentials(), acc.Username)
	}

	// Other IMAP / SMTP still asks for the IMAP server.
	custom := formFor(t, "custom")
	if !slices.Contains(custom.visible(), custom.field(addServers)) {
		t.Fatal("custom provider hides the IMAP server")
	}
}

// The add screen signs in with the outgoing login it was given, and saves in one step.
func TestAddWithSeparateSMTPCredentials(t *testing.T) {
	const (
		imapUser = "cr.retsim@gmail.example"
		imapPass = "incoming-secret"
		smtpUser = "api_token"
		smtpPass = "cf-api-token-123"
	)
	imapEP, smtpEP := startFakeMailServers(t, imapUser, imapPass, smtpUser, smtpPass)
	app := &App{store: newTestStore(t), screen: screenConnect, help: help.New(), spin: spinner.New()}
	app.add = *formFor(t, "proton-bridge") // the loopback preset that accepts the test certificate
	m := &app.add
	m.field(addPassword).input.SetValue(imapPass)
	m.field(addEmail).input.SetValue("rc@rcx86.example")
	m.field(addLogin).input.SetValue(imapUser)
	setEndpoint(m.fields[addServers:addServers+3], imapEP)
	setEndpoint(m.fields[addServers+3:addServers+6], smtpEP)

	// Without the outgoing login, sending is refused and nothing is saved until the user agrees.
	dm := runDoneCmd(t, app.connect())
	if dm.err != nil || dm.apply == nil {
		t.Fatalf("connect without SMTP login: err %v, apply %v", dm.err, dm.apply != nil)
	}
	dm.apply(app)
	if app.confirm == nil || !strings.Contains(app.confirm.prompt, "without sending") {
		t.Fatal("no offer to keep the mailbox without sending")
	}
	app.confirm = nil
	if n := len(app.store.Accounts()); n != 0 {
		t.Fatalf("%d accounts saved before the user agreed", n)
	}

	m.field(addSMTPUser).input.SetValue(smtpUser)
	m.field(addSMTPPassword).input.SetValue(smtpPass)
	if dm = runDoneCmd(t, app.connect()); dm.err != nil {
		t.Fatalf("connect with SMTP login: %v", dm.err)
	}
	accs := app.store.Accounts()
	if len(accs) != 1 {
		t.Fatalf("%d accounts saved, want 1", len(accs))
	}
	got := accs[0]
	if got.Email != "rc@rcx86.example" || got.Username != imapUser || got.Password != imapPass ||
		got.SMTPUsername != smtpUser || got.SMTPPassword != smtpPass {
		t.Fatalf("saved account: email %q, login %q, SMTP login %q, password ok %v, SMTP password ok %v",
			got.Email, got.Username, got.SMTPUsername, got.Password == imapPass, got.SMTPPassword == smtpPass)
	}
}

// When reading works and another sending server refuses that login, the help points at the
// SMTP login fields; the provider's own server keeps the provider's help.
func TestSignInErrorForRefusedSending(t *testing.T) {
	res := mail.ConnectionTestResult{IMAPOK: true, SMTPRejected: true, SMTPError: "535 use 'api_token' as username"}
	acc := vault.Account{SMTP: vault.ServerEndpoint{Host: "smtp.mx.cloudflare.net", Port: 465, TLSMode: vault.TLSModeImplicit}}
	if err := signInError(vault.PresetByID("custom"), acc, res); !strings.Contains(err.Error(), "SMTP username and SMTP password") {
		t.Fatalf("other sending server: %v", err)
	}
	gmail := vault.PresetByID("gmail")
	acc.SMTP = gmail.SMTP
	if err := signInError(gmail, acc, res); !strings.Contains(err.Error(), gmail.RejectedHelp) {
		t.Fatalf("gmail's own server: %v", err)
	}
	acc.SMTPUsername = "api_token"
	if err := signInError(gmail, acc, res); !strings.Contains(err.Error(), "refused the SMTP credentials") {
		t.Fatalf("separate SMTP login: %v", err)
	}
}
