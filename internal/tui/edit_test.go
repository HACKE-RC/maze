package tui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/help"
	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	mazecrypto "github.com/HACKE-RC/maze/internal/crypto"
	"github.com/HACKE-RC/maze/internal/vault"
)

func testGmailAccount() vault.Account {
	return vault.Account{
		ID:       "gmail-work",
		Label:    "Work",
		Provider: "gmail",
		Email:    "me@gmail.example",
		Username: "me@gmail.example",
		Password: "incoming-secret-password",
		IMAP:     vault.ServerEndpoint{Host: "imap.gmail.com", Port: 993, TLSMode: vault.TLSModeImplicit},
		SMTP:     vault.ServerEndpoint{Host: "smtp.gmail.com", Port: 465, TLSMode: vault.TLSModeImplicit},
		Enabled:  true,
		Policy:   vault.DefaultAccountPolicy(),
	}
}

func TestEditFormSMTPCredentialsNeverDisplayPasswords(t *testing.T) {
	acc := testGmailAccount()
	acc.SMTPUsername = "relay@other.example"
	acc.SMTPPassword = "existing-smtp-secret-42"

	app := &App{
		screen: screenEdit,
		help:   help.New(),
		spin:   spinner.New(),
		edit:   newEdit(acc),
	}

	// Gmail editor exposes incoming login, outgoing SMTP host/port/TLS, and SMTP credentials.
	vis := app.edit.visible()
	for _, want := range []int{eLogin, eServers + 3, eServers + 4, eServers + 5, eSMTPUser, eSMTPPassword} {
		if !slices.Contains(vis, want) {
			t.Fatalf("gmail visible fields %v missing field %d", vis, want)
		}
	}
	if slices.Contains(vis, eServers) {
		t.Fatalf("gmail visible fields %v should not expose IMAP server", vis)
	}

	// Stored passwords must never be prefilled or rendered in the editor view.
	if app.edit.fields[ePassword].input.Value() != "" {
		t.Fatal("incoming password field was prefilled")
	}
	if app.edit.fields[eSMTPPassword].input.Value() != "" {
		t.Fatal("SMTP password field was prefilled")
	}
	if got := app.edit.fields[eSMTPUser].input.Value(); got != "relay@other.example" {
		t.Fatalf("SMTP username field = %q, want %q", got, "relay@other.example")
	}

	page := app.viewEdit(90)
	if strings.Contains(page.body, acc.Password) || strings.Contains(page.body, acc.SMTPPassword) {
		t.Fatal("edit screen rendered a stored password in plaintext")
	}

	// Typing a new SMTP password must also remain masked in the rendered view.
	app.edit.fields[eSMTPPassword].input.SetValue("typed-smtp-secret-99")
	page = app.viewEdit(90)
	if strings.Contains(page.body, "typed-smtp-secret-99") {
		t.Fatal("edit screen rendered a typed SMTP password in plaintext")
	}
}

func TestEditFormSMTPCredentialsEnterChangeClear(t *testing.T) {
	// 1. Entering separate SMTP credentials on Gmail strips grouped spaces on smtp.gmail.com.
	acc := testGmailAccount()
	e := newEdit(acc)
	e.fields[eSMTPUser].input.SetValue("  sender@gmail.example  ")
	e.fields[eSMTPPassword].input.SetValue(" abcd efgh ijkl mnop ")
	got, err := e.account()
	if err != nil {
		t.Fatal(err)
	}
	if got.SMTPUsername != "sender@gmail.example" || got.SMTPPassword != "abcdefghijklmnop" {
		t.Fatalf("SMTP creds = (%q, %q), want (%q, %q)", got.SMTPUsername, got.SMTPPassword, "sender@gmail.example", "abcdefghijklmnop")
	}
	if got.Username != acc.Username || got.Password != acc.Password {
		t.Fatalf("incoming creds changed unexpectedly: (%q, %q)", got.Username, got.Password)
	}

	// 2. Editing only the label preserves existing SMTP credentials without retyping them.
	e = newEdit(got)
	e.fields[eName].input.SetValue("Personal")
	preserved, err := e.account()
	if err != nil {
		t.Fatal(err)
	}
	if preserved.Label != "Personal" || preserved.SMTPUsername != "sender@gmail.example" || preserved.SMTPPassword != "abcdefghijklmnop" {
		t.Fatalf("preserved account = %+v", preserved)
	}

	// 3. Clearing the separate SMTP password reverts to fallback while leaving incoming password intact.
	e = newEdit(preserved)
	e.fields[eSMTPUser].input.SetValue("")
	e.clearSMTPPassword()
	cleared, err := e.account()
	if err != nil {
		t.Fatal(err)
	}
	if cleared.SMTPUsername != "" || cleared.SMTPPassword != "" {
		t.Fatalf("cleared SMTP creds = (%q, %q), want empty", cleared.SMTPUsername, cleared.SMTPPassword)
	}
	if cleared.Password != acc.Password {
		t.Fatalf("incoming password lost after clearing SMTP password: %q", cleared.Password)
	}

	// 4. Custom provider preserves internal spaces in SMTP password (only trims outer whitespace).
	custom := vault.Account{
		ID:       "custom-1",
		Label:    "Custom",
		Provider: "custom",
		Email:    "me@custom.example",
		Username: "me@custom.example",
		Password: "imap-pass",
		IMAP:     vault.ServerEndpoint{Host: "imap.custom.example", Port: 993, TLSMode: vault.TLSModeImplicit},
		SMTP:     vault.ServerEndpoint{Host: "smtp.custom.example", Port: 587, TLSMode: vault.TLSModeStartTLS},
		Policy:   vault.DefaultAccountPolicy(),
	}
	ec := newEdit(custom)
	ec.fields[eSMTPPassword].input.SetValue("  my pass phrase  ")
	gotCustom, err := ec.account()
	if err != nil {
		t.Fatal(err)
	}
	if gotCustom.SMTPPassword != "my pass phrase" {
		t.Fatalf("custom SMTPPassword = %q, want %q", gotCustom.SMTPPassword, "my pass phrase")
	}

	// 5. OAuth accounts still only expose Name.
	oauthAcc := testGmailAccount()
	oauthAcc.Provider = "outlook"
	oauthAcc.Password = ""
	oauthAcc.OAuth = vault.OAuthCredentials{ClientID: "cid", Tenant: "common", RefreshToken: "rt"}
	eo := newEdit(oauthAcc)
	if !slices.Equal(eo.visible(), []int{eName}) {
		t.Fatalf("OAuth visible fields = %v, want [%d]", eo.visible(), eName)
	}
}

func TestEditGmailSMTPServerAndDistinctEmailUsername(t *testing.T) {
	// 1. Changing Email from cr.retsim@gmail.com to rc@rcx86.me keeps incoming Username intact,
	//    and allows switching Gmail's SMTP server to smtp.mx.cloudflare.net:465 (implicit TLS).
	acc := testGmailAccount()
	acc.Email = "cr.retsim@gmail.com"
	acc.Username = "cr.retsim@gmail.com"

	e := newEdit(acc)
	e.fields[eEmail].input.SetValue("rc@rcx86.me")
	e.fields[eServers+3].input.SetValue("smtp.mx.cloudflare.net")
	e.fields[eServers+4].input.SetValue("465")
	e.fields[eServers+5].choice = 0 // vault.TLSModeImplicit ("tls")
	e.fields[eSMTPUser].input.SetValue("cf-smtp-user")
	e.fields[eSMTPPassword].input.SetValue("  cf smtp secret  ")

	got, err := e.account()
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != "rc@rcx86.me" {
		t.Fatalf("Email = %q, want rc@rcx86.me", got.Email)
	}
	if got.Username != "cr.retsim@gmail.com" {
		t.Fatalf("Username = %q, want cr.retsim@gmail.com (must not be overwritten by Email)", got.Username)
	}
	wantSMTP := vault.ServerEndpoint{Host: "smtp.mx.cloudflare.net", Port: 465, TLSMode: vault.TLSModeImplicit}
	if got.SMTP != wantSMTP {
		t.Fatalf("SMTP = %+v, want %+v", got.SMTP, wantSMTP)
	}
	if got.IMAP != acc.IMAP {
		t.Fatalf("IMAP changed unexpectedly: %+v", got.IMAP)
	}
	if got.SMTPUsername != "cf-smtp-user" || got.SMTPPassword != "cf smtp secret" {
		t.Fatalf("SMTP creds = (%q, %q), want (%q, %q)", got.SMTPUsername, got.SMTPPassword, "cf-smtp-user", "cf smtp secret")
	}

	// 2. Re-editing and saving an account with distinct Email and Username preserves both.
	e2 := newEdit(got)
	e2.fields[eName].input.SetValue("RC Mail")
	got2, err := e2.account()
	if err != nil {
		t.Fatal(err)
	}
	if got2.Email != "rc@rcx86.me" || got2.Username != "cr.retsim@gmail.com" {
		t.Fatalf("re-edited identity = (%q, %q), want (rc@rcx86.me, cr.retsim@gmail.com)", got2.Email, got2.Username)
	}
	if got2.SMTP != wantSMTP || got2.SMTPUsername != "cf-smtp-user" || got2.SMTPPassword != "cf smtp secret" {
		t.Fatalf("re-edited SMTP settings altered: %+v (%q / %q)", got2.SMTP, got2.SMTPUsername, got2.SMTPPassword)
	}

	// 3. Typing a new SMTP password after clearing overrides the clear.
	e3 := newEdit(got2)
	e3.clearSMTPPassword()
	e3.fields[eSMTPPassword].input.SetValue("replacement-secret")
	got3, err := e3.account()
	if err != nil {
		t.Fatal(err)
	}
	if got3.SMTPPassword != "replacement-secret" {
		t.Fatalf("SMTPPassword after clear+retype = %q, want replacement-secret", got3.SMTPPassword)
	}
}

type editTestIMAPSession struct {
	user *imapmemserver.User
	*imapmemserver.UserSession
}

func (s *editTestIMAPSession) Login(u, p string) error {
	if err := s.user.Login(u, p); err != nil {
		return err
	}
	s.UserSession = imapmemserver.NewUserSession(s.user)
	return nil
}

func (s *editTestIMAPSession) Close() error {
	if s.UserSession != nil {
		return s.UserSession.Close()
	}
	return nil
}

type editTestSMTPBackend struct {
	wantUser string
	wantPass string
}

func (b *editTestSMTPBackend) NewSession(*smtp.Conn) (smtp.Session, error) {
	return &editTestSMTPSession{b: b}, nil
}

type editTestSMTPSession struct{ b *editTestSMTPBackend }

func (s *editTestSMTPSession) AuthMechanisms() []string { return []string{sasl.Plain} }
func (s *editTestSMTPSession) Auth(string) (sasl.Server, error) {
	return sasl.NewPlainServer(func(_, u, p string) error {
		if u != s.b.wantUser || p != s.b.wantPass {
			return errors.New("535 bad outgoing auth")
		}
		return nil
	}), nil
}
func (s *editTestSMTPSession) Mail(string, *smtp.MailOptions) error { return nil }
func (s *editTestSMTPSession) Rcpt(string, *smtp.RcptOptions) error { return nil }
func (s *editTestSMTPSession) Data(r io.Reader) error {
	_, err := io.Copy(io.Discard, r)
	return err
}
func (s *editTestSMTPSession) Reset()        {}
func (s *editTestSMTPSession) Logout() error { return nil }

func runDoneCmd(t *testing.T, cmd tea.Cmd) doneMsg {
	t.Helper()
	if cmd == nil {
		t.Fatal("expected tea.Cmd, got nil")
	}
	msg := cmd()
	if dm, ok := msg.(doneMsg); ok {
		return dm
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			if sub == nil {
				continue
			}
			if dm, ok := sub().(doneMsg); ok {
				return dm
			}
		}
	}
	t.Fatalf("did not find doneMsg in %T", msg)
	return doneMsg{}
}

// startFakeMailServers runs, on loopback with a self-signed certificate, an IMAP server
// (STARTTLS) that accepts imapUser/imapPass and an SMTP server (implicit TLS) that accepts
// smtpUser/smtpPass.
func startFakeMailServers(t *testing.T, imapUser, imapPass, smtpUser, smtpPass string) (imapEP, smtpEP vault.ServerEndpoint) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}

	user := imapmemserver.NewUser(imapUser, imapPass)
	if err := user.Create("INBOX", nil); err != nil {
		t.Fatal(err)
	}
	imapSrv := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return &editTestIMAPSession{user: user}, nil, nil
		},
		Caps:      imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapIMAP4rev2: {}},
		TLSConfig: tlsCfg,
	})
	imapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go imapSrv.Serve(imapLn)
	t.Cleanup(func() { imapSrv.Close() })

	smtpSrv := smtp.NewServer(&editTestSMTPBackend{wantUser: smtpUser, wantPass: smtpPass})
	smtpSrv.Domain = "localhost"
	smtpLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	go smtpSrv.Serve(smtpLn)
	t.Cleanup(func() { smtpSrv.Close() })

	return vault.ServerEndpoint{Host: "127.0.0.1", Port: imapLn.Addr().(*net.TCPAddr).Port, TLSMode: vault.TLSModeStartTLS},
		vault.ServerEndpoint{Host: "127.0.0.1", Port: smtpLn.Addr().(*net.TCPAddr).Port, TLSMode: vault.TLSModeImplicit}
}

func newTestStore(t *testing.T) *vault.Store {
	t.Helper()
	store, err := vault.CreateWithKDF(filepath.Join(t.TempDir(), "vault.enc"), []byte("passphrase"), false,
		mazecrypto.KDFParams{Time: 1, Memory: 1024, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store
}

func TestEditTestAndSaveOutgoingCredentials(t *testing.T) {
	const (
		imapUser = "me@gmail.example"
		imapPass = "incoming-secret"
		smtpUser = "relay-user@example.com"
		smtpPass = "outgoing-secret-77"
	)
	imapEP, smtpEP := startFakeMailServers(t, imapUser, imapPass, smtpUser, smtpPass)
	store := newTestStore(t)

	saved, err := store.AddAccount(vault.Account{
		Label:                 "Gmail",
		Provider:              "gmail",
		Email:                 imapUser,
		Username:              imapUser,
		Password:              imapPass,
		IMAP:                  imapEP,
		SMTP:                  smtpEP,
		AllowInsecureLocalTLS: true,
		Enabled:               true,
		Policy:                vault.DefaultAccountPolicy(),
	})
	if err != nil {
		t.Fatal(err)
	}

	app := &App{
		store:  store,
		screen: screenEdit,
		help:   help.New(),
		spin:   spinner.New(),
		edit:   newEdit(saved),
	}

	// 1. Testing wrong outgoing credentials fails with a clear message and does not leak password.
	app.edit.fields[eSMTPUser].input.SetValue(smtpUser)
	app.edit.fields[eSMTPPassword].input.SetValue("wrong-outgoing-pass")
	dm := runDoneCmd(t, app.testEdit())
	if dm.err == nil {
		t.Fatal("testEdit succeeded with wrong SMTP password")
	}
	if !strings.Contains(dm.err.Error(), "SMTP credentials") {
		t.Fatalf("unexpected error for rejected custom SMTP creds: %v", dm.err)
	}
	if strings.Contains(dm.err.Error(), "wrong-outgoing-pass") {
		t.Fatalf("error message leaked typed SMTP password: %v", dm.err)
	}

	// 2. saveEdit refuses to persist when outgoing credentials fail.
	dm = runDoneCmd(t, app.saveEdit())
	if dm.err == nil {
		t.Fatal("saveEdit saved invalid SMTP credentials")
	}
	unchanged, err := store.AccountByID(saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.SMTPUsername != "" || unchanged.SMTPPassword != "" {
		t.Fatalf("failed saveEdit mutated stored account: %+v", unchanged)
	}

	// 3. Testing valid outgoing credentials succeeds without saving yet.
	app.edit.fields[eSMTPPassword].input.SetValue(smtpPass)
	dm = runDoneCmd(t, app.testEdit())
	if dm.err != nil {
		t.Fatalf("testEdit failed with valid separate SMTP creds: %v", dm.err)
	}
	if !strings.Contains(dm.status, "not saved yet") {
		t.Fatalf("testEdit status = %q, want mention of not saved yet", dm.status)
	}
	stillUnchanged, err := store.AccountByID(saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stillUnchanged.SMTPPassword != "" {
		t.Fatal("testEdit unexpectedly saved credentials to the vault")
	}

	// 4. saveEdit tests and persists valid separate SMTP credentials.
	dm = runDoneCmd(t, app.saveEdit())
	if dm.err != nil {
		t.Fatalf("saveEdit failed with valid separate SMTP creds: %v", dm.err)
	}
	updated, err := store.AccountByID(saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.SMTPUsername != smtpUser || updated.SMTPPassword != smtpPass {
		t.Fatalf("saved SMTP creds = (%q, %q), want (%q, %q)", updated.SMTPUsername, updated.SMTPPassword, smtpUser, smtpPass)
	}
}

// The SMTP login typed on the keyboard in the edit screen is what the check and the save use.
func TestEditSMTPLoginTypedOnKeyboard(t *testing.T) {
	const imapUser, imapPass, smtpUser, smtpPass = "cr.retsim@gmail.example", "imap-pass", "api_token", "tok-123"
	imapEP, smtpEP := startFakeMailServers(t, imapUser, imapPass, smtpUser, smtpPass)
	store := newTestStore(t)
	saved, err := store.AddAccount(vault.Account{
		Label: "rc", Provider: "custom", Email: "rc@rcx86.example", Username: imapUser, Password: imapPass,
		IMAP: imapEP, SMTP: smtpEP, AllowInsecureLocalTLS: true, Enabled: true, Policy: vault.DefaultAccountPolicy(),
	})
	if err != nil {
		t.Fatal(err)
	}
	app := &App{store: store, help: help.New(), spin: spinner.New(), screen: screenAccounts}
	app.reload()
	press := func(k tea.KeyPressMsg) tea.Cmd { _, cmd := app.Update(k); return cmd }

	press(tea.KeyPressMsg{Code: 'e', Text: "e"})
	for i := 0; app.edit.visible()[app.edit.focus] != eSMTPUser; i++ {
		if i > len(app.edit.visible()) {
			t.Fatal("tab never reaches SMTP username")
		}
		press(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	for _, r := range smtpUser {
		press(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	press(tea.KeyPressMsg{Code: tea.KeyTab})
	app.Update(tea.PasteMsg{Content: smtpPass})

	dm := runDoneCmd(t, press(tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl}))
	if dm.err != nil {
		t.Fatalf("ctrl+t with the typed SMTP login: %v", dm.err)
	}
	app.Update(dm) // the check is over: the app takes keys again
	if dm := runDoneCmd(t, press(tea.KeyPressMsg{Code: tea.KeyEnter})); dm.err != nil {
		t.Fatalf("enter with the typed SMTP login: %v", dm.err)
	}
	got, err := store.AccountByID(saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.SMTPUsername != smtpUser || got.SMTPPassword != smtpPass {
		t.Fatalf("saved SMTP login %q, password ok %v", got.SMTPUsername, got.SMTPPassword == smtpPass)
	}
}
