package mail_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"github.com/HACKE-RC/maze/internal/mail"
	"github.com/HACKE-RC/maze/internal/vault"
)

func selfSignedLoopbackTLS(t *testing.T) *tls.Config {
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
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

type fakeIMAPSession struct {
	user *imapmemserver.User
	*imapmemserver.UserSession
}

func (s *fakeIMAPSession) Login(username, password string) error {
	if err := s.user.Login(username, password); err != nil {
		return err
	}
	s.UserSession = imapmemserver.NewUserSession(s.user)
	return nil
}

func (s *fakeIMAPSession) Close() error {
	if s.UserSession != nil {
		return s.UserSession.Close()
	}
	return nil
}

type fakeSMTPBackend struct {
	mu           sync.Mutex
	wantUser     string
	wantPass     string
	loginOnly    bool
	lastUser     string
	lastPass     string
	lastFrom     string
	lastData     string
	sentMessages int
}

func (b *fakeSMTPBackend) NewSession(*smtp.Conn) (smtp.Session, error) {
	return &fakeSMTPSession{b: b}, nil
}

type fakeSMTPSession struct {
	b *fakeSMTPBackend
}

func (s *fakeSMTPSession) AuthMechanisms() []string {
	if s.b.loginOnly {
		return []string{sasl.Login}
	}
	return []string{sasl.Plain}
}

type loginServer struct {
	step     int
	username string
	check    func(username, password string) error
}

func (l *loginServer) Next(response []byte) (challenge []byte, done bool, err error) {
	switch l.step {
	case 0:
		l.step = 1
		return []byte("Username:"), false, nil
	case 1:
		l.username = string(response)
		l.step = 2
		return []byte("Password:"), false, nil
	default:
		return nil, true, l.check(l.username, string(response))
	}
}

func (s *fakeSMTPSession) Auth(mech string) (sasl.Server, error) {
	check := func(username, password string) error {
		s.b.mu.Lock()
		defer s.b.mu.Unlock()
		s.b.lastUser = username
		s.b.lastPass = password
		if username != s.b.wantUser || password != s.b.wantPass {
			return errors.New("535 invalid smtp credentials")
		}
		return nil
	}
	if mech == sasl.Login {
		return &loginServer{check: check}, nil
	}
	return sasl.NewPlainServer(func(_, username, password string) error {
		return check(username, password)
	}), nil
}
func (s *fakeSMTPSession) Mail(from string, _ *smtp.MailOptions) error {
	s.b.mu.Lock()
	s.b.lastFrom = from
	s.b.mu.Unlock()
	return nil
}
func (s *fakeSMTPSession) Rcpt(string, *smtp.RcptOptions) error { return nil }
func (s *fakeSMTPSession) Data(r io.Reader) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.b.mu.Lock()
	s.b.lastData = string(raw)
	s.b.sentMessages++
	s.b.mu.Unlock()
	return nil
}
func (s *fakeSMTPSession) Reset()        {}
func (s *fakeSMTPSession) Logout() error { return nil }

func startTestMailServers(t *testing.T, imapUser, imapPass string, smtpBackend *fakeSMTPBackend) (vault.ServerEndpoint, vault.ServerEndpoint) {
	t.Helper()
	tlsCfg := selfSignedLoopbackTLS(t)

	user := imapmemserver.NewUser(imapUser, imapPass)
	if err := user.Create("INBOX", nil); err != nil {
		t.Fatal(err)
	}
	imapSrv := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return &fakeIMAPSession{user: user}, nil, nil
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

	smtpSrv := smtp.NewServer(smtpBackend)
	smtpSrv.Domain = "localhost"
	smtpLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	go smtpSrv.Serve(smtpLn)
	t.Cleanup(func() { smtpSrv.Close() })

	return vault.ServerEndpoint{
			Host:    "127.0.0.1",
			Port:    imapLn.Addr().(*net.TCPAddr).Port,
			TLSMode: vault.TLSModeStartTLS,
		},
		vault.ServerEndpoint{
			Host:    "127.0.0.1",
			Port:    smtpLn.Addr().(*net.TCPAddr).Port,
			TLSMode: vault.TLSModeImplicit,
		}
}

func TestSeparateSMTPCredentialsAndFallback(t *testing.T) {
	const (
		senderEmail = "rc@rcx86.me"
		imapUser    = "cr.retsim@gmail.com"
		imapPass    = "gmail-app-password"
		smtpUser    = "apikey@relay.example"
		smtpPass    = "smtp-relay-secret"
	)

	smtpBackend := &fakeSMTPBackend{wantUser: imapUser, wantPass: imapPass}
	imapEP, smtpEP := startTestMailServers(t, imapUser, imapPass, smtpBackend)

	acc := vault.Account{
		Label:                 "Gmail",
		Provider:              "gmail",
		Email:                 senderEmail,
		Username:              imapUser,
		Password:              imapPass,
		IMAP:                  imapEP,
		SMTP:                  smtpEP,
		AllowInsecureLocalTLS: true,
	}

	// 1. Existing accounts without SMTP overrides fall back to main Username/Password.
	res := mail.TestConnection(context.Background(), acc)
	if !res.OK() {
		t.Fatalf("fallback TestConnection failed: %+v", res)
	}

	// 2. Separate SMTP credentials are used for SMTP while IMAP stays on Gmail creds.
	smtpBackend.mu.Lock()
	smtpBackend.wantUser = smtpUser
	smtpBackend.wantPass = smtpPass
	smtpBackend.mu.Unlock()

	// Without overrides, IMAP still succeeds and SMTP is rejected.
	res = mail.TestConnection(context.Background(), acc)
	if !res.IMAPOK || res.SMTPOK || !res.SMTPRejected {
		t.Fatalf("expected IMAP ok + SMTP rejected without overrides, got %+v", res)
	}

	// With separate SMTP credentials, both IMAP (incoming creds) and SMTP (separate creds) succeed.
	acc.SMTPUsername = smtpUser
	acc.SMTPPassword = smtpPass
	res = mail.TestConnection(context.Background(), acc)
	if !res.OK() {
		t.Fatalf("TestConnection with separate SMTP creds failed: %+v", res)
	}
	if _, err := mail.SendEmail(context.Background(), acc, mail.ComposeParams{
		To:      []string{"alice@example.com"},
		Subject: "Split auth",
		Body:    "Sent with separate SMTP credentials.",
	}); err != nil {
		t.Fatalf("SendEmail with separate SMTP creds failed: %v", err)
	}
	smtpBackend.mu.Lock()
	gotUser, gotPass, gotFrom, gotData, sent := smtpBackend.lastUser, smtpBackend.lastPass, smtpBackend.lastFrom, smtpBackend.lastData, smtpBackend.sentMessages
	smtpBackend.mu.Unlock()
	if gotUser != smtpUser || gotPass != smtpPass || sent != 1 {
		t.Fatalf("SMTP received (%q, %q, sent=%d), want (%q, %q, sent=1)", gotUser, gotPass, sent, smtpUser, smtpPass)
	}
	if gotFrom != senderEmail || !bytes.Contains([]byte(gotData), []byte("From: <"+senderEmail+">\r\n")) {
		t.Fatalf("envelope From=%q, headers=%q; want %q", gotFrom, gotData, senderEmail)
	}

	// 3. Partial override: only SMTPPassword set falls back to incoming Username.
	smtpBackend.mu.Lock()
	smtpBackend.wantUser = imapUser
	smtpBackend.wantPass = smtpPass
	smtpBackend.mu.Unlock()
	acc.SMTPUsername = ""
	acc.SMTPPassword = smtpPass
	if res = mail.TestConnection(context.Background(), acc); !res.OK() {
		t.Fatalf("partial override (SMTPPassword only) failed: %+v", res)
	}

	// 4. SASL LOGIN fallback uses separate SMTP credentials and falls back when cleared.
	smtpBackend.mu.Lock()
	smtpBackend.loginOnly = true
	smtpBackend.wantUser = smtpUser
	smtpBackend.wantPass = smtpPass
	smtpBackend.mu.Unlock()
	acc.SMTPUsername = smtpUser
	acc.SMTPPassword = smtpPass
	if res = mail.TestConnection(context.Background(), acc); !res.OK() {
		t.Fatalf("SASL LOGIN with separate SMTP creds failed: %+v", res)
	}

	smtpBackend.mu.Lock()
	smtpBackend.wantUser = imapUser
	smtpBackend.wantPass = imapPass
	smtpBackend.mu.Unlock()
	acc.SMTPUsername = ""
	acc.SMTPPassword = ""
	if res = mail.TestConnection(context.Background(), acc); !res.OK() {
		t.Fatalf("SASL LOGIN fallback failed: %+v", res)
	}
}
