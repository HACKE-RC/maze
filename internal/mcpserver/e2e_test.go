package mcpserver_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	mazecrypto "github.com/HACKE-RC/maze/internal/crypto"
	"github.com/HACKE-RC/maze/internal/mail"
	"github.com/HACKE-RC/maze/internal/mcpserver"
	"github.com/HACKE-RC/maze/internal/security"
	"github.com/HACKE-RC/maze/internal/vault"
)

const (
	testEmail    = "me@example.com"
	testPassword = "s3cret-app-pass-7781"
	testToken    = "access-token-5512" // what the servers accept over XOAUTH2
)

const plainMessage = "From: Alice <alice@example.com>\r\n" +
	"To: me@example.com\r\n" +
	"Subject: Quarterly numbers\r\n" +
	"Date: Mon, 02 Nov 2026 10:00:00 +0000\r\n" +
	"Message-ID: <m1@example.com>\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"Revenue is up 12 percent.\r\n"

// An HTML-only message from an outside sender whose display name has a comma, with an attachment.
const htmlMessage = "From: \"Mallory, Eve\" <eve@evil.test>\r\n" +
	"To: me@example.com\r\n" +
	"Subject: Invoice\r\n" +
	"Date: Tue, 03 Nov 2026 10:00:00 +0000\r\n" +
	"Message-ID: <m2@evil.test>\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=XX\r\n" +
	"\r\n" +
	"--XX\r\n" +
	"Content-Type: text/html; charset=utf-8\r\n" +
	"\r\n" +
	"<html><head><style>p{color:red}</style></head><body><p>Pay now\x1b[31m</p><script>steal()</script></body></html>\r\n" +
	"--XX\r\n" +
	"Content-Type: text/plain; name=\"notes.txt\"\r\n" +
	"Content-Disposition: attachment; filename=\"notes.txt\"\r\n" +
	"\r\n" +
	"attached notes\r\n" +
	"--XX--\r\n"

type sentMail struct {
	from string
	to   []string
	data string
}

type smtpBackend struct {
	mu   sync.Mutex
	sent []sentMail
}

func (b *smtpBackend) NewSession(*smtp.Conn) (smtp.Session, error) { return &smtpSession{b: b}, nil }

func (b *smtpBackend) messages() []sentMail {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]sentMail(nil), b.sent...)
}

type smtpSession struct {
	b   *smtpBackend
	cur sentMail
}

func (s *smtpSession) AuthMechanisms() []string { return []string{sasl.Plain} }

func (s *smtpSession) Auth(string) (sasl.Server, error) {
	return sasl.NewPlainServer(func(_, username, password string) error {
		if username != testEmail || password != testPassword {
			return errors.New("invalid credentials")
		}
		return nil
	}), nil
}

// xoauth2Server answers SASL XOAUTH2 the way Microsoft does: a token it refuses gets an error
// challenge, and the command fails once the client has acknowledged that.
type xoauth2Server struct {
	accept func() error
	failed bool
}

func (x *xoauth2Server) Next(response []byte) (challenge []byte, done bool, err error) {
	switch {
	case x.failed:
		return nil, false, errors.New("authentication unsuccessful")
	case response == nil:
		return nil, false, nil // asks for the initial response
	case string(response) != "user="+testEmail+"\x01auth=Bearer "+testToken+"\x01\x01":
		x.failed = true
		return []byte(`{"status":"400","schemes":"Bearer","scope":"https://outlook.office.com/"}`), false, nil
	}
	if x.accept != nil {
		if err := x.accept(); err != nil {
			return nil, false, err
		}
	}
	return nil, true, nil
}

// imapSession is a session of the test IMAP server: the user's password, or XOAUTH2.
type imapSession struct {
	*imapmemserver.UserSession // nil until signed in
	user                       *imapmemserver.User
}

func (s *imapSession) Login(username, password string) error {
	if err := s.user.Login(username, password); err != nil {
		return err
	}
	s.UserSession = imapmemserver.NewUserSession(s.user)
	return nil
}

func (s *imapSession) AuthenticateMechanisms() []string { return []string{sasl.Plain, "XOAUTH2"} }

func (s *imapSession) Authenticate(mech string) (sasl.Server, error) {
	if mech == "XOAUTH2" {
		return &xoauth2Server{accept: func() error {
			if imapNotConnected.Add(-1) >= 0 {
				return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "User is authenticated but not connected."}
			}
			s.UserSession = imapmemserver.NewUserSession(s.user)
			return nil
		}}, nil
	}
	return sasl.NewPlainServer(func(_, username, password string) error { return s.Login(username, password) }), nil
}

func (s *imapSession) Close() error {
	if s.UserSession == nil {
		return nil
	}
	return s.UserSession.Close()
}

func (s *smtpSession) Mail(from string, _ *smtp.MailOptions) error { s.cur.from = from; return nil }
func (s *smtpSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.cur.to = append(s.cur.to, to)
	return nil
}
func (s *smtpSession) Data(r io.Reader) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.cur.data = string(raw)
	s.b.mu.Lock()
	s.b.sent = append(s.b.sent, s.cur)
	s.b.mu.Unlock()
	return nil
}
func (s *smtpSession) Reset()        { s.cur = sentMail{} }
func (s *smtpSession) Logout() error { return nil }

func selfSignedTLS(t *testing.T) *tls.Config {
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

// env is a vault with one account pointing at in-process IMAP (STARTTLS) and SMTP (implicit TLS)
// servers, and an MCP client connected to the service.
type env struct {
	t         *testing.T
	store     *vault.Store
	vaultPath string
	auditPath string
	account   vault.Account
	smtp      *smtpBackend
	svc       *mcpserver.Service
	client    *mcp.ClientSession
}

func newEnv(t *testing.T) *env {
	t.Helper()
	tlsCfg := selfSignedTLS(t)

	user := imapmemserver.NewUser(testEmail, testPassword)
	for _, name := range []string{"INBOX", "Drafts", "Sent", "Trash", "Archive"} {
		if err := user.Create(name, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{plainMessage, htmlMessage} {
		if _, err := user.Append("INBOX", bytes.NewReader([]byte(raw)), &imap.AppendOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	imapSrv := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return &imapSession{user: user}, nil, nil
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

	backend := &smtpBackend{}
	smtpSrv := smtp.NewServer(backend)
	smtpSrv.Domain = "localhost"
	smtpLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	go smtpSrv.Serve(smtpLn)
	t.Cleanup(func() { smtpSrv.Close() })

	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.enc")
	store, err := vault.CreateWithKDF(vaultPath, []byte("correct horse battery"), false,
		mazecrypto.KDFParams{Time: 1, Memory: 1024, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)

	policy := vault.DefaultAccountPolicy()
	policy.PermissionMode = vault.PermFull
	policy.AllowedRecipients = []string{"@example.com"}
	policy.MaxSendsPerHour = 2
	account, err := store.AddAccount(vault.Account{
		Label:                 "Work",
		Provider:              "custom",
		Email:                 testEmail,
		Password:              testPassword,
		IMAP:                  vault.ServerEndpoint{Host: "127.0.0.1", Port: imapLn.Addr().(*net.TCPAddr).Port, TLSMode: vault.TLSModeStartTLS},
		SMTP:                  vault.ServerEndpoint{Host: "127.0.0.1", Port: smtpLn.Addr().(*net.TCPAddr).Port, TLSMode: vault.TLSModeImplicit},
		AllowInsecureLocalTLS: true,
		DraftsFolder:          "Drafts",
		SentFolder:            "Sent",
		TrashFolder:           "Trash",
		Enabled:               true,
		Policy:                policy,
	})
	if err != nil {
		t.Fatal(err)
	}

	auditPath := vault.DefaultAuditPath(vaultPath)
	svc := mcpserver.New(store, security.NewAuditLogger(auditPath, true), "test", slog.New(slog.DiscardHandler))
	serverT, clientT := mcp.NewInMemoryTransports()
	if _, err := svc.Server().Connect(t.Context(), serverT, nil); err != nil {
		t.Fatal(err)
	}
	client, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(t.Context(), clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })

	return &env{
		t: t, store: store, vaultPath: vaultPath, auditPath: auditPath,
		account: account, smtp: backend, svc: svc, client: client,
	}
}

type result struct {
	isErr bool
	text  string
	data  []byte // structured content as JSON
}

func (e *env) call(tool string, args map[string]any) result {
	e.t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	res, err := e.client.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		e.t.Fatalf("%s: protocol error: %v", tool, err)
	}
	out := result{isErr: res.IsError}
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			out.text += tc.Text + "\n"
		}
	}
	if res.StructuredContent != nil {
		if out.data, err = json.Marshal(res.StructuredContent); err != nil {
			e.t.Fatal(err)
		}
	}
	return out
}

// ok calls a tool that must succeed and decodes its structured output into v.
func (e *env) ok(tool string, args map[string]any, v any) result {
	e.t.Helper()
	r := e.call(tool, args)
	if r.isErr {
		e.t.Fatalf("%s failed: %s", tool, r.text)
	}
	if v != nil {
		if err := json.Unmarshal(r.data, v); err != nil {
			e.t.Fatalf("%s: decode %s: %v", tool, r.data, err)
		}
	}
	return r
}

// denied calls a tool that must be refused with a reason containing want.
func (e *env) denied(tool string, args map[string]any, want string) {
	e.t.Helper()
	r := e.call(tool, args)
	if !r.isErr {
		e.t.Fatalf("%s succeeded, want refusal containing %q", tool, want)
	}
	if !strings.Contains(r.text, want) {
		e.t.Fatalf("%s refused with %q, want reason containing %q", tool, r.text, want)
	}
}

type messageList struct {
	Messages []mail.MessageSummary `json:"messages"`
	Errors   []mail.AccountError   `json:"errors"`
}

func (e *env) folder(name string) []mail.MessageSummary {
	e.t.Helper()
	var list messageList
	e.ok("list_messages", map[string]any{"account": e.account.ID, "folder": name}, &list)
	return list.Messages
}

func TestReadTools(t *testing.T) {
	e := newEnv(t)

	accounts := e.ok("list_accounts", nil, nil)
	if !strings.Contains(string(accounts.data), `"id":"work"`) {
		t.Fatalf("list_accounts = %s, want account id work", accounts.data)
	}
	if strings.Contains(string(accounts.data)+accounts.text, testPassword) {
		t.Fatal("list_accounts leaked the account password")
	}

	inbox := e.folder("INBOX")
	if len(inbox) != 2 || inbox[0].Subject != "Invoice" || inbox[1].Subject != "Quarterly numbers" {
		t.Fatalf("INBOX = %+v, want Invoice then Quarterly numbers", inbox)
	}
	if !inbox[0].Unread || inbox[0].From[0] != "Mallory, Eve <eve@evil.test>" {
		t.Fatalf("summary = %+v, want unread from Mallory, Eve", inbox[0])
	}

	var got struct {
		Message mail.MessageDetail `json:"message"`
	}
	e.ok("get_message", map[string]any{"account": e.account.ID, "uid": inbox[0].UID}, &got)
	body := got.Message.Body
	if !strings.Contains(body, "Pay now") || strings.Contains(body, "steal") || strings.Contains(body, "color:red") || strings.Contains(body, "\x1b") {
		t.Fatalf("HTML body not reduced to safe text: %q", body)
	}
	if !strings.HasPrefix(body, "<<<UNTRUSTED_EMAIL_DATA_") {
		t.Fatalf("body is not framed as untrusted: %q", body)
	}
	if len(got.Message.Attachments) != 1 || got.Message.Attachments[0].Filename != "notes.txt" {
		t.Fatalf("attachments = %+v, want notes.txt", got.Message.Attachments)
	}
	if e.folder("INBOX")[0].Unread != true {
		t.Fatal("get_message marked the message as read")
	}

	att := e.ok("get_attachment", map[string]any{"account": e.account.ID, "uid": inbox[0].UID, "index": 0}, nil)
	if !strings.Contains(att.text, "attached notes") {
		t.Fatalf("attachment text = %q", att.text)
	}

	var found messageList
	e.ok("search_messages", map[string]any{"subject": "Quarterly"}, &found)
	if len(found.Messages) != 1 || found.Messages[0].AccountID != "work" || len(found.Errors) != 0 {
		t.Fatalf("cross-account search = %+v", found)
	}

	var thread struct {
		Messages []mail.MessageDetail `json:"messages"`
	}
	e.ok("get_thread", map[string]any{"account": e.account.ID, "uid": inbox[1].UID}, &thread)
	if len(thread.Messages) != 1 || thread.Messages[0].Subject != "Quarterly numbers" {
		t.Fatalf("thread = %+v, want only the anchor message", thread.Messages)
	}

	e.denied("list_folders", map[string]any{"account": "nope"}, "unknown account")
}

func TestSendPolicy(t *testing.T) {
	e := newEnv(t)
	id := e.account.ID

	e.denied("send_email", map[string]any{
		"account": id, "to": []string{"outsider@evil.test"}, "subject": "hi", "body": "x",
	}, "not in account allowlist")
	// A reply's recipient comes from the message itself and is held to the same rule.
	e.denied("reply_email", map[string]any{"account": id, "uid": 2, "body": "paid"}, "not in account allowlist")
	e.denied("send_email", map[string]any{
		"account": id, "to": []string{"bob@example.com"}, "subject": "hi\r\nBcc: outsider@evil.test", "body": "x",
	}, "must not contain CR")
	if sent := e.smtp.messages(); len(sent) != 0 {
		t.Fatalf("refused sends reached the SMTP server: %+v", sent)
	}

	longLine := strings.Repeat("word ", 400) // 2000 bytes on one line
	e.ok("send_email", map[string]any{
		"account": id, "to": []string{"Bob <bob@example.com>"}, "bcc": []string{"carol@example.com"},
		"subject": "Zażółć", "body": longLine,
	}, nil)
	e.ok("reply_email", map[string]any{"account": id, "uid": 1, "body": "Thanks Alice"}, nil)

	sent := e.smtp.messages()
	if len(sent) != 2 {
		t.Fatalf("SMTP server got %d messages, want 2", len(sent))
	}
	first := sent[0]
	if first.from != testEmail || strings.Join(first.to, ",") != "bob@example.com,carol@example.com" {
		t.Fatalf("envelope = %s -> %v", first.from, first.to)
	}
	if strings.Contains(first.data, "carol@example.com") {
		t.Fatal("Bcc recipient appears in the message headers")
	}
	for line := range strings.SplitSeq(first.data, "\r\n") {
		if len(line) > 998 {
			t.Fatalf("message has a %d-byte line, SMTP allows 998", len(line))
		}
	}
	reply := sent[1]
	if strings.Join(reply.to, ",") != "alice@example.com" ||
		!strings.Contains(reply.data, "In-Reply-To: <m1@example.com>") ||
		!strings.Contains(reply.data, "Subject: Re: Quarterly numbers") {
		t.Fatalf("reply = %v\n%s", reply.to, reply.data)
	}
	if got := e.folder("Sent"); len(got) != 2 {
		t.Fatalf("Sent holds %d messages, want 2", len(got))
	}

	e.denied("send_email", map[string]any{
		"account": id, "to": []string{"bob@example.com"}, "subject": "third", "body": "x",
	}, "rate limit")

	// Lowering the permission, as the TUI does, takes effect on the next call.
	acc := e.account
	acc.Policy.PermissionMode = vault.PermReadDraft
	if err := e.store.UpdateAccount(acc); err != nil {
		t.Fatal(err)
	}
	e.denied("send_email", map[string]any{
		"account": id, "to": []string{"bob@example.com"}, "subject": "x", "body": "x",
	}, "permission policy")
	e.denied("mark_messages", map[string]any{"account": id, "uids": []int{1}, "read": true}, "permission policy")
	e.ok("save_draft", map[string]any{"account": id, "to": []string{"anyone@evil.test"}, "subject": "Draft", "body": "later"}, nil)
	if drafts := e.folder("Drafts"); len(drafts) != 1 || !drafts[0].Draft || drafts[0].Subject != "Draft" {
		t.Fatalf("Drafts = %+v", drafts)
	}

	if _, err := e.store.ToggleAccount(id); err != nil {
		t.Fatal(err)
	}
	e.denied("list_messages", map[string]any{"account": id}, "disabled")
}

func TestOrganizeTools(t *testing.T) {
	e := newEnv(t)
	id := e.account.ID

	e.ok("mark_messages", map[string]any{"account": id, "uids": []int{1}, "read": true, "flagged": true}, nil)
	for _, m := range e.folder("INBOX") {
		if m.UID == 1 && (m.Unread || !m.Flagged) {
			t.Fatalf("message 1 = %+v, want read and flagged", m)
		}
	}

	e.ok("move_messages", map[string]any{"account": id, "uids": []int{1}, "dest_folder": "Archive"}, nil)
	if got := e.folder("Archive"); len(got) != 1 || got[0].Subject != "Quarterly numbers" {
		t.Fatalf("Archive = %+v", got)
	}

	e.denied("delete_messages", map[string]any{"account": id, "uids": []int{2}, "permanent": true}, "permanent delete is disabled")
	e.ok("delete_messages", map[string]any{"account": id, "uids": []int{2}}, nil)
	if inbox, trash := e.folder("INBOX"), e.folder("Trash"); len(inbox) != 0 || len(trash) != 1 {
		t.Fatalf("after delete: INBOX %d, Trash %d; want 0 and 1", len(inbox), len(trash))
	}

	acc := e.account
	acc.Policy.AllowPermanentDelete = true
	if err := e.store.UpdateAccount(acc); err != nil {
		t.Fatal(err)
	}
	e.ok("delete_messages", map[string]any{"account": id, "folder": "Trash", "uids": []uint32{e.folder("Trash")[0].UID}, "permanent": true}, nil)
	if trash := e.folder("Trash"); len(trash) != 0 {
		t.Fatalf("Trash still holds %d messages after permanent delete", len(trash))
	}
}

func TestVaultAndAuditAtRest(t *testing.T) {
	e := newEnv(t)
	e.ok("list_messages", map[string]any{"account": e.account.ID}, nil)
	e.denied("send_email", map[string]any{
		"account": e.account.ID, "to": []string{"outsider@evil.test"}, "subject": "hi", "body": "x",
	}, "allowlist")

	raw, err := os.ReadFile(e.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{testPassword, testEmail, "127.0.0.1"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("vault file contains %q in the clear", secret)
		}
	}
	if info, _ := os.Stat(e.vaultPath); info.Mode().Perm() != 0o600 {
		t.Fatalf("vault mode = %04o, want 0600", info.Mode().Perm())
	}
	if _, err := vault.Open(e.vaultPath, []byte("wrong passphrase!"), vault.UnlockSourceInteractive); !errors.Is(err, mazecrypto.ErrDecryptionFailed) {
		t.Fatalf("open with wrong passphrase: %v, want ErrDecryptionFailed", err)
	}
	tampered := bytes.Clone(raw)
	tampered[10] ^= 1 // a KDF parameter in the authenticated header
	bad := filepath.Join(t.TempDir(), "vault.enc")
	if err := os.WriteFile(bad, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Open(bad, []byte("correct horse battery"), vault.UnlockSourceInteractive); err == nil {
		t.Fatal("vault with a modified header opened")
	}

	entries, err := security.ReadRecentAuditEntries(e.auditPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Allowed || entries[0].Tool != "send_email" || !entries[1].Allowed {
		t.Fatalf("audit entries (newest first) = %+v, want denied send then allowed list", entries)
	}
	log, _ := os.ReadFile(e.auditPath)
	if bytes.Contains(log, []byte("outsider@evil.test")) {
		t.Fatal("audit log records full recipient addresses")
	}
	if n, intact, err := security.VerifyAuditLog(e.auditPath); n != 2 || !intact || err != nil {
		t.Fatalf("verify = %d, %v, %v; want 2 intact entries", n, intact, err)
	}
	if err := os.WriteFile(e.auditPath, bytes.Replace(log, []byte(`"allowed":false`), []byte(`"allowed":true`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, intact, _ := security.VerifyAuditLog(e.auditPath); intact {
		t.Fatal("edited audit log still verifies")
	}
}

func TestTLSIsVerifiedByDefault(t *testing.T) {
	e := newEnv(t)
	strict := e.account
	strict.AllowInsecureLocalTLS = false
	if res := mail.TestConnection(context.Background(), strict); res.IMAPOK || res.SMTPOK {
		t.Fatalf("self-signed servers accepted without the loopback opt-in: %+v", res)
	}
	strict.AllowInsecureLocalTLS = true
	strict.IMAP.Host = "mail.example.com"
	if err := strict.Validate(); err == nil {
		t.Fatal("insecure TLS accepted for a non-loopback host")
	}
}

func TestHTTPTransportAuth(t *testing.T) {
	e := newEnv(t)
	srv := httptest.NewServer(e.svc.HTTPHandler())
	defer srv.Close()

	const initialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`
	post := func(headers map[string]string) int {
		req, err := http.NewRequest(http.MethodPost, srv.URL+mcpserver.EndpointPath, strings.NewReader(initialize))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	token := e.store.Snapshot().HTTP.BearerToken
	if code := post(nil); code != http.StatusUnauthorized {
		t.Fatalf("no token: status %d, want 401", code)
	}
	if code := post(map[string]string{"Authorization": "Bearer " + token + "x"}); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: status %d, want 401", code)
	}
	if code := post(map[string]string{"Authorization": "Bearer " + token}); code != http.StatusOK {
		t.Fatalf("valid token: status %d, want 200", code)
	}
	if code := post(map[string]string{"Authorization": "Bearer " + token, "Origin": "https://evil.test", "Sec-Fetch-Site": "cross-site"}); code != http.StatusForbidden {
		t.Fatalf("cross-site browser request: status %d, want 403", code)
	}

	rotated, err := e.store.RotateHTTPToken()
	if err != nil {
		t.Fatal(err)
	}
	if code := post(map[string]string{"Authorization": "Bearer " + token}); code != http.StatusUnauthorized {
		t.Fatalf("old token after rotation: status %d, want 401", code)
	}
	if code := post(map[string]string{"Authorization": "Bearer " + rotated}); code != http.StatusOK {
		t.Fatalf("rotated token: status %d, want 200", code)
	}

	if ln, err := e.svc.ListenHTTP("0.0.0.0:0"); err == nil || !strings.Contains(err.Error(), "loopback-only") {
		if ln != nil {
			ln.Close()
		}
		t.Fatalf("ListenHTTP on 0.0.0.0: %v, want loopback-only refusal", err)
	}
}

func TestGranularPermissions(t *testing.T) {
	e := newEnv(t)
	id := e.account.ID

	// 1. UnlistedDraft saves unlisted recipients to Drafts without hitting SMTP or burning send quota,
	//    while always-allowed recipients still send and BlockedRecipients still hard-denies.
	acc := e.account
	acc.Policy.PermissionMode = vault.PermFull
	acc.Policy.AllowedRecipients = []string{"@example.com"}
	acc.Policy.BlockedRecipients = []string{"blocked@example.com"}
	acc.Policy.UnlistedRecipients = vault.UnlistedDraft
	acc.Policy.MaxSendsPerHour = 1
	if err := e.store.UpdateAccount(acc); err != nil {
		t.Fatal(err)
	}

	// Blocked wins over AllowedRecipients AND over UnlistedDraft (even when mixed with an unlisted address).
	e.denied("send_email", map[string]any{
		"account": id, "to": []string{"outsider@evil.test", "blocked@example.com"}, "subject": "no", "body": "x",
	}, "blocked by account denylist")

	// Unlisted recipient downgrades to Drafts and preserves send quota.
	var draftRes struct {
		Status string `json:"status"`
		Folder string `json:"folder"`
	}
	e.ok("send_email", map[string]any{
		"account": id, "to": []string{"stranger@other.test"}, "subject": "Needs review", "body": "hello",
	}, &draftRes)
	if draftRes.Status != "saved_as_draft" || draftRes.Folder != "Drafts" {
		t.Fatalf("unlisted draft result = %+v, want saved_as_draft in Drafts", draftRes)
	}
	if len(e.smtp.messages()) != 0 {
		t.Fatalf("unlisted draft hit SMTP: %+v", e.smtp.messages())
	}
	if drafts := e.folder("Drafts"); len(drafts) != 1 || drafts[0].Subject != "Needs review" {
		t.Fatalf("Drafts = %+v, want Needs review", drafts)
	}

	// Reply to an unlisted sender also downgrades to Drafts.
	e.ok("reply_email", map[string]any{
		"account": id, "uid": 2, "body": "reply draft",
	}, &draftRes)
	if draftRes.Status != "saved_as_draft" {
		t.Fatalf("unlisted reply = %+v, want saved_as_draft", draftRes)
	}

	// Always-allowed recipient still sends directly (quota wasn't burned by drafts).
	var sentRes struct {
		Status string `json:"status"`
	}
	e.ok("send_email", map[string]any{
		"account": id, "to": []string{"bob@example.com"}, "subject": "Direct", "body": "hi",
	}, &sentRes)
	if sentRes.Status != "sent" || len(e.smtp.messages()) != 1 {
		t.Fatalf("direct send = %+v, smtp=%d", sentRes, len(e.smtp.messages()))
	}

	// 2. UnlistedDeny with empty AllowedRecipients blocks all sends.
	acc.Policy.AllowedRecipients = nil
	acc.Policy.BlockedRecipients = nil
	acc.Policy.UnlistedRecipients = vault.UnlistedDeny
	acc.Policy.MaxSendsPerHour = 10
	if err := e.store.UpdateAccount(acc); err != nil {
		t.Fatal(err)
	}
	e.denied("send_email", map[string]any{
		"account": id, "to": []string{"bob@example.com"}, "subject": "nope", "body": "x",
	}, "not in account allowlist")

	// 3. Folder restrictions (BlockedFolders hides from list_folders and blocks read/move) + BlockAttachments.
	acc.Policy.BlockedFolders = []string{"Archive"}
	acc.Policy.BlockAttachments = true
	if err := e.store.UpdateAccount(acc); err != nil {
		t.Fatal(err)
	}
	var fl struct {
		Folders []mail.Folder `json:"folders"`
	}
	e.ok("list_folders", map[string]any{"account": id}, &fl)
	for _, f := range fl.Folders {
		if strings.EqualFold(f.Name, "Archive") {
			t.Fatalf("blocked folder Archive leaked in list_folders: %+v", fl.Folders)
		}
	}
	e.denied("list_messages", map[string]any{"account": id, "folder": "Archive"}, "folder denied")
	e.denied("move_messages", map[string]any{"account": id, "folder": "INBOX", "dest_folder": "Archive", "uids": []int{1}}, "folder denied")
	e.denied("get_attachment", map[string]any{"account": id, "uid": 1, "index": 0}, "attachment downloads are disabled")

	// AllowedFolders restricts to only listed folders.
	acc.Policy.BlockedFolders = nil
	acc.Policy.AllowedFolders = []string{"INBOX"}
	if err := e.store.UpdateAccount(acc); err != nil {
		t.Fatal(err)
	}
	e.ok("list_folders", map[string]any{"account": id}, &fl)
	if len(fl.Folders) != 1 || fl.Folders[0].Name != "INBOX" {
		t.Fatalf("AllowedFolders=[INBOX] list_folders = %+v", fl.Folders)
	}
	e.denied("list_messages", map[string]any{"account": id, "folder": "Sent"}, "folder denied")
}

func TestMicrosoftAccount(t *testing.T) {
	e := newEnv(t)
	acc := e.account
	acc.ID, acc.Label, acc.Password = "", "Outlook", ""
	acc.OAuth = vault.OAuthCredentials{
		ClientID: "client", Tenant: "common",
		AccessToken: testToken, RefreshToken: "refresh-token-9034", Expiry: time.Now().Add(time.Hour),
	}
	outlook, err := e.store.AddAccount(acc)
	if err != nil {
		t.Fatal(err)
	}

	// Reading signs in to IMAP with the access token.
	var list messageList
	e.ok("list_messages", map[string]any{"account": outlook.ID}, &list)
	if len(list.Messages) != 2 {
		t.Fatalf("list_messages over XOAUTH2 returned %d messages, want 2", len(list.Messages))
	}

	// Sending takes a permission of its own from the user; without it nothing goes out.
	e.denied("send_email", map[string]any{"account": outlook.ID, "to": []string{"bob@example.com"}, "subject": "hi", "body": "x"}, "sending is not set up")
	if sent := e.smtp.messages(); len(sent) != 0 {
		t.Fatalf("a Microsoft mailbox sent over SMTP: %+v", sent)
	}

	// Agents never see the tokens.
	if r := e.ok("list_accounts", nil, nil); strings.Contains(r.text+string(r.data), testToken) || strings.Contains(r.text+string(r.data), "refresh-token") {
		t.Fatalf("list_accounts leaks a token: %s", r.data)
	}

	// Editing the account, as the TUI does, leaves its sign-in alone.
	edited := outlook
	edited.Label, edited.OAuth = "Renamed", vault.OAuthCredentials{ClientID: "client", RefreshToken: "stale"}
	if err := e.store.UpdateAccount(edited); err != nil {
		t.Fatal(err)
	}
	e.ok("list_messages", map[string]any{"account": outlook.ID}, nil)

	// A token the servers refuse is reported as a refused sign-in.
	cred := outlook.OAuth
	cred.AccessToken = "not-accepted"
	if err := e.store.UpdateAccountTokens(outlook.ID, cred); err != nil {
		t.Fatal(err)
	}
	e.denied("list_messages", map[string]any{"account": outlook.ID}, "sign-in rejected")
}
