package mail

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mazecrypto "github.com/HACKE-RC/maze/internal/crypto"
	"github.com/HACKE-RC/maze/internal/vault"
)

// fakeGraph stands in for Microsoft Graph: it accepts a message sent with the token "at2" and
// passes its decoded MIME on.
func fakeGraph(t *testing.T) <-chan string {
	t.Helper()
	sent := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		raw, err := base64.StdEncoding.DecodeString(string(body))
		switch {
		case r.URL.Path != "/v1.0/me/sendMail" || r.Header.Get("Content-Type") != "text/plain" || err != nil:
			w.WriteHeader(http.StatusBadRequest)
		case r.Header.Get("Authorization") != "Bearer at2":
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{
				"code": "InvalidAuthenticationToken", "message": "Access token has expired or is not yet valid.",
			}})
		default:
			sent <- string(raw)
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	old := microsoftGraph
	microsoftGraph = srv.URL
	t.Cleanup(func() {
		microsoftGraph = old
		srv.Close()
	})
	return sent
}

func TestMicrosoftSendsThroughGraph(t *testing.T) {
	var polls, renewals atomic.Int32
	fakeMicrosoft(t, &polls, &renewals)
	sent := fakeGraph(t)
	ctx := context.Background()

	store, err := vault.CreateWithKDF(filepath.Join(t.TempDir(), "vault.enc"), []byte("correct horse battery"), false,
		mazecrypto.KDFParams{Time: 1, Memory: 1024, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	app := vault.OAuthCredentials{ClientID: "client", Tenant: "common"}
	mailbox := app
	mailbox.AccessToken, mailbox.RefreshToken, mailbox.Expiry = "imap", "imap-refresh", time.Now().Add(time.Hour)
	acc, err := store.AddAccount(vault.Account{
		Label: "Outlook", Provider: "outlook", Email: "me@outlook.example", OAuth: mailbox, Enabled: true,
		IMAP: vault.ServerEndpoint{Host: "imap.example", Port: 993, TLSMode: vault.TLSModeImplicit},
		SMTP: vault.ServerEndpoint{Host: "smtp.example", Port: 587, TLSMode: vault.TLSModeStartTLS},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Access to the mailbox does not include sending.
	if _, err := FreshSender(ctx, store, acc); !errors.Is(err, ErrSendNotAllowed) {
		t.Fatalf("sender without the user's permission: %v, want ErrSendNotAllowed", err)
	}

	// Once the user has allowed it, the sign-in for sending is renewed on its own.
	allowed := app
	allowed.RefreshToken = "rt1"
	if err := store.UpdateSendTokens(acc.ID, allowed); err != nil {
		t.Fatal(err)
	}
	sender, err := FreshSender(ctx, store, acc)
	if err != nil {
		t.Fatal(err)
	}
	if stored, _ := store.AccountByID(acc.ID); stored.Send.RefreshToken != "rt2" || stored.OAuth.RefreshToken != "imap-refresh" {
		t.Fatalf("stored sign-ins: send %q, mailbox %q; want rt2 and the mailbox one untouched",
			stored.Send.RefreshToken, stored.OAuth.RefreshToken)
	}

	id, err := SendEmail(ctx, sender, ComposeParams{
		To: []string{"bob@example.com"}, Bcc: []string{"carol@example.com"}, Subject: "Hi", Body: "Hello Bob",
	})
	if err != nil {
		t.Fatal(err)
	}
	message := <-sent
	for _, want := range []string{"From: <me@outlook.example>", "To: <bob@example.com>", "Bcc: <carol@example.com>", "Message-ID: " + id, "Hello Bob"} {
		if !strings.Contains(message, want) {
			t.Fatalf("message given to Graph lacks %q:\n%s", want, message)
		}
	}

	// A refusal by Graph comes back with its reason.
	sender.Send.AccessToken = "stale"
	if _, err := SendEmail(ctx, sender, ComposeParams{To: []string{"bob@example.com"}, Subject: "Hi", Body: "x"}); err == nil ||
		!strings.Contains(err.Error(), "Access token has expired") {
		t.Fatalf("send with a refused token: %v, want Graph's reason", err)
	}
}
