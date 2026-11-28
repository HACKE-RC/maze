package mail

import (
	"context"
	"encoding/json"
	"errors"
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

// fakeMicrosoft stands in for the identity platform: the device code is approved on the second
// poll, refresh token "rt1" renews once, and any other refresh token counts as revoked.
func fakeMicrosoft(t *testing.T, polls, renewals *atomic.Int32) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := func(status int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(v)
		}
		form := func(name string) string { return r.PostFormValue(name) }
		if form("client_id") != "client" {
			reply(http.StatusBadRequest, map[string]string{"error": "unauthorized_client"})
			return
		}
		switch {
		case r.URL.Path == "/common/oauth2/v2.0/devicecode" && strings.Contains(form("scope"), "IMAP.AccessAsUser.All"):
			reply(http.StatusOK, map[string]any{
				"device_code": "device", "user_code": "ABCD1234",
				"verification_uri": "https://login.example/device", "expires_in": 900, "interval": 1,
			})
		case r.URL.Path != "/common/oauth2/v2.0/token":
			reply(http.StatusNotFound, map[string]string{"error": "not_found"})
		case form("grant_type") == deviceGrant && form("device_code") == "device":
			if polls.Add(1) == 1 {
				reply(http.StatusBadRequest, map[string]string{"error": "authorization_pending"})
				return
			}
			// An ID token names who signed in; its payload is {"preferred_username":"Me@Contoso.example"}.
			reply(http.StatusOK, map[string]any{
				"access_token": "at1", "refresh_token": "rt1", "expires_in": 3600,
				"id_token": "eyJhbGciOiJub25lIn0.eyJwcmVmZXJyZWRfdXNlcm5hbWUiOiJNZUBDb250b3NvLmV4YW1wbGUifQ.c2ln",
			})
		case form("grant_type") == "refresh_token" && form("refresh_token") == "rt1":
			renewals.Add(1)
			reply(http.StatusOK, map[string]any{"access_token": "at2", "refresh_token": "rt2", "expires_in": 3600})
		default:
			reply(http.StatusBadRequest, map[string]string{
				"error": "invalid_grant", "error_description": "AADSTS70000: The grant was revoked.\r\nTrace ID: 1",
			})
		}
	}))
	old := microsoftLogin
	microsoftLogin = srv.URL
	t.Cleanup(func() {
		microsoftLogin = old
		srv.Close()
	})
}

func TestMicrosoftSignInAndRenewal(t *testing.T) {
	var polls, renewals atomic.Int32
	fakeMicrosoft(t, &polls, &renewals)
	ctx := context.Background()
	app := vault.OAuthCredentials{ClientID: "client", Tenant: "common"}

	auth, err := StartDeviceAuth(ctx, app, MailboxAccess)
	if err != nil {
		t.Fatal(err)
	}
	if auth.UserCode != "ABCD1234" || auth.URL != "https://login.example/device" {
		t.Fatalf("device auth = %+v", auth)
	}
	auth.interval = time.Millisecond
	cred, err := auth.Wait(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	if cred.SignedInAs != "Me@Contoso.example" {
		t.Fatalf("signed in as %q, want the name from the ID token", cred.SignedInAs)
	}
	if cred.AccessToken != "at1" || cred.RefreshToken != "rt1" || polls.Load() != 2 {
		t.Fatalf("after %d polls: %+v, want at1/rt1 on the second", polls.Load(), cred)
	}

	path := filepath.Join(t.TempDir(), "vault.enc")
	pass := []byte("correct horse battery")
	store, err := vault.CreateWithKDF(path, pass, false, mazecrypto.KDFParams{Time: 1, Memory: 1024, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cred.Expiry = time.Now().Add(time.Minute) // inside the renewal margin
	acc, err := store.AddAccount(vault.Account{
		Label: "Outlook", Provider: "outlook", Email: "me@outlook.example", OAuth: cred, Enabled: true,
		IMAP: vault.ServerEndpoint{Host: "imap.example", Port: 993, TLSMode: vault.TLSModeImplicit},
		SMTP: vault.ServerEndpoint{Host: "smtp.example", Port: 587, TLSMode: vault.TLSModeStartTLS},
	})
	if err != nil {
		t.Fatal(err)
	}

	// A token about to expire is renewed, and a caller still holding the old one gets the
	// renewed one without a second request.
	for range 2 {
		fresh, err := FreshAccount(ctx, store, acc)
		if err != nil {
			t.Fatal(err)
		}
		if fresh.OAuth.AccessToken != "at2" {
			t.Fatalf("access token = %q, want the renewed at2", fresh.OAuth.AccessToken)
		}
	}
	if renewals.Load() != 1 {
		t.Fatalf("renewed %d times, want once", renewals.Load())
	}

	// The rotated refresh token is what the vault holds on disk.
	reopened, err := vault.Open(path, pass, vault.UnlockSourceInteractive)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if stored, _ := reopened.AccountByID(acc.ID); stored.OAuth.RefreshToken != "rt2" || stored.OAuth.AccessToken != "at2" {
		t.Fatalf("vault on disk holds %+v, want at2/rt2", stored.OAuth)
	}

	// A refresh token Microsoft has revoked asks for a new sign-in instead of retrying.
	if err := store.UpdateAccountTokens(acc.ID, vault.OAuthCredentials{ClientID: "client", Tenant: "common", RefreshToken: "revoked"}); err != nil {
		t.Fatal(err)
	}
	if _, err := FreshAccount(ctx, store, acc); !errors.Is(err, ErrSignInExpired) || strings.Contains(err.Error(), "Trace ID") {
		t.Fatalf("revoked refresh token: %v, want ErrSignInExpired without the trace lines", err)
	}
}

func TestMicrosoftSignInDeclined(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_declined"})
	}))
	defer srv.Close()
	old := microsoftLogin
	microsoftLogin = srv.URL
	defer func() { microsoftLogin = old }()

	auth := &DeviceAuth{deviceCode: "device", interval: time.Millisecond, Expires: time.Now().Add(time.Minute)}
	_, err := auth.Wait(context.Background(), vault.OAuthCredentials{ClientID: "client", Tenant: "common"})
	if err == nil || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("declined sign-in: %v, want it reported as declined", err)
	}
}
