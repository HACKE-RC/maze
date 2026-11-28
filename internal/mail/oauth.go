package mail

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/HACKE-RC/maze/internal/security"
	"github.com/HACKE-RC/maze/internal/vault"
)

// Microsoft mailboxes (Outlook.com and Microsoft 365): signing in with the OAuth2 device code
// flow of the Microsoft identity platform, reading over IMAP with SASL XOAUTH2, and sending
// through Microsoft Graph.

// Addresses of the identity platform and of Graph. Tests replace them.
var (
	microsoftLogin = "https://login.microsoftonline.com"
	microsoftGraph = "https://graph.microsoft.com"
)

const (
	deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

	// tokenSkew is how long before its expiry an access token is renewed.
	tokenSkew = 2 * time.Minute
)

// Access is what a Microsoft sign-in lets maze do. Microsoft issues tokens for one of its
// services at a time, so the mailbox and sending each have a sign-in of their own.
type Access int

const (
	MailboxAccess Access = iota // the mailbox, over IMAP
	SendAccess                  // sending, through Microsoft Graph
)

// scope lists what the sign-in asks for. openid and profile add an ID token, which names the
// account that signed in; offline_access adds the refresh token.
func (a Access) scope() string {
	if a == SendAccess {
		return "openid profile offline_access https://graph.microsoft.com/Mail.Send"
	}
	return "openid profile offline_access https://outlook.office.com/IMAP.AccessAsUser.All"
}

// key is where the edit screen of an account starts this sign-in.
func (a Access) key() string {
	if a == SendAccess {
		return "ctrl+t"
	}
	return "ctrl+r"
}

var (
	// ErrSignInExpired means Microsoft no longer accepts a stored sign-in: the user has to
	// sign in again.
	ErrSignInExpired = errors.New("the Microsoft sign-in has expired or was revoked")

	// ErrSendNotAllowed means the user has not let maze send from a Microsoft mailbox.
	ErrSendNotAllowed = errors.New("sending is not set up for this Microsoft mailbox")
)

var oauthHTTP = &http.Client{Timeout: 20 * time.Second}

// oauthError is an error reply of the identity platform.
type oauthError struct {
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *oauthError) Error() string {
	// The description continues with trace IDs on further lines.
	first, _, _ := strings.Cut(e.Description, "\n")
	if first = strings.TrimSpace(first); first != "" {
		return first
	}
	return e.Code
}

// microsoftPost sends a form to an OAuth2 endpoint of the app's tenant and decodes the reply.
func microsoftPost(ctx context.Context, app vault.OAuthCredentials, endpoint string, form url.Values, out any) error {
	form.Set("client_id", app.ClientID)
	target := microsoftLogin + "/" + url.PathEscape(app.Tenant) + "/oauth2/v2.0/" + endpoint
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := oauthHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("reach the Microsoft sign-in service: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read the Microsoft sign-in reply: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		failure := &oauthError{}
		if json.Unmarshal(body, failure) != nil || failure.Code == "" {
			return fmt.Errorf("the Microsoft sign-in service answered %s", resp.Status)
		}
		return failure
	}
	return json.Unmarshal(body, out)
}

// requestToken asks the token endpoint for tokens and returns cred with them filled in.
func requestToken(ctx context.Context, cred vault.OAuthCredentials, form url.Values) (vault.OAuthCredentials, error) {
	var reply struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := microsoftPost(ctx, cred, "token", form, &reply); err != nil {
		return cred, err
	}
	if reply.AccessToken == "" {
		return cred, errors.New("Microsoft returned no access token")
	}
	cred.AccessToken = reply.AccessToken
	if reply.RefreshToken != "" {
		cred.RefreshToken = reply.RefreshToken
	}
	cred.Expiry = time.Now().Add(time.Duration(reply.ExpiresIn) * time.Second).UTC()
	// The ID token came straight from Microsoft over TLS: its claims need no signature check.
	if id := jwtClaims(reply.IDToken); id != nil {
		name, _ := cmp.Or(id["preferred_username"], id["email"], id["upn"]).(string)
		cred.SignedInAs = cmp.Or(name, cred.SignedInAs)
	}
	return cred, nil
}

// DeviceAuth is a sign-in the user completes in a browser: they open URL and type UserCode.
type DeviceAuth struct {
	UserCode string
	URL      string
	Expires  time.Time

	deviceCode string
	interval   time.Duration
}

// StartDeviceAuth asks Microsoft for a code with which the user can give access to their
// mailbox to app, which holds the client ID and tenant.
func StartDeviceAuth(ctx context.Context, app vault.OAuthCredentials, access Access) (*DeviceAuth, error) {
	var reply struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
	}
	if err := microsoftPost(ctx, app, "devicecode", url.Values{"scope": {access.scope()}}, &reply); err != nil {
		return nil, fmt.Errorf("Microsoft did not start the sign-in: %w", err)
	}
	if reply.DeviceCode == "" || reply.UserCode == "" || reply.VerificationURI == "" {
		return nil, errors.New("Microsoft did not start the sign-in: its reply has no code")
	}
	return &DeviceAuth{
		UserCode:   reply.UserCode,
		URL:        reply.VerificationURI,
		Expires:    time.Now().Add(time.Duration(reply.ExpiresIn) * time.Second),
		deviceCode: reply.DeviceCode,
		interval:   time.Duration(max(reply.Interval, 1)) * time.Second,
	}, nil
}

// Wait polls until the user has finished signing in, and returns app with the tokens Microsoft
// issued. It ends early when ctx is cancelled, the user declines, or the code expires.
func (d *DeviceAuth) Wait(ctx context.Context, app vault.OAuthCredentials) (vault.OAuthCredentials, error) {
	interval := d.interval
	for {
		select {
		case <-ctx.Done():
			return app, ctx.Err()
		case <-time.After(interval):
		}
		if time.Now().After(d.Expires) {
			return app, errors.New("The code expired before the sign-in was finished. Start again.")
		}
		cred, err := requestToken(ctx, app, url.Values{"grant_type": {deviceGrant}, "device_code": {d.deviceCode}})
		var failure *oauthError
		switch {
		case err == nil && cred.RefreshToken == "":
			return app, errors.New("Microsoft signed you in but did not allow maze to stay signed in.")
		case err == nil:
			return cred, nil
		case !errors.As(err, &failure):
			return app, err
		}
		switch failure.Code {
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		case "authorization_declined":
			return app, errors.New("The sign-in was declined on the Microsoft page.")
		case "expired_token":
			return app, errors.New("The code expired before the sign-in was finished. Start again.")
		default:
			return app, fmt.Errorf("Microsoft refused the sign-in: %w", failure)
		}
	}
}

// refreshMu makes concurrent calls renew a token once instead of once each.
var refreshMu sync.Mutex

// renewed returns cred with an access token that is still valid, asking Microsoft for a new
// one with the refresh token when it is about to run out. changed reports whether it did.
func renewed(ctx context.Context, cred vault.OAuthCredentials, access Access, email string) (_ vault.OAuthCredentials, changed bool, _ error) {
	if cred.AccessToken != "" && time.Until(cred.Expiry) > tokenSkew {
		return cred, false, nil
	}
	fresh, err := requestToken(ctx, cred, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {cred.RefreshToken},
		"scope":         {access.scope()},
	})
	var failure *oauthError
	if errors.As(err, &failure) && (failure.Code == "invalid_grant" || failure.Code == "interaction_required") {
		return cred, false, fmt.Errorf("%w for %s: the user has to sign in again in maze (edit the account, %s). Microsoft said: %s",
			ErrSignInExpired, email, access.key(), failure)
	}
	if err != nil {
		return cred, false, fmt.Errorf("renew the Microsoft sign-in for %s: %w", email, err)
	}
	return fresh, true, nil
}

// FreshAccount returns acc with a mailbox access token that is still valid, renewing it and
// storing the result when it is about to run out. An account that signs in with a password is
// returned as it is.
func FreshAccount(ctx context.Context, store *vault.Store, acc vault.Account) (vault.Account, error) {
	if !acc.UsesOAuth() {
		return acc, nil
	}
	refreshMu.Lock()
	defer refreshMu.Unlock()

	// A call that held the lock before this one may have renewed the token already.
	if stored, err := store.AccountByID(acc.ID); err == nil {
		acc.OAuth = stored.OAuth
	}
	cred, changed, err := renewed(ctx, acc.OAuth, MailboxAccess, acc.Email)
	if err != nil {
		return acc, err
	}
	if changed {
		if err := store.UpdateAccountTokens(acc.ID, cred); err != nil {
			return acc, fmt.Errorf("store the renewed Microsoft sign-in: %w", err)
		}
	}
	acc.OAuth = cred
	return acc, nil
}

// FreshSender does for sending what FreshAccount does for the mailbox: it returns acc with a
// valid token for Microsoft Graph. It fails with ErrSendNotAllowed when the user has not
// given maze that access.
func FreshSender(ctx context.Context, store *vault.Store, acc vault.Account) (vault.Account, error) {
	if !acc.UsesOAuth() {
		return acc, nil
	}
	refreshMu.Lock()
	defer refreshMu.Unlock()

	if stored, err := store.AccountByID(acc.ID); err == nil {
		acc.Send = stored.Send
	}
	if !acc.SendAllowed() {
		return acc, fmt.Errorf("%w (%s): the user has to allow it in maze (edit the account, %s)",
			ErrSendNotAllowed, acc.Email, SendAccess.key())
	}
	cred, changed, err := renewed(ctx, acc.Send, SendAccess, acc.Email)
	if err != nil {
		return acc, err
	}
	if changed {
		if err := store.UpdateSendTokens(acc.ID, cred); err != nil {
			return acc, fmt.Errorf("store the renewed Microsoft sign-in: %w", err)
		}
	}
	acc.Send = cred
	return acc, nil
}

// sendViaGraph sends a message from a Microsoft mailbox through Microsoft Graph, which files
// the copy in Sent Items itself. SMTP is not used for these mailboxes: Microsoft keeps
// sign-ins to it switched off on many of them.
func sendViaGraph(ctx context.Context, acc vault.Account, p ComposeParams) (string, error) {
	// Graph takes the recipients from the headers, so Bcc has to be among them.
	raw, msgID, rcpts, err := buildRFC5322(acc.Email, p, true)
	if err != nil {
		return "", err
	}
	if len(rcpts) == 0 {
		return "", errors.New("at least one recipient (to/cc/bcc) is required")
	}

	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()
	body := strings.NewReader(base64.StdEncoding.EncodeToString(raw))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, microsoftGraph+"/v1.0/me/sendMail", body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+acc.Send.AccessToken)
	req.Header.Set("Content-Type", "text/plain") // a message in MIME format, base64-encoded
	resp, err := oauthHTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("reach Microsoft Graph: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusAccepted {
		return msgID, nil
	}

	var failure struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	_ = json.Unmarshal(reply, &failure)
	reason := security.SingleLine(cmp.Or(failure.Error.Message, failure.Error.Code, "no reason given"))
	return "", fmt.Errorf("Microsoft Graph refused to send the message (%s): %s", resp.Status, reason)
}

// xoauth2 is the client side of SASL XOAUTH2.
type xoauth2 struct {
	user, token string
}

func (x xoauth2) Start() (mech string, initial []byte, err error) {
	return "XOAUTH2", []byte("user=" + x.user + "\x01auth=Bearer " + x.token + "\x01\x01"), nil
}

// Next answers the only challenge the mechanism has: the server's description of why it
// refuses the token. An empty reply makes the server fail the command.
func (x xoauth2) Next([]byte) ([]byte, error) {
	return []byte{}, nil
}

// jwtClaims returns the claims of a JSON Web Token without verifying it, or nil for a token
// in another format.
func jwtClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return nil
	}
	return claims
}

// consumerTenant is the tenant ID of every personal Microsoft account.
const consumerTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"

// SignInDetails says who Microsoft signed in and what the access token it issued allows, to
// tell apart the reasons its mail server refuses a sign-in. It never includes a token.
func SignInDetails(acc vault.Account) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Microsoft signed you in as %s.", cmp.Or(acc.OAuth.SignedInAs, "an account it did not name"))
	if acc.OAuth.SignedInAs != "" && !strings.EqualFold(acc.OAuth.SignedInAs, acc.Email) {
		fmt.Fprintf(&b, " The mailbox address given to maze is %s.", acc.Email)
	}
	claims := jwtClaims(acc.OAuth.AccessToken)
	if claims == nil {
		b.WriteString(" Its access token cannot be read here, which is usual for personal Microsoft accounts.")
		return b.String()
	}
	kind := "a work or school account"
	if claims["tid"] == consumerTenant {
		kind = "a personal account"
	}
	scopes, _ := claims["scp"].(string)
	fmt.Fprintf(&b, " Its access token is for %v, %s, and allows: %s.", claims["aud"], kind, cmp.Or(scopes, "nothing"))
	if !strings.Contains(scopes, "IMAP.AccessAsUser.All") {
		b.WriteString(" IMAP access is missing from it.")
	}
	return b.String()
}
