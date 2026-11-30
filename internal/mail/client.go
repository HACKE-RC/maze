package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"github.com/HACKE-RC/maze/internal/vault"
)

const (
	defaultDialTimeout = 15 * time.Second
	defaultOpTimeout   = 30 * time.Second
)

// ErrSignInRejected marks a server that was reached and refused the login name or password,
// as opposed to a network or TLS failure.
var ErrSignInRejected = errors.New("sign-in rejected")

// tlsConfigFor builds a strict TLS 1.2+ config. InsecureSkipVerify is allowed ONLY for loopback hosts when explicitly opted in.
func tlsConfigFor(ep vault.ServerEndpoint, allowInsecureLocal bool) (*tls.Config, error) {
	insecure := false
	if allowInsecureLocal {
		if !vault.IsLoopbackHost(ep.Host) {
			return nil, fmt.Errorf("refusing insecure TLS for non-loopback host %q", ep.Host)
		}
		insecure = true
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         ep.Host,
		InsecureSkipVerify: insecure, //nolint:gosec // gated strictly to loopback hosts above
	}, nil
}

// NotConnectedReply is in the answer of Outlook.com when it accepts an OAuth token but opens
// no mailbox for it. With a mailbox that works otherwise, that happens on some of its front
// ends, and a new connection usually lands on one that connects.
const NotConnectedReply = "authenticated but not connected"

// dialIMAP connects and signs in to the account's IMAP server.
func dialIMAP(ctx context.Context, acc vault.Account) (*imapclient.Client, error) {
	for attempt := 1; ; attempt++ {
		c, err := dialIMAPOnce(ctx, acc)
		if err == nil || attempt == 4 || ctx.Err() != nil || !strings.Contains(err.Error(), NotConnectedReply) {
			return c, err
		}
	}
}

func dialIMAPOnce(ctx context.Context, acc vault.Account) (*imapclient.Client, error) {
	addr := net.JoinHostPort(acc.IMAP.Host, strconv.Itoa(acc.IMAP.Port))
	tlsCfg, err := tlsConfigFor(acc.IMAP, acc.AllowInsecureLocalTLS)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{Timeout: defaultDialTimeout}
	if dl, ok := ctx.Deadline(); ok {
		dialer.Deadline = dl
	}

	// imapclient has no per-command timeout: the connection deadline bounds the whole operation.
	deadline := time.Now().Add(defaultOpTimeout)
	if dl, ok := ctx.Deadline(); ok {
		deadline = dl
	}

	var c *imapclient.Client
	switch acc.IMAP.TLSMode {
	case vault.TLSModeImplicit:
		rawConn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
		if err != nil {
			return nil, fmt.Errorf("imap dial TLS %s: %w", addr, err)
		}
		_ = rawConn.SetDeadline(deadline)
		c = imapclient.New(rawConn, nil)
	case vault.TLSModeStartTLS:
		rawConn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("imap dial %s: %w", addr, err)
		}
		_ = rawConn.SetDeadline(deadline)
		c, err = imapclient.NewStartTLS(rawConn, &imapclient.Options{TLSConfig: tlsCfg})
		if err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("imap STARTTLS %s: %w", addr, err)
		}
	default:
		return nil, fmt.Errorf("unsupported IMAP TLS mode %q", acc.IMAP.TLSMode)
	}

	if acc.UsesOAuth() {
		err = c.Authenticate(xoauth2{acc.Username, acc.OAuth.AccessToken})
	} else {
		err = c.Login(acc.Username, acc.Password).Wait()
	}
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("%w by %s: %v", ErrSignInRejected, acc.IMAP.Host, err)
	}
	return c, nil
}

func closeIMAP(c *imapclient.Client) {
	if c == nil {
		return
	}
	_ = c.Logout().Wait()
	_ = c.Close()
}

func dialSMTP(ctx context.Context, acc vault.Account) (*smtp.Client, error) {
	addr := net.JoinHostPort(acc.SMTP.Host, strconv.Itoa(acc.SMTP.Port))
	tlsCfg, err := tlsConfigFor(acc.SMTP, acc.AllowInsecureLocalTLS)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{Timeout: defaultDialTimeout}
	if dl, ok := ctx.Deadline(); ok {
		dialer.Deadline = dl
	}

	var c *smtp.Client
	switch acc.SMTP.TLSMode {
	case vault.TLSModeImplicit:
		rawConn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
		if err != nil {
			return nil, fmt.Errorf("smtp dial TLS %s: %w", addr, err)
		}
		c = smtp.NewClient(rawConn)
	case vault.TLSModeStartTLS:
		rawConn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("smtp dial %s: %w", addr, err)
		}
		c, err = smtp.NewClientStartTLS(rawConn, tlsCfg)
		if err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("smtp STARTTLS %s: %w", addr, err)
		}
	default:
		return nil, fmt.Errorf("unsupported SMTP TLS mode %q", acc.SMTP.TLSMode)
	}
	c.CommandTimeout = defaultOpTimeout
	c.SubmissionTimeout = 2 * defaultOpTimeout

	user, pass := acc.EffectiveSMTPUsername(), acc.EffectiveSMTPPassword()
	auth := sasl.NewPlainClient("", user, pass)
	if err := c.Auth(auth); err != nil {
		// Fallback to SASL LOGIN for providers that advertise LOGIN only.
		loginAuth := sasl.NewLoginClient(user, pass)
		if loginErr := c.Auth(loginAuth); loginErr != nil {
			_ = c.Close()
			return nil, fmt.Errorf("%w by %s: %v", ErrSignInRejected, acc.SMTP.Host, err)
		}
	}
	return c, nil
}

// TestConnection verifies connectivity and authentication of the account's servers: IMAP, and
// SMTP unless the account sends through Microsoft Graph, which FreshSender checks.
func TestConnection(ctx context.Context, acc vault.Account) ConnectionTestResult {
	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	var res ConnectionTestResult

	if ic, err := dialIMAP(ctx, acc); err != nil {
		res.IMAPError = err.Error()
		res.IMAPRejected = errors.Is(err, ErrSignInRejected)
	} else {
		res.IMAPOK = true
		closeIMAP(ic)
	}

	if acc.UsesOAuth() {
		res.SMTPOK = true
		return res
	}

	if sc, err := dialSMTP(ctx, acc); err != nil {
		res.SMTPError = err.Error()
		res.SMTPRejected = errors.Is(err, ErrSignInRejected)
	} else {
		res.SMTPOK = true
		_ = sc.Quit()
	}

	return res
}
