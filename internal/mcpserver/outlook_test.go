package mcpserver_test

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/HACKE-RC/maze/internal/vault"
)

// imapNotConnected is how many of the next XOAUTH2 sign-ins the test IMAP server refuses the
// way Outlook.com does when a front end fails to open the mailbox.
var imapNotConnected atomic.Int32

func TestOutlookNotConnectedIsRetried(t *testing.T) {
	e := newEnv(t)
	acc := e.account
	acc.ID, acc.Label, acc.Password = "", "Outlook", ""
	acc.OAuth = vault.OAuthCredentials{
		ClientID: "client", Tenant: "common",
		AccessToken: testToken, RefreshToken: "refresh", Expiry: time.Now().Add(time.Hour),
	}
	outlook, err := e.store.AddAccount(acc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { imapNotConnected.Store(0) })

	// A new connection gets past front ends that do not connect.
	imapNotConnected.Store(2)
	e.ok("list_messages", map[string]any{"account": outlook.ID}, nil)

	// A mailbox that never connects is reported with the server's reply.
	imapNotConnected.Store(1000)
	e.denied("list_messages", map[string]any{"account": outlook.ID}, "authenticated but not connected")
}
