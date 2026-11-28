package tui

import (
	"slices"
	"testing"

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
