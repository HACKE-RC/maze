package vault

import (
	"cmp"
	"os"
	"strings"
)

// microsoftClientID is the Microsoft Entra app registration maze signs in to Microsoft with.
// It is a public client: there is no secret to go with it.
const microsoftClientID = "573b5bf2-ece8-4f91-8550-184bbb58e1a6"

// MicrosoftApp returns the app registration and tenant a new Microsoft sign-in uses.
// MAZE_MS_CLIENT_ID and MAZE_MS_TENANT replace the built-in ones.
func MicrosoftApp() OAuthCredentials {
	return OAuthCredentials{
		ClientID: cmp.Or(strings.TrimSpace(os.Getenv("MAZE_MS_CLIENT_ID")), microsoftClientID),
		Tenant:   cmp.Or(strings.TrimSpace(os.Getenv("MAZE_MS_TENANT")), "common"),
	}
}

// ProviderPreset holds a mail provider's server settings and what its user has to do on the
// provider's side before maze can sign in.
type ProviderPreset struct {
	ID          string
	Name        string
	Description string // one line for the provider list: what the user needs

	// OAuth marks a provider the user signs in to in a browser, with a code maze shows.
	// There is no password to enter.
	OAuth bool
	// Access is what agents may do with a new account of this provider unless the user picks
	// otherwise. Empty means the general default.
	Access PermissionMode

	// PasswordName names the secret the provider accepts over IMAP and SMTP, as it reads
	// inside a sentence.
	PasswordName string
	// PasswordHint describes what that secret looks like.
	PasswordHint string
	// PasswordURL is the page where the user creates it.
	PasswordURL string
	// Steps are the provider-side steps to obtain it, in order.
	Steps []string
	// Note covers the usual reason the steps cannot be followed.
	Note string
	// RejectedHelp is shown when the provider refuses the sign-in.
	RejectedHelp string
	// GroupedPassword marks providers that display the password in space-separated groups:
	// the spaces are not part of it.
	GroupedPassword bool
	// AskServers makes the wizard ask for the servers and login name: what the preset holds
	// is only a starting point.
	AskServers bool

	IMAP                  ServerEndpoint
	SMTP                  ServerEndpoint
	AllowInsecureLocalTLS bool
	DraftsFolder          string
	SentFolder            string
	TrashFolder           string
}

// Presets lists the providers offered when adding an account. The last one is the generic entry.
var Presets = []ProviderPreset{
	{
		ID:           "gmail",
		Name:         "Gmail / Google Workspace",
		Description:  "app password",
		PasswordName: "app password",
		PasswordHint: "16 letters, spaces are fine",
		PasswordURL:  "https://myaccount.google.com/apppasswords",
		Steps: []string{
			"Open the link below and sign in to the Google account.",
			"Type a name such as maze and press Create.",
			"Copy the 16-letter password. Google shows it only once.",
		},
		Note:            "Google says app passwords are not available? Turn on 2-Step Verification (Google Account → Security) and open the link again. They stay unavailable under Advanced Protection, with security-key-only 2-Step Verification, and on many work or school accounts.",
		RejectedHelp:    "Google refused the sign-in. It accepts only an app password here, never your Google password, and changing your Google password revokes the app passwords made before.",
		GroupedPassword: true,
		IMAP:            ServerEndpoint{Host: "imap.gmail.com", Port: 993, TLSMode: TLSModeImplicit},
		SMTP:            ServerEndpoint{Host: "smtp.gmail.com", Port: 465, TLSMode: TLSModeImplicit},
		DraftsFolder:    "[Gmail]/Drafts",
		SentFolder:      "[Gmail]/Sent Mail",
		TrashFolder:     "[Gmail]/Trash",
	},
	{
		ID:          "outlook",
		Name:        "Outlook / Microsoft 365",
		Description: "sign in with a code in your browser",
		OAuth:       true,
		Access:      PermFull,
		Steps: []string{
			"Enter the address of the mailbox below.",
			"maze then shows a Microsoft link and a short code. Open the link in any browser, enter the code and sign in to that mailbox.",
			"Approve the request to read your mail. maze never sees your Microsoft password.",
			"If agents may send (chosen below), maze then shows a second code. The same again, on the same link, lets it send from the mailbox.",
		},
		Note:         "Work or school mailbox? Your organisation may first have to allow IMAP for it, or approve the app.",
		RejectedHelp: "Microsoft signed you in, but its mail server refused that sign-in for the mailbox. IMAP must be turned on for the mailbox, and for a work or school mailbox the organisation must allow IMAP.",
		IMAP:         ServerEndpoint{Host: "outlook.office365.com", Port: 993, TLSMode: TLSModeImplicit},
		SMTP:         ServerEndpoint{Host: "smtp.office365.com", Port: 587, TLSMode: TLSModeStartTLS},
	},
	{
		ID:           "icloud",
		Name:         "iCloud Mail",
		Description:  "app-specific password",
		PasswordName: "app-specific password",
		PasswordHint: "xxxx-xxxx-xxxx-xxxx",
		PasswordURL:  "https://account.apple.com",
		Steps: []string{
			"Open the link below and sign in. Under Sign-In and Security, choose App-Specific Passwords.",
			"Choose Generate an app-specific password, name it maze, and copy the result.",
		},
		Note:         "No App-Specific Passwords entry? Apple shows it only when two-factor authentication is on for the Apple Account.",
		RejectedHelp: "Apple refused the sign-in. It accepts only an app-specific password here, never your Apple Account password, and changing that password revokes the app-specific ones.",
		IMAP:         ServerEndpoint{Host: "imap.mail.me.com", Port: 993, TLSMode: TLSModeImplicit},
		SMTP:         ServerEndpoint{Host: "smtp.mail.me.com", Port: 587, TLSMode: TLSModeStartTLS},
		DraftsFolder: "Drafts",
		SentFolder:   "Sent Messages",
		TrashFolder:  "Deleted Messages",
	},
	{
		ID:           "fastmail",
		Name:         "Fastmail",
		Description:  "app password; not on Basic plans",
		PasswordName: "app password",
		PasswordHint: "16 characters",
		PasswordURL:  "https://app.fastmail.com/settings/security",
		Steps: []string{
			"Open the link below (Settings → Privacy & Security).",
			"Under Connected apps & API tokens, choose Manage app passwords and access, then New app password.",
			"Leave the access on Mail, Contacts & Calendars, press Generate password, and copy it.",
		},
		Note:         "Fastmail's Basic plan has no IMAP or SMTP access, so it cannot be connected.",
		RejectedHelp: "Fastmail refused the sign-in. It accepts only an app password here, not your normal password, and Basic plans cannot use IMAP or SMTP at all.",
		IMAP:         ServerEndpoint{Host: "imap.fastmail.com", Port: 993, TLSMode: TLSModeImplicit},
		SMTP:         ServerEndpoint{Host: "smtp.fastmail.com", Port: 465, TLSMode: TLSModeImplicit},
		DraftsFolder: "Drafts",
		SentFolder:   "Sent",
		TrashFolder:  "Trash",
	},
	{
		ID:           "yahoo",
		Name:         "Yahoo Mail",
		Description:  "app password",
		PasswordName: "app password",
		PasswordHint: "16 letters, spaces are fine",
		PasswordURL:  "https://login.yahoo.com/account/security",
		Steps: []string{
			"Open the link below in a browser you normally use for Yahoo, not a private window.",
			"Under External connections, choose Create app password, name it maze, and press Generate password.",
			"Copy the password.",
		},
		Note:            "No Create app password option? Yahoo does not offer it for every account, and then the account cannot be connected.",
		RejectedHelp:    "Yahoo refused the sign-in. It accepts only an app password here, not your Yahoo password.",
		GroupedPassword: true,
		IMAP:            ServerEndpoint{Host: "imap.mail.yahoo.com", Port: 993, TLSMode: TLSModeImplicit},
		SMTP:            ServerEndpoint{Host: "smtp.mail.yahoo.com", Port: 465, TLSMode: TLSModeImplicit},
		DraftsFolder:    "Draft",
		SentFolder:      "Sent",
		TrashFolder:     "Trash",
	},
	{
		ID:           "proton-bridge",
		AskServers:   true,
		Name:         "Proton Mail (Bridge)",
		Description:  "needs Proton Mail Bridge",
		PasswordName: "Bridge password",
		PasswordHint: "from Bridge, not your Proton password",
		Steps: []string{
			"Install Proton Mail Bridge on this machine and sign in to it (needs a paid Proton plan). Without a desktop, run protonmail-bridge --cli.",
			"In Bridge, open the mailbox details of the account (in the CLI: info). It lists a username, a password and the IMAP and SMTP ports.",
			"Copy that password, and note the username and the two ports shown beside it.",
		},
		RejectedHelp:          "Bridge refused the sign-in. Use the password Bridge shows in the mailbox details, not your Proton password, and the username shown there if it differs from the address.",
		IMAP:                  ServerEndpoint{Host: "127.0.0.1", Port: 1143, TLSMode: TLSModeStartTLS},
		SMTP:                  ServerEndpoint{Host: "127.0.0.1", Port: 1025, TLSMode: TLSModeStartTLS},
		AllowInsecureLocalTLS: true,
		DraftsFolder:          "Drafts",
		SentFolder:            "Sent",
		TrashFolder:           "Trash",
	},
	{
		ID:           "custom",
		AskServers:   true,
		Name:         "Other IMAP / SMTP",
		Description:  "you enter the servers",
		PasswordName: "password",
		PasswordHint: "an app password if the provider has them",
		Steps: []string{
			"Look up your provider's IMAP and SMTP settings: server names, ports, and whether each uses TLS or STARTTLS.",
			"If the provider offers app passwords, create one for maze instead of using your main password.",
		},
		RejectedHelp: "The server refused this login name and password. Many providers want an app password, and some a login name other than the address.",
		IMAP:         ServerEndpoint{Port: 993, TLSMode: TLSModeImplicit},
		SMTP:         ServerEndpoint{Port: 587, TLSMode: TLSModeStartTLS},
		DraftsFolder: "Drafts",
		SentFolder:   "Sent",
		TrashFolder:  "Trash",
	},
}

// PresetByID looks up a preset by ID, falling back to the generic one.
func PresetByID(id string) ProviderPreset {
	for _, p := range Presets {
		if p.ID == id {
			return p
		}
	}
	return Presets[len(Presets)-1]
}

// PasswordLabel is PasswordName as a form label.
func (p ProviderPreset) PasswordLabel() string {
	if p.PasswordName == "" {
		return "Password"
	}
	return strings.ToUpper(p.PasswordName[:1]) + p.PasswordName[1:]
}
