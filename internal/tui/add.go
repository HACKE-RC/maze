package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	netmail "net/mail"
	"slices"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/HACKE-RC/maze/internal/mail"
	"github.com/HACKE-RC/maze/internal/vault"
)

// Credential fields of the connect screen. A provider the user signs in to in the browser has
// only the address and name. The others also have a login name, the servers, and an outgoing
// login; the IMAP server is shown only where the preset is a starting point (AskServers).
const (
	addPassword = iota
	addEmail
	addName
	addLogin
	addServers // first of six, see serverFields: IMAP, then SMTP
)

// Outgoing login fields, after the servers. Empty, they fall back to the login name and password.
const (
	addSMTPUser = addServers + 6 + iota
	addSMTPPassword
)

// Permission fields of the connect screen, below the credentials.
const (
	permMode   = iota // what agents may do with the mailbox
	permAllow         // recipients agents may always send to
	permOthers        // what happens to mail for anyone else
)

// addModel connects a mailbox on two screens: the provider, then what to do there, the
// password and address, and what agents may do. It signs in before it saves.
type addModel struct {
	provider int      // index in vault.Presets
	fields   []field  // credentials
	perm     [3]field // see permMode
	focus    int      // index into visible()
}

func (m *addModel) preset() vault.ProviderPreset { return vault.Presets[m.provider] }

// field returns the credential field at an index of the layout above. A provider the user
// signs in to in the browser has no password field, which moves the others up by one.
func (m *addModel) field(i int) *field {
	if m.preset().OAuth {
		i--
	}
	return &m.fields[i]
}

func (m *addModel) access() vault.PermissionMode {
	return vault.PermissionMode(m.perm[permMode].option())
}

// visible lists the fields on screen: the credentials, then what agents may do. A preset's
// fixed IMAP server stays off screen, and the rules for recipients matter only when agents
// may send.
func (m *addModel) visible() []*field {
	p := m.preset()
	v := make([]*field, 0, len(m.fields)+len(m.perm))
	for i := range m.fields {
		if !p.OAuth && !p.AskServers && i >= addServers && i < addServers+3 {
			continue
		}
		v = append(v, &m.fields[i])
	}
	v = append(v, &m.perm[permMode])
	if m.access() == vault.PermFull {
		v = append(v, &m.perm[permAllow], &m.perm[permOthers])
	}
	return v
}

// setFocus moves the focus to the i-th visible field, wrapping around.
func (m *addModel) setFocus(i int) tea.Cmd {
	vis := m.visible()
	m.focus = (i + len(vis)) % len(vis)
	var cmd tea.Cmd
	for j, f := range vis {
		switch {
		case f.options != nil:
		case j == m.focus:
			cmd = f.input.Focus()
		default:
			f.input.Blur()
		}
	}
	return cmd
}

// start builds the fields for the chosen provider and focuses the first.
func (m *addModel) start() tea.Cmd {
	p := m.preset()
	m.fields = nil
	if !p.OAuth {
		m.fields = append(m.fields, textField(p.PasswordLabel(), "", p.PasswordHint, true))
	}
	m.fields = append(m.fields,
		textField("Email address", "", "you@example.com", false),
		textField("Name", "", "optional, e.g. Work", false),
	)
	if !p.OAuth {
		servers := serverFields(p.IMAP, p.SMTP)
		m.fields = append(m.fields, textField("Login name", "", "if not the email address", false))
		m.fields = append(m.fields, servers[:]...)
		m.fields = append(m.fields,
			textField("SMTP username", "", "same as incoming login", false),
			textField("SMTP password", "", smtpPasswordPlaceholder(false, false), true),
		)
	}

	policy := vault.DefaultAccountPolicy()
	modes := make([]string, len(vault.AllPermissionModes))
	for i, mode := range vault.AllPermissionModes {
		modes[i] = string(mode)
	}
	others := make([]string, len(vault.AllUnlistedActions))
	for i, action := range vault.AllUnlistedActions {
		others[i] = string(action)
	}
	m.perm = [3]field{
		choiceField("Agents may", modes, string(cmp.Or(p.Access, policy.PermissionMode))),
		textField("Always allow", "", "nobody yet, e.g. boss@x.com, @company.com", false),
		choiceField("Everyone else", others, string(policy.UnlistedRecipients)),
	}
	return m.setFocus(0)
}

// account builds the account from the fields. For a provider with a browser sign-in it still
// lacks the tokens that sign-in yields.
func (m *addModel) account() (vault.Account, error) {
	p := m.preset()
	acc := vault.Account{
		Provider:              p.ID,
		IMAP:                  p.IMAP,
		SMTP:                  p.SMTP,
		AllowInsecureLocalTLS: p.AllowInsecureLocalTLS,
		DraftsFolder:          p.DraftsFolder,
		SentFolder:            p.SentFolder,
		TrashFolder:           p.TrashFolder,
		Enabled:               true,
		Policy:                vault.DefaultAccountPolicy(),
	}
	if !p.OAuth {
		acc.Password = cleanPassword(p, m.field(addPassword).input.Value())
		if acc.Password == "" {
			return acc, fmt.Errorf("Paste the %s first.", p.PasswordName)
		}
	}
	acc.Email = m.field(addEmail).text()
	if acc.Email == "" {
		return acc, errors.New("Enter the email address.")
	}
	acc.Label = cmp.Or(m.field(addName).text(), acc.Email)

	acc.Policy.PermissionMode = m.access()
	if acc.Policy.PermissionMode == vault.PermFull {
		rules, err := recipientRules(m.perm[permAllow].text())
		if err != nil {
			return acc, fmt.Errorf("Always allow: %w", err)
		}
		acc.Policy.AllowedRecipients = rules
		acc.Policy.UnlistedRecipients = vault.UnlistedRecipientAction(m.perm[permOthers].option())
	}

	if p.OAuth {
		if _, err := netmail.ParseAddress(acc.Email); err != nil {
			return acc, fmt.Errorf("%q is not an email address.", acc.Email)
		}
		acc.OAuth = vault.MicrosoftApp()
		return acc, nil
	}
	acc.Username = m.field(addLogin).text() // empty means "same as the email address"
	var err error
	if p.AskServers {
		if acc.IMAP, err = readEndpoint(m.fields[addServers : addServers+3]); err != nil {
			return acc, err
		}
	}
	if acc.SMTP, err = readEndpoint(m.fields[addServers+3 : addServers+6]); err != nil {
		return acc, err
	}
	acc.SMTPUsername = m.field(addSMTPUser).text() // empty means "same as the login name"
	acc.SMTPPassword = cleanSMTPPassword(p, acc, m.field(addSMTPPassword).input.Value())
	return acc, acc.Validate()
}

// recipientRules reads a comma-separated list of addresses and @domains.
func recipientRules(typed string) ([]string, error) {
	var rules []string
	for part := range strings.SplitSeq(typed, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		rule, err := vault.NormalizeRecipientRule(part)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// cleanPassword removes what a paste adds around a password and, for providers that show it in
// groups, the spaces between them.
func cleanPassword(p vault.ProviderPreset, typed string) string {
	if p.GroupedPassword {
		return strings.Join(strings.Fields(typed), "")
	}
	return strings.TrimSpace(typed)
}

// serverFields builds the six fields of an IMAP and SMTP server pair.
func serverFields(imap, smtp vault.ServerEndpoint) [6]field {
	security := []string{string(vault.TLSModeImplicit), string(vault.TLSModeStartTLS)}
	return [6]field{
		textField("IMAP server", imap.Host, "imap.example.com", false),
		textField("IMAP port", strconv.Itoa(imap.Port), "993", false),
		choiceField("IMAP security", security, string(imap.TLSMode)),
		textField("SMTP server", smtp.Host, "smtp.example.com", false),
		textField("SMTP port", strconv.Itoa(smtp.Port), "587", false),
		choiceField("SMTP security", security, string(smtp.TLSMode)),
	}
}

// readEndpoint reads a host/port/TLS triple built by serverFields.
func readEndpoint(f []field) (vault.ServerEndpoint, error) {
	host, port, security := &f[0], &f[1], &f[2]
	if host.text() == "" {
		return vault.ServerEndpoint{}, fmt.Errorf("Enter the %s.", host.label)
	}
	n, err := strconv.Atoi(port.text())
	if err != nil || n < 1 || n > 65535 {
		return vault.ServerEndpoint{}, fmt.Errorf("%s must be a number from 1 to 65535.", port.label)
	}
	return vault.ServerEndpoint{Host: host.text(), Port: n, TLSMode: vault.TLSMode(security.option())}, nil
}

func (a *App) updateProvider(msg tea.Msg) tea.Cmd {
	m := &a.add
	km, ok := msg.(tea.KeyPressMsg)
	switch {
	case !ok:
	case key.Matches(km, keys.Back):
		a.gotoScreen(screenAccounts)
	case key.Matches(km, keys.Up):
		m.provider = max(0, m.provider-1)
	case key.Matches(km, keys.Down):
		m.provider = min(len(vault.Presets)-1, m.provider+1)
	case key.Matches(km, keys.Enter):
		a.gotoScreen(screenConnect)
		return m.start()
	}
	return nil
}

func (a *App) updateConnect(msg tea.Msg) tea.Cmd {
	m := &a.add
	if km, ok := msg.(tea.KeyPressMsg); ok {
		switch {
		case key.Matches(km, keys.Back):
			m.fields = nil // drops the typed passwords
			a.gotoScreen(screenProvider)
			return nil
		case key.Matches(km, keys.Copy):
			return a.copyLink(m.preset())
		case key.Matches(km, keys.Enter):
			if m.focus < len(m.visible())-1 {
				return m.setFocus(m.focus + 1)
			}
			return a.connect()
		case key.Matches(km, keys.Next):
			return m.setFocus(m.focus + 1)
		case key.Matches(km, keys.Prev):
			return m.setFocus(m.focus - 1)
		}
	}
	return m.visible()[m.focus].update(msg)
}

// connect signs in to the mailbox, through Microsoft first where the provider wants that, and
// saves the account only when the mail servers accept the sign-in.
func (a *App) connect() tea.Cmd {
	acc, err := a.add.account()
	if err != nil {
		a.setError(err)
		return nil
	}
	preset := a.add.preset()
	if !preset.OAuth {
		return a.addAccount(acc, preset)
	}
	return a.signInMicrosoft(acc.Email, acc.OAuth, mail.MailboxAccess, func(a *App, cred vault.OAuthCredentials) tea.Cmd {
		acc, err := signedIn(acc, cred)
		if err != nil {
			a.setError(err)
			return nil
		}
		return a.addAccount(acc, preset)
	})
}

// signedIn completes an account with the outcome of a Microsoft sign-in. The mail servers want
// the name Microsoft knows the user by as the login name; it can differ from the address.
func signedIn(acc vault.Account, cred vault.OAuthCredentials) (vault.Account, error) {
	acc.OAuth = cred
	acc.Username = cred.SignedInAs // empty falls back to the address
	return acc, acc.Validate()
}

// addAccount signs in to the mail servers and saves the account when both accept it. When only
// reading works, the user decides whether to keep the mailbox without sending.
func (a *App) addAccount(acc vault.Account, preset vault.ProviderPreset) tea.Cmd {
	store := a.store
	first := len(a.snap.Accounts) == 0
	return a.run("Signing in as "+acc.Email+"…", func() doneMsg {
		ctx := context.Background()
		res := mail.TestConnection(ctx, acc)
		if res.IMAPRejected && acc.UsesOAuth() && !strings.EqualFold(acc.Username, acc.Email) {
			// The mail server may know the mailbox by its address, not by the sign-in name.
			byAddress := acc
			byAddress.Username = acc.Email
			if again := mail.TestConnection(ctx, byAddress); again.OK() {
				acc, res = byAddress, again
			}
		}
		if res.OK() {
			return saveNewAccount(store, acc, first, "")
		}
		problem := signInError(preset, acc, res)
		if !res.IMAPOK {
			return doneMsg{err: problem}
		}
		return doneMsg{apply: func(a *App) tea.Cmd {
			a.confirm = &confirmState{
				prompt: problem.Error() + "\nKeep the mailbox for reading and drafts, without sending?",
				yes: func(a *App) tea.Cmd {
					return a.run("Saving…", func() doneMsg {
						return saveNewAccount(store, acc, first, " Sending does not work yet: e changes the SMTP settings, t checks again.")
					})
				},
			}
			return nil
		}}
	})
}

// saveNewAccount stores a new account and returns to the account list with it selected. For a
// Microsoft mailbox that agents may send from, it goes on to ask Microsoft for that.
func saveNewAccount(store *vault.Store, acc vault.Account, first bool, note string) doneMsg {
	saved, err := store.AddAccount(acc)
	if err != nil {
		return doneMsg{err: err}
	}
	policy := saved.Policy
	status := fmt.Sprintf("Connected %s. Agents may %s.", saved.Label, describeMode(policy.PermissionMode))
	switch {
	case policy.PermissionMode == vault.PermFull && len(policy.AllowedRecipients) == 0 && policy.EffectiveUnlistedAction() == vault.UnlistedDeny:
		status += " No recipient is allowed yet: enter, then Always allow."
	case first:
		status += " Press enter for permissions, or s for the agent command."
	default:
		status += " Press enter for permissions."
	}
	if saved.UsesOAuth() && !strings.EqualFold(saved.Username, saved.Email) {
		status += " Microsoft knows this mailbox as " + saved.Username + "."
	}
	return doneMsg{
		status: status + note,
		apply: func(a *App) tea.Cmd {
			a.add = addModel{}
			a.screen = screenAccounts
			a.reload()
			a.cursor = max(0, slices.IndexFunc(a.snap.Accounts, func(x vault.Account) bool { return x.ID == saved.ID }))
			if saved.UsesOAuth() && policy.PermissionMode == vault.PermFull {
				// Microsoft approves sending separately: ask for it straight away.
				return a.allowSending(saved)
			}
			return nil
		},
	}
}

// copyLink puts the provider's password page on the clipboard of the user's terminal, which is
// where their browser is when maze runs over SSH.
func (a *App) copyLink(p vault.ProviderPreset) tea.Cmd {
	if p.PasswordURL == "" {
		return nil
	}
	return a.copy("Link", p.PasswordURL)
}

// copy puts text on the clipboard of the user's terminal.
func (a *App) copy(what, text string) tea.Cmd {
	a.status, a.statusErr = what+" copied. If nothing arrives, your terminal blocks clipboard access: select it instead.", false
	return tea.SetClipboard(text)
}

// notConnectedHelp explains the Outlook.com reply mail.NotConnectedReply.
const notConnectedHelp = "Microsoft accepted the sign-in but opened no mailbox for it. Either this Microsoft account has no Outlook mailbox of its own, or IMAP is off for it (Outlook.com: Settings → Mail → Forwarding and IMAP → Let devices and apps use IMAP), or Microsoft's mail servers are failing, as they do at times: trying again later can help."

// signInError turns a failed connection test into what the user can do about it.
func signInError(p vault.ProviderPreset, acc vault.Account, res mail.ConnectionTestResult) error {
	details, rejected := "", p.RejectedHelp
	if acc.UsesOAuth() {
		details = "\n" + mail.SignInDetails(acc)
		if strings.Contains(res.IMAPError, mail.NotConnectedReply) {
			rejected = notConnectedHelp
		}
	}
	switch {
	case res.IMAPRejected:
		return fmt.Errorf("%s%s\nServer reply: %s", rejected, details, res.IMAPError)
	case res.SMTPRejected:
		if acc.HasCustomSMTPCredentials() {
			return fmt.Errorf("Reading mail works, but the sending server (%s) refused the SMTP credentials.\nServer reply: %s", acc.SMTP.Host, res.SMTPError)
		}
		if acc.SMTP.Host != p.SMTP.Host {
			return fmt.Errorf("Reading mail works, but the sending server %s refused the login name and password used for reading. If it has a login of its own, enter it as SMTP username and SMTP password.\nServer reply: %s", acc.SMTP.Host, res.SMTPError)
		}
		return fmt.Errorf("Reading mail works, but the sending server refused the same sign-in. %s%s\nServer reply: %s", p.RejectedHelp, details, res.SMTPError)
	case !res.IMAPOK:
		return fmt.Errorf("Could not connect to %s:%d (%s). Check the server name, port and security.\n%s",
			acc.IMAP.Host, acc.IMAP.Port, acc.IMAP.TLSMode, res.IMAPError)
	default:
		return fmt.Errorf("Reading mail works, but the sending server %s:%d (%s) could not be reached.\n%s",
			acc.SMTP.Host, acc.SMTP.Port, acc.SMTP.TLSMode, res.SMTPError)
	}
}

// link renders the provider's password page as a clickable link.
func link(p vault.ProviderPreset) string {
	return linkStyle.Hyperlink(p.PasswordURL).Render(p.PasswordURL)
}

func (a *App) viewProvider(width int) page {
	m := &a.add
	var b strings.Builder
	b.WriteString(headingStyle.Render("Where is the mailbox?") + "\n\n")
	for i, p := range vault.Presets {
		nameStyle := plainStyle
		if i == m.provider {
			nameStyle = focusStyle
		}
		b.WriteString(listRow(i == m.provider, width,
			seg{pad(p.Name, 28), nameStyle},
			seg{p.Description, mutedStyle},
		) + "\n")
	}
	return page{title: "add", body: b.String(), focus: 2 + m.provider, hints: bindings{keys.Up, keys.Select, keys.Back}}
}

func (a *App) viewConnect(width int) page {
	m := &a.add
	p := m.preset()
	var b strings.Builder
	b.WriteString(headingStyle.Render(p.Name) + "\n\n")
	for i, step := range p.Steps {
		number := mutedStyle.Render(fmt.Sprintf("%d. ", i+1))
		b.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, number, lipgloss.NewStyle().Width(width-3).Render(step)) + "\n")
	}
	if p.PasswordURL != "" {
		b.WriteString("   " + link(p) + "\n")
	}
	if p.Note != "" {
		b.WriteString("\n" + mutedStyle.Width(width).Render(p.Note) + "\n")
	}
	b.WriteString("\n")

	focus := 0
	vis := m.visible()
	for i, f := range vis {
		if f == &m.perm[permMode] {
			b.WriteString("\n")
		}
		if i == m.focus {
			focus = lines(&b)
		}
		line := f.render(i == m.focus)
		switch f {
		case &m.perm[permMode]:
			line += mutedStyle.Render("  " + describeMode(m.access()))
		case &m.perm[permOthers]:
			line += mutedStyle.Render("  " + describeUnlisted(vault.UnlistedRecipientAction(f.option())))
		}
		b.WriteString(fit(line, width) + "\n")
	}

	hints := bindings{keys.Next}
	if vis[m.focus].options != nil {
		hints = append(hints, keys.Left)
	}
	hints = append(hints, keys.SignIn)
	if p.PasswordURL != "" {
		hints = append(hints, keys.Copy)
	}
	return page{title: "add", body: b.String(), focus: focus, hints: append(hints, keys.Back)}
}
