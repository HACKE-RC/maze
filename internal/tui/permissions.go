package tui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/HACKE-RC/maze/internal/mail"
	"github.com/HACKE-RC/maze/internal/vault"
)

type permView int

const (
	permMain permView = iota
	permAccess
	permList
	permPickFolders
	permSendLimits
	permOtherLimits
)

type permRow int

const (
	prAccess permRow = iota
	prAllowedRcpts
	prBlockedRcpts
	prUnlisted
	prSendLimits
	prBlockedFolders
	prAllowedFolders
	prAttachments
	prPermDelete
	prOtherLimits
	permRowCount
)

type ruleKind int

const (
	ruleAllowedRcpts ruleKind = iota
	ruleBlockedRcpts
	ruleBlockedFolders
	ruleAllowedFolders
)

// permModel configures per-account agent permissions, recipient allow/deny lists, folder
// visibility, attachment policy, and rate limits.
type permModel struct {
	acc       vault.Account
	sub       permView
	cursor    int
	subCursor int

	// Rule-list sub-view state.
	listKind  ruleKind
	listDirty bool
	adding    bool
	folders   []string // live IMAP folders fetched via f

	// Shared text fields for inline rule addition or limit editing (restyled on theme switch).
	fields []field
	focus  int
}

func newPerm(acc vault.Account) permModel {
	return permModel{acc: acc}
}

func (m *permModel) ruleSlice() *[]string {
	switch m.listKind {
	case ruleAllowedRcpts:
		return &m.acc.Policy.AllowedRecipients
	case ruleBlockedRcpts:
		return &m.acc.Policy.BlockedRecipients
	case ruleBlockedFolders:
		return &m.acc.Policy.BlockedFolders
	case ruleAllowedFolders:
		return &m.acc.Policy.AllowedFolders
	}
	return nil
}

func (m *permModel) isFolderList() bool {
	return m.listKind == ruleBlockedFolders || m.listKind == ruleAllowedFolders
}

func (m *permModel) listTitle() (title, hint, placeholder string) {
	switch m.listKind {
	case ruleAllowedRcpts:
		return "Always allow sending to",
			"Addresses or domains agents may send to directly. Exact (alice@x.com) or domain (@company.com).",
			"alice@example.com or @company.com"
	case ruleBlockedRcpts:
		return "Never send to",
			"Always blocked, even if the domain is in Always allow or Everyone else is allow/draft.",
			"all-staff@company.com or @competitor.com"
	case ruleBlockedFolders:
		return "Hidden folders",
			"Invisible to agents: blocked from listing, reading, searching, moving and deleting. Suffix /* matches subfolders.",
			"Banking or [Gmail]/Spam or Private/*"
	default:
		return "Only these folders",
			"When non-empty, agents may access only matching folders. Leave empty to allow all non-hidden folders.",
			"INBOX or Work/*"
	}
}

func (a *App) updatePermissions(msg tea.Msg) tea.Cmd {
	m := &a.perm
	switch m.sub {
	case permMain:
		return a.updatePermMain(msg)
	case permAccess:
		return a.updatePermAccess(msg)
	case permList:
		return a.updatePermList(msg)
	case permPickFolders:
		return a.updatePermPickFolders(msg)
	case permSendLimits, permOtherLimits:
		return a.updatePermLimits(msg)
	}
	return nil
}

func (a *App) savePerm(status string, next func(a *App)) tea.Cmd {
	acc := a.perm.acc
	if err := acc.Validate(); err != nil {
		a.setError(err)
		return nil
	}
	store := a.store
	return a.run("Saving permissions…", func() doneMsg {
		if err := store.UpdateAccount(acc); err != nil {
			return doneMsg{err: err}
		}
		return doneMsg{
			status: status,
			apply: func(a *App) tea.Cmd {
				a.reload()
				// Refresh local copy from vault so normalized slices match disk.
				if fresh, err := a.store.AccountByID(acc.ID); err == nil {
					a.perm.acc = fresh
				}
				if next != nil {
					next(a)
				}
				return nil
			},
		}
	})
}

func (a *App) updatePermMain(msg tea.Msg) tea.Cmd {
	km, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return nil
	}
	m := &a.perm
	switch {
	case key.Matches(km, keys.Back):
		a.perm = permModel{}
		a.gotoScreen(screenAccounts)
		return nil
	case key.Matches(km, keys.Up):
		m.cursor = max(0, m.cursor-1)
		return nil
	case key.Matches(km, keys.Down):
		m.cursor = min(int(permRowCount)-1, m.cursor+1)
		return nil
	case key.Matches(km, keys.Left):
		return a.stepPermChoice(-1)
	case key.Matches(km, keys.Right):
		if permRow(m.cursor) == prAccess || permRow(m.cursor) == prUnlisted {
			return a.stepPermChoice(1)
		}
		if km.String() == "space" {
			return a.activatePermRow()
		}
		return nil
	case key.Matches(km, keys.Enter):
		return a.activatePermRow()
	}
	return nil
}

func (a *App) stepPermChoice(delta int) tea.Cmd {
	m := &a.perm
	switch permRow(m.cursor) {
	case prAccess:
		modes := vault.AllPermissionModes
		idx := max(0, slices.Index(modes, m.acc.Policy.PermissionMode))
		m.acc.Policy.PermissionMode = modes[(idx+delta+len(modes))%len(modes)]
		return a.savePerm(accessStatus(m.acc), nil)
	case prUnlisted:
		actions := vault.AllUnlistedActions
		idx := max(0, slices.Index(actions, m.acc.Policy.EffectiveUnlistedAction()))
		m.acc.Policy.UnlistedRecipients = actions[(idx+delta+len(actions))%len(actions)]
		return a.savePerm(fmt.Sprintf("Unlisted recipients: %s.", describeUnlisted(m.acc.Policy.UnlistedRecipients)), nil)
	}
	return nil
}

func (a *App) activatePermRow() tea.Cmd {
	m := &a.perm
	a.clearStatus()
	switch permRow(m.cursor) {
	case prAccess:
		m.sub = permAccess
		m.subCursor = max(0, slices.Index(vault.AllPermissionModes, m.acc.Policy.PermissionMode))
	case prAllowedRcpts:
		m.openList(ruleAllowedRcpts)
	case prBlockedRcpts:
		m.openList(ruleBlockedRcpts)
	case prUnlisted:
		return a.stepPermChoice(1)
	case prSendLimits:
		m.sub = permSendLimits
		m.fields = []field{
			textField("Sends per hour", strconv.Itoa(m.acc.Policy.MaxSendsPerHour), "20", false),
			textField("Max recipients", strconv.Itoa(m.acc.Policy.MaxRecipientsPerMail), "10", false),
		}
		m.focus = 0
		return focusField(m.fields, 0)
	case prBlockedFolders:
		m.openList(ruleBlockedFolders)
	case prAllowedFolders:
		m.openList(ruleAllowedFolders)
	case prAttachments:
		m.acc.Policy.BlockAttachments = !m.acc.Policy.BlockAttachments
		state := "allowed"
		if m.acc.Policy.BlockAttachments {
			state = "blocked"
		}
		return a.savePerm("Attachment downloads "+state+".", nil)
	case prPermDelete:
		m.acc.Policy.AllowPermanentDelete = !m.acc.Policy.AllowPermanentDelete
		state := "off"
		if m.acc.Policy.AllowPermanentDelete {
			state = "on"
		}
		return a.savePerm("Permanent delete is "+state+".", nil)
	case prOtherLimits:
		m.sub = permOtherLimits
		m.fields = []field{
			textField("Deletes per hour", strconv.Itoa(m.acc.Policy.MaxDeletesPerHour), "50", false),
			textField("Reads per minute", strconv.Itoa(m.acc.Policy.MaxReadsPerMinute), "120", false),
		}
		m.focus = 0
		return focusField(m.fields, 0)
	}
	return nil
}

func (m *permModel) openList(kind ruleKind) {
	m.sub = permList
	m.listKind = kind
	m.subCursor = 0
	m.listDirty = false
	m.adding = false
	m.fields = nil
}

func (a *App) updatePermAccess(msg tea.Msg) tea.Cmd {
	km, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return nil
	}
	m := &a.perm
	switch {
	case key.Matches(km, keys.Back):
		m.sub = permMain
		a.clearStatus()
	case key.Matches(km, keys.Up):
		m.subCursor = max(0, m.subCursor-1)
	case key.Matches(km, keys.Down):
		m.subCursor = min(len(vault.AllPermissionModes)-1, m.subCursor+1)
	case key.Matches(km, keys.Enter):
		m.acc.Policy.PermissionMode = vault.AllPermissionModes[m.subCursor]
		return a.savePerm(accessStatus(m.acc), func(a *App) {
			a.perm.sub = permMain
		})
	}
	return nil
}

func (a *App) updatePermList(msg tea.Msg) tea.Cmd {
	m := &a.perm
	rules := m.ruleSlice()

	if m.adding {
		if km, ok := msg.(tea.KeyPressMsg); ok {
			switch {
			case key.Matches(km, keys.Back):
				m.adding = false
				m.fields = nil
				a.clearStatus()
				return nil
			case key.Matches(km, keys.Enter):
				raw := m.fields[0].text()
				added, err := m.addRules(raw)
				if err != nil {
					a.setError(err)
					return nil
				}
				m.adding = false
				m.fields = nil
				m.subCursor = max(0, len(*rules)-1)
				a.status, a.statusErr = fmt.Sprintf("Added %s.", strings.Join(added, ", ")), false
				return nil
			}
		}
		return m.fields[0].update(msg)
	}

	km, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return nil
	}
	switch {
	case key.Matches(km, keys.Back):
		if m.listDirty {
			return a.savePerm("Saved rules.", func(a *App) {
				a.perm.listDirty = false
				a.perm.sub = permMain
			})
		}
		m.sub = permMain
		a.clearStatus()
	case key.Matches(km, keys.Up):
		m.subCursor = max(0, m.subCursor-1)
	case key.Matches(km, keys.Down):
		if len(*rules) > 0 {
			m.subCursor = min(len(*rules)-1, m.subCursor+1)
		}
	case key.Matches(km, keys.Add) || (len(*rules) == 0 && key.Matches(km, keys.Enter)):
		_, _, ph := m.listTitle()
		m.adding = true
		m.fields = []field{textField("Add rule", "", ph, false)}
		a.clearStatus()
		return focusField(m.fields, 0)
	case !m.isFolderList() && key.Matches(km, keys.AddSelf):
		added, err := m.addRules(m.acc.Email)
		if err != nil {
			a.setError(err)
			return nil
		}
		m.subCursor = max(0, len(*rules)-1)
		a.status, a.statusErr = "Added "+strings.Join(added, ", ")+".", false
	case m.isFolderList() && key.Matches(km, keys.FetchFolders):
		acc, store := m.acc, a.store
		return a.run("Listing folders on "+acc.IMAP.Host+"…", func() doneMsg {
			acc, err := mail.FreshAccount(context.Background(), store, acc)
			if err != nil {
				return doneMsg{err: err}
			}
			folders, err := mail.ListFolders(context.Background(), acc)
			if err != nil {
				return doneMsg{err: err}
			}
			names := make([]string, 0, len(folders))
			for _, f := range folders {
				names = append(names, f.Name)
			}
			return doneMsg{apply: func(a *App) tea.Cmd {
				a.perm.folders = names
				a.perm.subCursor = 0
				a.perm.sub = permPickFolders
				return nil
			}}
		})
	case len(*rules) > 0 && key.Matches(km, keys.Delete):
		removed := (*rules)[m.subCursor]
		*rules = slices.Delete(*rules, m.subCursor, m.subCursor+1)
		m.subCursor = max(0, min(m.subCursor, len(*rules)-1))
		m.listDirty = true
		a.status, a.statusErr = "Removed "+removed+".", false
	}
	return nil
}

func (m *permModel) addRules(raw string) ([]string, error) {
	rules := m.ruleSlice()
	var added []string
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var norm string
		var err error
		if m.isFolderList() {
			norm, err = vault.NormalizeFolderRule(part)
		} else {
			norm, err = vault.NormalizeRecipientRule(part)
		}
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(*rules, func(x string) bool { return strings.EqualFold(x, norm) }) {
			continue
		}
		*rules = append(*rules, norm)
		added = append(added, norm)
		m.listDirty = true
	}
	if len(added) == 0 {
		if strings.TrimSpace(raw) == "" {
			if m.isFolderList() {
				return nil, errors.New("Enter a folder name.")
			}
			return nil, errors.New("Enter an email address or @domain.")
		}
		return nil, errors.New("Already in the list.")
	}
	return added, nil
}

func (a *App) updatePermPickFolders(msg tea.Msg) tea.Cmd {
	km, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return nil
	}
	m := &a.perm
	rules := m.ruleSlice()
	switch {
	case key.Matches(km, keys.Back):
		m.sub = permList
		m.subCursor = max(0, min(m.subCursor, len(*rules)-1))
		a.clearStatus()
	case key.Matches(km, keys.Up):
		m.subCursor = max(0, m.subCursor-1)
	case key.Matches(km, keys.Down):
		if len(m.folders) > 0 {
			m.subCursor = min(len(m.folders)-1, m.subCursor+1)
		}
	case len(m.folders) > 0 && key.Matches(km, keys.Enter, keys.Toggle):
		name := m.folders[m.subCursor]
		idx := slices.IndexFunc(*rules, func(x string) bool { return strings.EqualFold(x, name) })
		if idx >= 0 {
			*rules = slices.Delete(*rules, idx, idx+1)
		} else {
			*rules = append(*rules, name)
		}
		m.listDirty = true
	}
	return nil
}

func (a *App) updatePermLimits(msg tea.Msg) tea.Cmd {
	m := &a.perm
	move := func(delta int) tea.Cmd {
		m.focus = (m.focus + delta + len(m.fields)) % len(m.fields)
		return focusField(m.fields, m.focus)
	}
	if km, ok := msg.(tea.KeyPressMsg); ok {
		switch {
		case key.Matches(km, keys.Back):
			m.sub = permMain
			m.fields = nil
			a.clearStatus()
			return nil
		case key.Matches(km, keys.Next):
			return move(1)
		case key.Matches(km, keys.Prev):
			return move(-1)
		case key.Matches(km, keys.SaveEnter):
			v0, err0 := strconv.Atoi(m.fields[0].text())
			v1, err1 := strconv.Atoi(m.fields[1].text())
			if err0 != nil || v0 < 1 {
				a.setError(fmt.Errorf("%s must be a number, at least 1.", m.fields[0].label))
				return nil
			}
			if err1 != nil || v1 < 1 {
				a.setError(fmt.Errorf("%s must be a number, at least 1.", m.fields[1].label))
				return nil
			}
			if m.sub == permSendLimits {
				m.acc.Policy.MaxSendsPerHour = v0
				m.acc.Policy.MaxRecipientsPerMail = v1
			} else {
				m.acc.Policy.MaxDeletesPerHour = v0
				m.acc.Policy.MaxReadsPerMinute = v1
			}
			return a.savePerm("Saved limits.", func(a *App) {
				a.perm.sub = permMain
				a.perm.fields = nil
			})
		}
	}
	return m.fields[m.focus].update(msg)
}

func (a *App) viewPermissions(width int) page {
	m := &a.perm
	switch m.sub {
	case permAccess:
		return a.viewPermAccess(width)
	case permList:
		return a.viewPermList(width)
	case permPickFolders:
		return a.viewPermPickFolders(width)
	case permSendLimits, permOtherLimits:
		return a.viewPermLimits(width)
	}
	return a.viewPermMain(width)
}

func (a *App) viewPermMain(width int) page {
	m := &a.perm
	p := m.acc.Policy

	var b strings.Builder
	b.WriteString(headingStyle.Render(m.acc.Label) + mutedStyle.Render("  "+m.acc.Email) + "\n\n")

	focus := 0
	emit := func(r permRow, label, val string, valStyle lipgloss.Style, desc string) {
		sel := m.cursor == int(r)
		if sel {
			focus = lines(&b)
		}
		lStyle := plainStyle
		if sel {
			lStyle = focusStyle
		}
		b.WriteString(listRow(sel, width,
			seg{pad(label, 21), lStyle},
			seg{pad(val, 16), valStyle},
			seg{desc, mutedStyle},
		) + "\n")
	}

	modeStyle := okStyle
	switch p.PermissionMode {
	case vault.PermReadWrite:
		modeStyle = warnStyle
	case vault.PermFull:
		modeStyle = riskStyle
	}
	emit(prAccess, "Access", string(p.PermissionMode), modeStyle, describeMode(p.PermissionMode))

	b.WriteString("\n" + mutedStyle.Render("  Sending") + "\n")
	allowVal, allowStyle := ruleCount(p.AllowedRecipients, "none", okStyle)
	emit(prAllowedRcpts, "Always allow", allowVal, allowStyle, rulePreview(p.AllowedRecipients, "addresses or @domains agents may always email"))

	blockVal, blockStyle := ruleCount(p.BlockedRecipients, "none", riskStyle)
	emit(prBlockedRcpts, "Never allow", blockVal, blockStyle, rulePreview(p.BlockedRecipients, "always blocked, overrides domain rules"))

	unlisted := p.EffectiveUnlistedAction()
	unlistedStyle := okStyle
	switch unlisted {
	case vault.UnlistedDraft:
		unlistedStyle = warnStyle
	case vault.UnlistedAllow:
		unlistedStyle = riskStyle
	}
	emit(prUnlisted, "Everyone else", string(unlisted), unlistedStyle, describeUnlisted(unlisted))
	emit(prSendLimits, "Send limits", fmt.Sprintf("%d/hr, max %d", p.MaxSendsPerHour, p.MaxRecipientsPerMail), plainStyle, "sends per hour and max recipients per email")

	b.WriteString("\n" + mutedStyle.Render("  Reading & folders") + "\n")
	hideVal, hideStyle := ruleCount(p.BlockedFolders, "none", warnStyle)
	emit(prBlockedFolders, "Hidden folders", hideVal, hideStyle, rulePreview(p.BlockedFolders, "invisible to agents (list, read, search, move)"))

	onlyVal, onlyStyle := ruleCount(p.AllowedFolders, "all", okStyle)
	emit(prAllowedFolders, "Only folders", onlyVal, onlyStyle, rulePreview(p.AllowedFolders, "restrict agents to matching folders only"))

	attVal, attStyle := "allowed", okStyle
	if p.BlockAttachments {
		attVal, attStyle = "blocked", warnStyle
	}
	emit(prAttachments, "Attachments", attVal, attStyle, "whether agents may download attachments")

	b.WriteString("\n" + mutedStyle.Render("  Deleting & rate limits") + "\n")
	delVal, delStyle := "off", okStyle
	if p.AllowPermanentDelete {
		delVal, delStyle = "on", errorStyle
	}
	emit(prPermDelete, "Permanent delete", delVal, delStyle, "erase messages instead of moving to Trash")
	emit(prOtherLimits, "Delete & read limits", fmt.Sprintf("%d/hr, %d/min", p.MaxDeletesPerHour, p.MaxReadsPerMinute), plainStyle, "deletes per hour and reads per minute")

	hints := bindings{keys.Up, keys.Select, keys.Back}
	if permRow(m.cursor) == prAccess || permRow(m.cursor) == prUnlisted {
		hints = bindings{keys.Up, keys.Left, keys.Select, keys.Back}
	}
	return page{title: "permissions", body: b.String(), focus: focus, hints: hints}
}

func (a *App) viewPermAccess(width int) page {
	m := &a.perm
	var b strings.Builder
	b.WriteString(headingStyle.Render("What may agents do with "+m.acc.Label+"?") + "\n\n")
	for i, mode := range vault.AllPermissionModes {
		sel := i == m.subCursor
		nameStyle := plainStyle
		if sel {
			nameStyle = focusStyle
		}
		b.WriteString(listRow(sel, width,
			seg{pad(string(mode), 14), nameStyle},
			seg{describeMode(mode), mutedStyle},
		) + "\n")
	}
	b.WriteString("\n" + mutedStyle.Width(width).Render("  Tip: configure Always allow and Everyone else before enabling full access."))
	return page{title: "permissions", body: b.String(), focus: 2 + m.subCursor, hints: bindings{keys.Up, keys.Select, keys.Back}}
}

func (a *App) viewPermList(width int) page {
	m := &a.perm
	rules := *m.ruleSlice()
	title, hint, _ := m.listTitle()

	var b strings.Builder
	b.WriteString(headingStyle.Render(title) + "\n")
	b.WriteString(mutedStyle.Width(width).Render(hint) + "\n\n")

	focus := lines(&b)
	if len(rules) == 0 {
		b.WriteString(mutedStyle.Render("  No rules yet.") + "\n")
	} else {
		for i, r := range rules {
			sel := !m.adding && i == m.subCursor
			if sel {
				focus = lines(&b)
			}
			st := plainStyle
			if sel {
				st = focusStyle
			}
			b.WriteString(listRow(sel, width, seg{r, st}) + "\n")
		}
	}

	var hints bindings
	if m.adding {
		b.WriteString("\n")
		focus = lines(&b)
		b.WriteString(m.fields[0].render(true) + "\n")
		hints = bindings{keys.Enter, keys.Back}
	} else {
		hints = bindings{keys.Add}
		if m.isFolderList() {
			hints = append(hints, keys.FetchFolders)
		} else {
			hints = append(hints, keys.AddSelf)
		}
		if len(rules) > 0 {
			hints = append(hints, keys.Delete)
		}
		hints = append(hints, keys.Back)
	}
	return page{title: "permissions", body: b.String(), focus: focus, hints: hints}
}

func (a *App) viewPermPickFolders(width int) page {
	m := &a.perm
	rules := *m.ruleSlice()
	title, _, _ := m.listTitle()

	var b strings.Builder
	b.WriteString(headingStyle.Render(title+" — mailbox folders") + "\n\n")
	focus := lines(&b)
	if len(m.folders) == 0 {
		b.WriteString(mutedStyle.Render("  No folders returned by server.") + "\n")
	}
	for i, name := range m.folders {
		sel := i == m.subCursor
		if sel {
			focus = lines(&b)
		}
		checked := slices.ContainsFunc(rules, func(x string) bool { return strings.EqualFold(x, name) })
		box, boxStyle := "[ ] ", mutedStyle
		if checked {
			box, boxStyle = "[x] ", okStyle
		}
		nameStyle := plainStyle
		if sel {
			nameStyle = focusStyle
		}
		b.WriteString(listRow(sel, width, seg{box, boxStyle}, seg{name, nameStyle}) + "\n")
	}
	return page{title: "permissions", body: b.String(), focus: focus, hints: bindings{keys.Up, keys.Toggle, keys.Back}}
}

func (a *App) viewPermLimits(width int) page {
	m := &a.perm
	title := "Send limits"
	if m.sub == permOtherLimits {
		title = "Delete & read limits"
	}
	var b strings.Builder
	b.WriteString(headingStyle.Render(title+" — "+m.acc.Label) + "\n\n")
	focus := 0
	for i := range m.fields {
		if i == m.focus {
			focus = lines(&b)
		}
		b.WriteString(fit(m.fields[i].render(i == m.focus), width) + "\n")
	}
	return page{title: "permissions", body: b.String(), focus: focus, hints: bindings{keys.Next, keys.SaveEnter, keys.Back}}
}

func describeUnlisted(a vault.UnlistedRecipientAction) string {
	switch a {
	case vault.UnlistedDeny:
		return "block anyone not in Always allow"
	case vault.UnlistedDraft:
		return "save to Drafts for review instead of sending"
	case vault.UnlistedAllow:
		return "allow anyone not in Never allow"
	}
	return string(a)
}

func ruleCount(rules []string, zero string, active lipgloss.Style) (string, lipgloss.Style) {
	if len(rules) == 0 {
		return zero, mutedStyle
	}
	if len(rules) == 1 {
		return "1 rule", active
	}
	return fmt.Sprintf("%d rules", len(rules)), active
}

func rulePreview(rules []string, empty string) string {
	if len(rules) == 0 {
		return empty
	}
	if len(rules) <= 3 {
		return strings.Join(rules, ", ")
	}
	return fmt.Sprintf("%s, %s, +%d more", rules[0], rules[1], len(rules)-2)
}

// accessStatus confirms a change of access. Sending from a Microsoft mailbox also takes
// Microsoft's permission, which the edit screen of the account asks for.
func accessStatus(acc vault.Account) string {
	status := fmt.Sprintf("%s: %s.", acc.Label, describeMode(acc.Policy.PermissionMode))
	if acc.Policy.PermissionMode == vault.PermFull && !acc.SendAllowed() {
		status += " Sending also needs Microsoft's permission: esc, e, then ctrl+t."
	}
	return status
}
