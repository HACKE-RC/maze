package tui

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	"github.com/HACKE-RC/maze/internal/security"
	"github.com/HACKE-RC/maze/internal/vault"
)

const auditViewLimit = 50

// auditModel shows recent agent calls and the hash-chain verification result.
type auditModel struct {
	loaded    bool
	entries   []security.AuditEntry
	total     int
	intact    bool
	verifyErr error
	cursor    int
}

func (a *App) loadAudit() tea.Cmd {
	path := vault.DefaultAuditPath(a.vaultPath)
	return a.run("Reading audit log…", func() doneMsg {
		entries, err := security.ReadRecentAuditEntries(path, auditViewLimit)
		if err != nil {
			return doneMsg{err: err}
		}
		total, intact, vErr := security.VerifyAuditLog(path)
		return doneMsg{apply: func(a *App) tea.Cmd {
			a.audit = auditModel{
				loaded:    true,
				entries:   entries,
				total:     total,
				intact:    intact,
				verifyErr: vErr,
			}
			return nil
		}}
	})
}

func (a *App) updateAudit(msg tea.Msg) tea.Cmd {
	km, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return nil
	}
	au := &a.audit
	switch {
	case key.Matches(km, keys.Back, keys.Quit):
		a.gotoScreen(screenAccounts)
	case key.Matches(km, keys.Refresh):
		return a.loadAudit()
	case key.Matches(km, keys.Up):
		au.cursor = max(0, au.cursor-1)
	case key.Matches(km, keys.Down):
		if len(au.entries) > 0 {
			au.cursor = min(len(au.entries)-1, au.cursor+1)
		}
	}
	return nil
}

func (a *App) viewAudit(width int) page {
	au := &a.audit
	if !au.loaded {
		return page{title: "audit", body: mutedStyle.Render("Loading…"), hints: bindings{keys.Back}}
	}

	var b strings.Builder
	switch {
	case !au.intact || au.verifyErr != nil:
		b.WriteString(errorStyle.Width(width).Render(fmt.Sprintf("✗ Audit log damaged after %d entries: %v", au.total, au.verifyErr)) + "\n\n")
	case au.total == 0:
		b.WriteString(mutedStyle.Render("No agent calls recorded yet.") + "\n")
		b.WriteString(mutedStyle.Render(vault.DefaultAuditPath(a.vaultPath)))
		return page{title: "audit", body: b.String(), hints: bindings{keys.Refresh, keys.Back}}
	default:
		summary := fmt.Sprintf("✓ %d entries · hash chain intact", au.total)
		if au.total > len(au.entries) {
			summary += fmt.Sprintf(" (latest %d)", len(au.entries))
		}
		b.WriteString(okStyle.Render(summary) + "\n\n")
	}

	focus := 0
	for i, e := range au.entries {
		if i == au.cursor {
			focus = lines(&b)
		}
		verdict, vStyle := "allow ", okStyle
		if !e.Allowed {
			verdict, vStyle = "DENY  ", errorStyle
		}
		toolStyle := plainStyle
		if i == au.cursor {
			toolStyle = focusStyle
		}
		extra, extraStyle := e.TargetSummary, mutedStyle
		if !e.Allowed && e.DenyReason != "" {
			extra, extraStyle = e.DenyReason, riskStyle
		}
		b.WriteString(listRow(i == au.cursor, width,
			seg{e.Timestamp.Local().Format("15:04:05") + "  ", mutedStyle},
			seg{verdict, vStyle},
			seg{pad(e.Tool, 17), toolStyle},
			seg{pad(e.AccountID, 15), labelStyle},
			seg{extra, extraStyle},
		) + "\n")
	}

	if len(au.entries) > 0 {
		sel := au.entries[au.cursor]
		detail := fmt.Sprintf("%s · %s · %s", sel.Timestamp.Local().Format("2006-01-02 15:04:05"), sel.Transport, sel.Action)
		if sel.TargetSummary != "" {
			detail += " · " + sel.TargetSummary
		}
		if sel.DenyReason != "" {
			detail += " · " + sel.DenyReason
		}
		b.WriteString("\n" + mutedStyle.Width(width).Render("  "+detail))
	}

	return page{
		title: "audit",
		body:  b.String(),
		focus: focus,
		hints: bindings{keys.Up, keys.Refresh, keys.Back},
	}
}
