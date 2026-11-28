// Package tui is the terminal account manager: unlock or create the vault, connect, edit, check
// and remove mail accounts, inspect the audit log, and change security settings.
package tui

import (
	"strings"

	"charm.land/bubbles/v2/help"
	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/HACKE-RC/maze/internal/vault"
)

type screen int

const (
	screenUnlock screen = iota
	screenAccounts
	screenProvider // adding: pick the provider
	screenConnect  // adding: password and address
	screenEdit
	screenPermissions
	screenDevice // a Microsoft sign-in the user finishes in a browser
	screenSettings
	screenAudit
)

// doneMsg ends a background job started with App.run. apply runs on the update loop.
type doneMsg struct {
	err    error
	status string
	apply  func(a *App) tea.Cmd
}

type keyringProbeMsg bool

type confirmState struct {
	prompt string
	yes    func(a *App) tea.Cmd
}

// App is the root Bubble Tea model.
type App struct {
	vaultPath string
	store     *vault.Store // nil until the vault is unlocked

	width, height int
	screen        screen
	keyringOK     bool
	busy          string // label of the running background job
	status        string
	statusErr     bool
	confirm       *confirmState
	spin          spinner.Model
	help          help.Model

	unlock   unlockModel
	snap     vault.VaultData
	cursor   int
	add      addModel
	edit     editModel
	perm     permModel
	device   *deviceModel
	settings settingsModel
	audit    auditModel
}

// Run starts the account manager. A nil store makes it ask for the passphrase, or create the
// vault when vaultPath does not exist yet. It returns the open store, if any, for the caller to Close.
func Run(vaultPath string, store *vault.Store) (*vault.Store, error) {
	app := &App{
		vaultPath: vaultPath,
		store:     store,
		spin:      spinner.New(spinner.WithSpinner(spinner.Dot), spinner.WithStyle(focusStyle)),
		help:      help.New(),
		unlock:    newUnlock(!vault.Exists(vaultPath)),
	}
	app.help.Styles = helpStyles()
	if store != nil {
		app.screen = screenAccounts
		app.reload()
	}
	_, err := tea.NewProgram(app).Run()
	return app.store, err
}

func (a *App) Init() tea.Cmd {
	path := a.vaultPath
	cmds := []tea.Cmd{
		tea.RequestBackgroundColor,
		func() tea.Msg { return keyringProbeMsg(vault.KeyringAvailable(path)) },
	}
	if a.store == nil {
		cmds = append(cmds, focusField(a.unlock.fields, 0))
	}
	return tea.Batch(cmds...)
}

func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width, a.height = msg.Width, msg.Height
		return a, nil

	case tea.BackgroundColorMsg:
		applyTheme(msg.IsDark())
		a.help.Styles = helpStyles()
		a.spin.Style = focusStyle
		restyleFields(a.unlock.fields)
		restyleFields(a.add.fields)
		restyleFields(a.add.perm[:])
		restyleFields(a.edit.fields[:])
		restyleFields(a.perm.fields)
		restyleFields(a.settings.pass)
		return a, nil

	case deviceDoneMsg:
		return a, a.finishDevice(msg)

	case keyringProbeMsg:
		a.keyringOK = bool(msg)
		return a, nil

	case spinner.TickMsg:
		if a.busy == "" {
			return a, nil
		}
		var cmd tea.Cmd
		a.spin, cmd = a.spin.Update(msg)
		return a, cmd

	case doneMsg:
		a.busy = ""
		if msg.err != nil {
			a.setError(msg.err)
			return a, nil
		}
		a.status, a.statusErr = msg.status, false
		if msg.apply != nil {
			return a, msg.apply(a)
		}
		return a, nil

	case tea.KeyPressMsg:
		if msg.String() == "ctrl+c" {
			return a, tea.Quit
		}
		if a.busy != "" {
			return a, nil
		}
		// Keep error messages visible while the user fixes a field; clear only notices.
		if !a.statusErr {
			a.status = ""
		}
		if a.confirm != nil {
			c := a.confirm
			a.confirm = nil
			a.clearStatus()
			if key.Matches(msg, keys.Yes) {
				return a, c.yes(a)
			}
			return a, nil
		}
	}

	switch a.screen {
	case screenUnlock:
		return a, a.updateUnlock(msg)
	case screenAccounts:
		return a, a.updateAccounts(msg)
	case screenProvider:
		return a, a.updateProvider(msg)
	case screenConnect:
		return a, a.updateConnect(msg)
	case screenEdit:
		return a, a.updateEdit(msg)
	case screenPermissions:
		return a, a.updatePermissions(msg)
	case screenDevice:
		return a, a.updateDevice(msg)
	case screenSettings:
		return a, a.updateSettings(msg)
	case screenAudit:
		return a, a.updateAudit(msg)
	}
	return a, nil
}

// View draws the app name, a subtle rule, the page body, and below it the status and key hints.
func (a *App) View() tea.View {
	w, h := 80, 24 // until the terminal reports its size
	if a.width > 0 {
		w, h = a.width, a.height
	}
	width := max(30, min(w-4, 92))
	a.help.SetWidth(width)

	var p page
	switch a.screen {
	case screenUnlock:
		p = a.viewUnlock(width)
	case screenAccounts:
		p = a.viewAccounts(width)
	case screenProvider:
		p = a.viewProvider(width)
	case screenConnect:
		p = a.viewConnect(width)
	case screenEdit:
		p = a.viewEdit(width)
	case screenPermissions:
		p = a.viewPermissions(width)
	case screenDevice:
		p = a.viewDevice(width)
	case screenSettings:
		p = a.viewSettings(width)
	case screenAudit:
		p = a.viewAudit(width)
	}

	var footer []string
	hints := p.hints
	switch {
	case a.busy != "":
		footer, hints = append(footer, a.spin.View()+" "+a.busy), nil
	case a.confirm != nil:
		footer, hints = append(footer, warnStyle.Width(width).Render(a.confirm.prompt)), bindings{keys.Yes, keys.No}
	case a.status != "":
		style := okStyle
		if a.statusErr {
			style = errorStyle
		}
		footer = append(footer, style.Width(width).Render(a.status))
	}
	footer = append(footer, a.help.View(hints))
	foot := strings.Join(footer, "\n")

	header := titleStyle.Render("maze") + mutedStyle.Render("  "+p.title) + "\n" +
		ruleStyle.Render(strings.Repeat("─", width))
	bodyHeight := max(3, h-6-lipgloss.Height(foot)) // padding, 2-line header, two gaps
	body := lipgloss.NewStyle().Height(bodyHeight).MaxWidth(width).Render(clip(p.body, bodyHeight, p.focus))

	v := tea.NewView(lipgloss.NewStyle().Padding(1, 2).Render(header + "\n\n" + body + "\n\n" + foot))
	v.AltScreen = true
	v.WindowTitle = "maze"
	v.BackgroundColor = activeTheme.base
	v.ForegroundColor = activeTheme.text
	return v
}

// run starts fn in the background, showing label next to a spinner until it returns.
func (a *App) run(label string, fn func() doneMsg) tea.Cmd {
	a.clearStatus()
	a.busy = label
	return tea.Batch(a.spin.Tick, func() tea.Msg { return fn() })
}

func (a *App) gotoScreen(s screen) {
	a.screen = s
	a.clearStatus()
}

func (a *App) clearStatus() {
	a.status, a.statusErr = "", false
}

func (a *App) setError(err error) {
	a.status, a.statusErr = err.Error(), true
}

// reload refreshes the cached vault snapshot after a change.
func (a *App) reload() {
	a.snap = a.store.Snapshot()
	a.cursor = max(0, min(a.cursor, len(a.snap.Accounts)-1))
}

func reloadApply(a *App) tea.Cmd {
	a.reload()
	return nil
}
