package tui

import (
	"image/color"
	"strings"

	"charm.land/bubbles/v2/help"
	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// palette holds the Catppuccin roles the TUI uses. Mocha is the default; Latte is applied when
// the terminal reports a light background.
type palette struct {
	dark      bool
	rosewater color.Color
	mauve     color.Color
	red       color.Color
	peach     color.Color
	yellow    color.Color
	green     color.Color
	blue      color.Color
	lavender  color.Color
	text      color.Color
	subtext1  color.Color
	subtext0  color.Color
	overlay1  color.Color
	overlay0  color.Color
	surface2  color.Color
	surface1  color.Color
	surface0  color.Color
	base      color.Color
}

var (
	mochaPalette = palette{
		dark:      true,
		rosewater: lipgloss.Color("#f5e0dc"),
		mauve:     lipgloss.Color("#cba6f7"),
		red:       lipgloss.Color("#f38ba8"),
		peach:     lipgloss.Color("#fab387"),
		yellow:    lipgloss.Color("#f9e2af"),
		green:     lipgloss.Color("#a6e3a1"),
		blue:      lipgloss.Color("#89b4fa"),
		lavender:  lipgloss.Color("#b4befe"),
		text:      lipgloss.Color("#cdd6f4"),
		subtext1:  lipgloss.Color("#bac2de"),
		subtext0:  lipgloss.Color("#a6adc8"),
		overlay1:  lipgloss.Color("#7f849c"),
		overlay0:  lipgloss.Color("#6c7086"),
		surface2:  lipgloss.Color("#585b70"),
		surface1:  lipgloss.Color("#45475a"),
		surface0:  lipgloss.Color("#313244"),
		base:      lipgloss.Color("#1e1e2e"),
	}

	lattePalette = palette{
		dark:      false,
		rosewater: lipgloss.Color("#dc8a78"),
		mauve:     lipgloss.Color("#8839ef"),
		red:       lipgloss.Color("#d20f39"),
		peach:     lipgloss.Color("#fe640b"),
		yellow:    lipgloss.Color("#df8e1d"),
		green:     lipgloss.Color("#40a02b"),
		blue:      lipgloss.Color("#1e66f5"),
		lavender:  lipgloss.Color("#7287fd"),
		text:      lipgloss.Color("#4c4f69"),
		subtext1:  lipgloss.Color("#5c5f77"),
		subtext0:  lipgloss.Color("#6c6f85"),
		overlay1:  lipgloss.Color("#8c8fa1"),
		overlay0:  lipgloss.Color("#9ca0b0"),
		surface2:  lipgloss.Color("#acb0be"),
		surface1:  lipgloss.Color("#bcc0cc"),
		surface0:  lipgloss.Color("#ccd0da"),
		base:      lipgloss.Color("#eff1f5"),
	}
)

var (
	activeTheme  palette
	plainStyle   lipgloss.Style
	titleStyle   lipgloss.Style
	headingStyle lipgloss.Style
	labelStyle   lipgloss.Style
	mutedStyle   lipgloss.Style
	focusStyle   lipgloss.Style
	okStyle      lipgloss.Style
	warnStyle    lipgloss.Style
	riskStyle    lipgloss.Style
	errorStyle   lipgloss.Style
	linkStyle    lipgloss.Style
	ruleStyle    lipgloss.Style
)

func init() { applyTheme(true) }

func applyTheme(dark bool) {
	if dark {
		activeTheme = mochaPalette
	} else {
		activeTheme = lattePalette
	}
	p := activeTheme
	plainStyle = lipgloss.NewStyle().Foreground(p.text)
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(p.mauve)
	headingStyle = lipgloss.NewStyle().Bold(true).Foreground(p.text)
	labelStyle = lipgloss.NewStyle().Foreground(p.subtext0)
	mutedStyle = lipgloss.NewStyle().Foreground(p.overlay1)
	focusStyle = lipgloss.NewStyle().Bold(true).Foreground(p.mauve)
	okStyle = lipgloss.NewStyle().Foreground(p.green)
	warnStyle = lipgloss.NewStyle().Foreground(p.yellow)
	riskStyle = lipgloss.NewStyle().Foreground(p.peach)
	errorStyle = lipgloss.NewStyle().Foreground(p.red)
	linkStyle = lipgloss.NewStyle().Underline(true).Foreground(p.blue)
	ruleStyle = lipgloss.NewStyle().Foreground(p.surface1)
}

func helpStyles() help.Styles {
	p := activeTheme
	k := lipgloss.NewStyle().Foreground(p.lavender)
	d := lipgloss.NewStyle().Foreground(p.overlay1)
	s := lipgloss.NewStyle().Foreground(p.surface2)
	return help.Styles{
		Ellipsis: s, ShortKey: k, ShortDesc: d, ShortSeparator: s,
		FullKey: k, FullDesc: d, FullSeparator: s,
	}
}

func inputStyles() textinput.Styles {
	p := activeTheme
	s := textinput.DefaultStyles(p.dark)
	s.Focused.Text = lipgloss.NewStyle().Foreground(p.text)
	s.Focused.Placeholder = lipgloss.NewStyle().Foreground(p.overlay0)
	s.Blurred.Text = lipgloss.NewStyle().Foreground(p.subtext1)
	s.Blurred.Placeholder = lipgloss.NewStyle().Foreground(p.surface2)
	s.Cursor.Color = p.rosewater
	return s
}

type keyMap struct {
	Up, Down, Left, Right          key.Binding
	Next, Prev, Enter, Back        key.Binding
	Select, SignIn, SaveEnter      key.Binding // enter, with the hint a screen needs
	Perms, Add, Edit, Delete       key.Binding
	Toggle, Test, Audit, Refresh   key.Binding
	Settings, Quit, Save, Copy     key.Binding
	AddSelf, FetchFolders, Yes, No key.Binding
	CopyCode, Reauth, AllowSend    key.Binding
	TestEdit, ClearSMTP            key.Binding
}

var keys = keyMap{
	Up:           key.NewBinding(key.WithKeys("up", "k"), key.WithHelp("↑/↓", "move")),
	Down:         key.NewBinding(key.WithKeys("down", "j")),
	Left:         key.NewBinding(key.WithKeys("left"), key.WithHelp("←/→", "change")),
	Right:        key.NewBinding(key.WithKeys("right", "space")),
	Next:         key.NewBinding(key.WithKeys("tab", "down"), key.WithHelp("tab", "next")),
	Prev:         key.NewBinding(key.WithKeys("shift+tab", "up")),
	Enter:        key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "continue")),
	Select:       key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "select")),
	SignIn:       key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "sign in")),
	SaveEnter:    key.NewBinding(key.WithKeys("enter", "ctrl+s"), key.WithHelp("enter", "save")),
	Back:         key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back")),
	Perms:        key.NewBinding(key.WithKeys("enter", "p"), key.WithHelp("p", "perms")),
	Add:          key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "add")),
	Edit:         key.NewBinding(key.WithKeys("e"), key.WithHelp("e", "edit")),
	Delete:       key.NewBinding(key.WithKeys("d", "x"), key.WithHelp("d", "del")),
	Toggle:       key.NewBinding(key.WithKeys("space"), key.WithHelp("space", "on/off")),
	Test:         key.NewBinding(key.WithKeys("t"), key.WithHelp("t", "check")),
	Audit:        key.NewBinding(key.WithKeys("l"), key.WithHelp("l", "audit")),
	Refresh:      key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "refresh")),
	Settings:     key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "settings")),
	Quit:         key.NewBinding(key.WithKeys("q"), key.WithHelp("q", "quit")),
	Save:         key.NewBinding(key.WithKeys("ctrl+s"), key.WithHelp("ctrl+s", "save")),
	Copy:         key.NewBinding(key.WithKeys("ctrl+l"), key.WithHelp("ctrl+l", "copy link")),
	AddSelf:      key.NewBinding(key.WithKeys("m"), key.WithHelp("m", "add self")),
	FetchFolders: key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "fetch folders")),
	CopyCode:     key.NewBinding(key.WithKeys("c"), key.WithHelp("c", "copy code")),
	Reauth:       key.NewBinding(key.WithKeys("ctrl+r"), key.WithHelp("ctrl+r", "sign in again")),
	AllowSend:    key.NewBinding(key.WithKeys("ctrl+t"), key.WithHelp("ctrl+t", "allow sending")),
	TestEdit:     key.NewBinding(key.WithKeys("ctrl+t"), key.WithHelp("ctrl+t", "test")),
	ClearSMTP:    key.NewBinding(key.WithKeys("ctrl+x"), key.WithHelp("ctrl+x", "clear smtp pass")),
	Yes:          key.NewBinding(key.WithKeys("y"), key.WithHelp("y", "yes")),
	No:           key.NewBinding(key.WithKeys("n", "esc"), key.WithHelp("n", "no")),
}

// bindings adapts a flat list of key bindings to help.KeyMap.
type bindings []key.Binding

func (b bindings) ShortHelp() []key.Binding  { return b }
func (b bindings) FullHelp() [][]key.Binding { return [][]key.Binding{b} }

// page is what a screen draws: the title next to the app name, the body, the body line that
// must stay on screen when the body is too tall, and the key hints.
type page struct {
	title string
	body  string
	focus int
	hints bindings
}

// lines counts the lines written to b so far: the index of the line written next.
func lines(b *strings.Builder) int {
	return strings.Count(b.String(), "\n")
}

// clip cuts body to h lines, scrolling just far enough to keep line focus in view.
func clip(body string, h, focus int) string {
	all := strings.Split(strings.TrimRight(body, "\n"), "\n")
	if len(all) <= h {
		return strings.Join(all, "\n")
	}
	start := max(0, min(focus-h+2, len(all)-h))
	return strings.Join(all[start:start+h], "\n")
}

// seg is one styled piece of a list row.
type seg struct {
	text  string
	style lipgloss.Style
}

// listRow renders one list row of width cells, giving the selected row a subtle Surface0 bar
// while keeping each segment's own foreground color.
func listRow(selected bool, width int, parts ...seg) string {
	paint := func(st lipgloss.Style) lipgloss.Style {
		if selected {
			return st.Background(activeTheme.surface0)
		}
		return st
	}
	var b strings.Builder
	lead, leadStyle := "  ", plainStyle
	if selected {
		lead, leadStyle = "› ", focusStyle
	}
	b.WriteString(paint(leadStyle).Render(lead))
	used := 2
	for _, part := range parts {
		rem := width - used
		if rem <= 0 {
			break
		}
		t := fit(part.text, rem)
		b.WriteString(paint(part.style).Render(t))
		used += lipgloss.Width(t)
	}
	if selected && used < width {
		b.WriteString(lipgloss.NewStyle().Background(activeTheme.surface0).Render(strings.Repeat(" ", width-used)))
	}
	return b.String()
}

// marker starts a form line: an arrow on the focused one.
func marker(focused bool) string {
	if focused {
		return focusStyle.Render("› ")
	}
	return "  "
}

// row renders one form line.
func row(focused bool, label, value string) string {
	style := labelStyle
	if focused {
		style = focusStyle
	}
	return marker(focused) + style.Render(pad(label, 18)) + value
}

// pad truncates or right-pads s to exactly n terminal cells.
func pad(s string, n int) string {
	if lipgloss.Width(s) > n {
		s = ansi.Truncate(s, n-1, "") + "…"
	}
	return s + strings.Repeat(" ", max(0, n-lipgloss.Width(s)))
}

// fit cuts s to at most n terminal cells.
func fit(s string, n int) string {
	return ansi.Truncate(s, n, "…")
}

// field is a text input, or a fixed set of options when options is set.
type field struct {
	label   string
	input   textinput.Model
	options []string
	choice  int
}

func textField(label, value, placeholder string, secret bool) field {
	in := textinput.New()
	in.Prompt = ""
	in.Placeholder = placeholder
	in.SetStyles(inputStyles())
	in.SetWidth(44)
	if secret {
		in.EchoMode = textinput.EchoPassword
		in.EchoCharacter = '•'
	}
	in.SetValue(value)
	return field{label: label, input: in}
}

func choiceField(label string, options []string, current string) field {
	f := field{label: label, options: options}
	for i, opt := range options {
		if opt == current {
			f.choice = i
		}
	}
	return f
}

func (f *field) option() string { return f.options[f.choice] }
func (f *field) text() string   { return strings.TrimSpace(f.input.Value()) }

// render draws the field as a form line. An option field shows its current value.
func (f *field) render(focused bool) string {
	if f.options == nil {
		return row(focused, f.label, f.input.View())
	}
	value := f.option()
	if focused {
		value = focusStyle.Render("‹ "+value+" ›") + mutedStyle.Render("  ←/→")
	}
	return row(focused, f.label, value)
}

// update passes a message to the field: ←/→ change an option, anything else edits the text.
func (f *field) update(msg tea.Msg) tea.Cmd {
	if f.options == nil {
		var cmd tea.Cmd
		f.input, cmd = f.input.Update(msg)
		return cmd
	}
	if km, ok := msg.(tea.KeyPressMsg); ok {
		n := len(f.options)
		if key.Matches(km, keys.Left) {
			f.choice = (f.choice - 1 + n) % n
		} else if key.Matches(km, keys.Right) {
			f.choice = (f.choice + 1) % n
		}
	}
	return nil
}

// focusField focuses fields[idx] and blurs the rest.
func focusField(fields []field, idx int) tea.Cmd {
	var cmd tea.Cmd
	for i := range fields {
		if i == idx && fields[i].options == nil {
			cmd = fields[i].input.Focus()
		} else {
			fields[i].input.Blur()
		}
	}
	return cmd
}

// restyleFields reapplies inputStyles after a theme change (Mocha ↔ Latte).
func restyleFields(fields []field) {
	s := inputStyles()
	for i := range fields {
		if fields[i].options == nil {
			fields[i].input.SetStyles(s)
		}
	}
}
