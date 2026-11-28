package live

import (
	"fmt"
	"io"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"server-analytic/internal/engine/events"
	"server-analytic/internal/i18n"
	rs "server-analytic/pkg/reportschema"
)

var sevColor = map[string]string{
	rs.SeverityCritical: "#ff3b30", rs.SeverityHigh: "#ff9500", rs.SeverityMedium: "#ffcc00",
	rs.SeverityLow: "#34c759", rs.SeverityInfo: "#8e8e93",
}

type model struct {
	order   []string
	domains map[string]events.DomainProgress
	counts  rs.SeverityCounts
	elapsed time.Duration
	start   time.Time
	width   int
	styles  map[string]lipgloss.Style
	dim     lipgloss.Style
	done    bool
	// progreso global (specs/003, US1)
	percent int
	eta     *int64
	current string
}

type evMsg events.Event
type quitMsg struct{}

func (m model) Init() tea.Cmd { return nil }

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = v.Width
	case quitMsg:
		m.done = true
		return m, tea.Quit
	case evMsg:
		e := events.Event(v)
		switch e.Type {
		case events.FindingType:
			if e.Finding != nil {
				m.counts.Add(e.Finding.Severity)
				if e.LiveVisible {
					line := FindingLine(e.Finding)
					if st, ok := m.styles[e.Finding.Severity]; ok {
						sev := "[" + i18n.SeverityLabel(e.Finding.Severity) + "]"
						line = st.Render(sev) + strings.TrimPrefix(line, sev)
					}
					return m, tea.Println(line)
				}
			}
		case events.Warning:
			return m, tea.Println(m.dim.Render("AVISO: " + e.Message))
		case events.Progress:
			m.domains = e.Domains
			m.counts = e.Counts
			m.elapsed = time.Duration(e.ElapsedMS) * time.Millisecond
			if e.Percent > m.percent {
				m.percent = e.Percent
			}
			m.eta = e.EtaMS
			m.current = e.CurrentDomain
		case events.DomainStarted, events.DomainFinished:
			if m.domains == nil {
				m.domains = map[string]events.DomainProgress{}
			}
			p := m.domains[e.Domain]
			if e.Type == events.DomainStarted {
				p.Status = rs.DomainRunning
			} else {
				p.Status = e.Status
			}
			m.domains[e.Domain] = p
		}
	}
	return m, nil
}

func (m model) View() string {
	if m.done {
		return ""
	}
	var parts []string
	for _, d := range m.order {
		p := m.domains[d]
		icon := "·"
		switch p.Status {
		case rs.DomainRunning:
			icon = "⟳"
		case rs.DomainDone:
			icon = "✓"
		case rs.DomainPartial:
			icon = "⚠"
		case rs.DomainFailed:
			icon = "✗"
		case rs.DomainSkipped, rs.DomainNotApplicable:
			icon = "–"
		}
		s := icon + " " + i18n.DomainLabel(d)
		if p.Status == rs.DomainRunning && p.ItemsDone > 0 {
			if p.ItemsTotal != nil && *p.ItemsTotal > 0 {
				s += fmt.Sprintf(" %d/%d", p.ItemsDone, *p.ItemsTotal)
			} else {
				s += fmt.Sprintf(" %d", p.ItemsDone)
			}
		}
		parts = append(parts, s)
	}
	w := m.width
	if w <= 0 {
		w = 100
	}
	sep := strings.Repeat("─", min(w, 100))
	line := wrap(parts, w)
	c := m.counts
	counts := fmt.Sprintf("%s %d · %s %d · %s %d · %s %d · %s %d",
		m.styles[rs.SeverityCritical].Render("Críticas"), c.Critical, m.styles[rs.SeverityHigh].Render("Altas"), c.High,
		m.styles[rs.SeverityMedium].Render("Medias"), c.Medium, m.styles[rs.SeverityLow].Render("Bajas"), c.Low, m.dim.Render("Info"), c.Info)
	elapsed := m.elapsed
	if elapsed == 0 {
		elapsed = time.Since(m.start)
	}
	return sep + "\n" + line + "\n" + counts + "   ⏱ " + Clock(elapsed) + "\n" + m.progressBar() + "\n"
}

// progressBar dibuja "[████░░░░] 63%  00:02:14 transcurrido · ~1m20s restantes · Malware",
// adaptada al ancho de la terminal; con menos de 40 columnas solo "63% · ~1m20s".
func (m model) progressBar() string {
	w := m.width
	if w <= 0 {
		w = 100
	}
	elapsed := m.elapsed
	if elapsed == 0 && !m.start.IsZero() {
		elapsed = time.Since(m.start)
	}
	pct := fmt.Sprintf("%d%%", m.percent)
	left := i18n.T("live.bar_estimating")
	short := ""
	if m.eta != nil {
		left = i18n.T("live.bar_left", ShortDuration(time.Duration(*m.eta)*time.Millisecond))
		short = " · ~" + ShortDuration(time.Duration(*m.eta)*time.Millisecond)
	}
	if w < 40 {
		return pct + short
	}
	info := "  " + i18n.T("live.bar_elapsed", Clock(elapsed)) + " · " + left
	if m.current != "" {
		info += " · " + i18n.DomainLabel(m.current)
	}
	barW := w - lipgloss.Width(info) - len(pct) - 4
	if barW > 40 {
		barW = 40
	}
	if barW < 10 {
		// Sin espacio para todo: se sacrifica el área en curso y luego el transcurrido.
		info = "  " + left
		barW = w - lipgloss.Width(info) - len(pct) - 4
		if barW < 5 {
			return pct + short
		}
	}
	filled := barW * m.percent / 100
	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", barW-filled) + "] " + pct + info
}

func wrap(parts []string, width int) string {
	var lines []string
	cur := ""
	for _, p := range parts {
		if cur != "" && lipgloss.Width(cur)+2+lipgloss.Width(p) > width {
			lines = append(lines, cur)
			cur = ""
		}
		if cur != "" {
			cur += "  "
		}
		cur += p
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return strings.Join(lines, "\n")
}

// TUI es la interfaz interactiva en vivo.
type TUI struct {
	p    *tea.Program
	done chan struct{}
}

// NewTUI crea la TUI. order es el orden de los dominios del panel.
func NewTUI(out io.Writer, order []string, noColor bool) *TUI {
	r := lipgloss.NewRenderer(out)
	if noColor {
		r.SetColorProfile(termenv.Ascii)
	}
	styles := map[string]lipgloss.Style{}
	for s, c := range sevColor {
		styles[s] = r.NewStyle().Foreground(lipgloss.Color(c)).Bold(s == rs.SeverityCritical || s == rs.SeverityHigh)
	}
	m := model{order: order, styles: styles, dim: r.NewStyle().Foreground(lipgloss.Color("#8e8e93")), start: time.Now(), domains: map[string]events.DomainProgress{}}
	p := tea.NewProgram(m, tea.WithOutput(out), tea.WithInput(nil), tea.WithoutSignalHandler())
	return &TUI{p: p, done: make(chan struct{})}
}

// Start lanza la TUI en segundo plano.
func (t *TUI) Start() {
	go func() {
		defer close(t.done)
		_, _ = t.p.Run()
	}()
}

// Handle envía un evento a la TUI.
func (t *TUI) Handle(e events.Event) { t.p.Send(evMsg(e)) }

// Stop cierra la TUI y espera a que libere la pantalla.
func (t *TUI) Stop() {
	t.p.Send(quitMsg{})
	select {
	case <-t.done:
	case <-time.After(2 * time.Second):
		t.p.Kill()
	}
}
