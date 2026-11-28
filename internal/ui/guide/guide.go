// Package guide implementa el modo guiado: recorre el plan de acción un elemento a la vez
// con riesgo, pasos y verificación. NUNCA ejecuta comandos (Principio III).
package guide

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"server-analytic/internal/findings"
	"server-analytic/internal/i18n"
	rs "server-analytic/pkg/reportschema"
)

// State es el estado persistido del modo guiado (hallazgos revisados).
type State struct {
	Reviewed map[string]string `json:"reviewed"` // fingerprint → fecha
}

// LoadState lee el estado (o uno vacío).
func LoadState(path string) State {
	s := State{Reviewed: map[string]string{}}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &s)
		if s.Reviewed == nil {
			s.Reviewed = map[string]string{}
		}
	}
	return s
}

// Saver guarda el estado (lo implementa outfs en la CLI).
type Saver func(State) error

// Filter devuelve las acciones con severidad >= min.
func Filter(actions []findings.Action, min string) []findings.Action {
	var out []findings.Action
	for _, a := range actions {
		if rs.SeverityRank(a.Severity) >= rs.SeverityRank(min) {
			out = append(out, a)
		}
	}
	return out
}

// Render devuelve el texto de una acción (para TUI y modo texto).
func Render(i, total int, a findings.Action, reviewed bool) string {
	var b strings.Builder
	mark := ""
	if reviewed {
		mark = "  ✓ revisado"
	}
	fmt.Fprintf(&b, "[%d/%d] %s · %s · %s%s\n\n", i+1, total, a.Band, i18n.SeverityLabel(a.Severity), a.Title, mark)
	for _, f := range a.Findings {
		if len(a.Findings) > 1 {
			fmt.Fprintf(&b, "▸ %s [%s]\n", f.Title, i18n.SeverityLabel(f.Severity))
		}
		fmt.Fprintf(&b, "Riesgo: %s\n", f.Risk)
		if f.KnownExploited {
			b.WriteString("¡Explotación activa conocida (CISA KEV)!\n")
		}
		if f.Remediation != nil && len(f.Remediation.Steps) > 0 {
			b.WriteString("\nPasos:\n")
			for _, s := range f.Remediation.Steps {
				fmt.Fprintf(&b, "  %d. %s", s.Order, s.Description)
				if s.RequiresReboot {
					b.WriteString(" (requiere reinicio)")
				}
				b.WriteString("\n")
				if s.Command != nil {
					fmt.Fprintf(&b, "     $ %s\n", *s.Command)
				}
				if s.Notes != nil {
					fmt.Fprintf(&b, "     Nota: %s\n", *s.Notes)
				}
			}
		}
		if f.Verification != nil {
			fmt.Fprintf(&b, "\nVerificación: %s\n", f.Verification.Description)
			if f.Verification.Command != nil {
				fmt.Fprintf(&b, "     $ %s\n", *f.Verification.Command)
			}
		}
		if len(a.Findings) > 1 {
			b.WriteString("\n")
			if len(a.Findings) > 5 {
				fmt.Fprintf(&b, "(… y %d hallazgos más del mismo componente: se corrigen con los mismos pasos)\n", len(a.Findings)-1)
				break
			}
		}
	}
	return b.String()
}

// Commands devuelve los comandos de una acción (para copiar).
func Commands(a findings.Action) []string {
	var out []string
	if len(a.Findings) == 0 || a.Findings[0].Remediation == nil {
		return out
	}
	for _, s := range a.Findings[0].Remediation.Steps {
		if s.Command != nil {
			out = append(out, *s.Command)
		}
	}
	return out
}

// PrintPlain imprime el plan numerado completo (sin TTY).
func PrintPlain(w io.Writer, actions []findings.Action, st State) {
	for i, a := range actions {
		fmt.Fprintln(w, Render(i, len(actions), a, st.Reviewed[a.Findings[0].Fingerprint] != ""))
		fmt.Fprintln(w, strings.Repeat("─", 70))
	}
	if len(actions) == 0 {
		fmt.Fprintln(w, "No hay acciones para la severidad elegida.")
	}
}

var levels = []string{rs.SeverityInfo, rs.SeverityLow, rs.SeverityMedium, rs.SeverityHigh, rs.SeverityCritical}

type model struct {
	all    []findings.Action
	view   []findings.Action
	idx    int
	min    string
	st     State
	save   Saver
	msg    string
	out    io.Writer
	height int
	offset int
	title  lipgloss.Style
}

// New crea el modelo Bubble Tea del modo guiado.
func New(actions []findings.Action, min string, st State, save Saver, out io.Writer) tea.Model {
	m := model{all: actions, min: min, st: st, save: save, out: out, title: lipgloss.NewStyle().Bold(true)}
	m.view = Filter(actions, min)
	return m
}

func (m model) Init() tea.Cmd { return nil }

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.height = v.Height
	case tea.KeyMsg:
		m.msg = ""
		switch v.String() {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		case "right", "n", " ", "enter":
			if m.idx < len(m.view)-1 {
				m.idx++
				m.offset = 0
			}
		case "left", "p":
			if m.idx > 0 {
				m.idx--
				m.offset = 0
			}
		case "down", "j":
			m.offset++
		case "up", "k":
			if m.offset > 0 {
				m.offset--
			}
		case "r":
			if len(m.view) > 0 {
				fp := m.view[m.idx].Findings[0].Fingerprint
				if m.st.Reviewed[fp] != "" {
					delete(m.st.Reviewed, fp)
					m.msg = "Marca de revisado quitada."
				} else {
					m.st.Reviewed[fp] = time.Now().UTC().Format(time.RFC3339)
					m.msg = "Marcado como revisado."
				}
				if m.save != nil {
					if err := m.save(m.st); err != nil {
						m.msg = "No se pudo guardar el estado: " + err.Error()
					}
				}
			}
		case "c":
			if len(m.view) > 0 {
				cmds := Commands(m.view[m.idx])
				if len(cmds) == 0 {
					m.msg = "Esta acción no tiene comandos para copiar."
				} else {
					// OSC 52: copia al portapapeles de la terminal. No ejecuta nada.
					fmt.Fprintf(m.out, "\x1b]52;c;%s\x07", base64.StdEncoding.EncodeToString([]byte(strings.Join(cmds, "\n"))))
					m.msg = fmt.Sprintf("%d comando(s) copiados al portapapeles (revíselos antes de ejecutarlos).", len(cmds))
				}
			}
		case "f":
			for i, l := range levels {
				if l == m.min {
					m.min = levels[(i+1)%len(levels)]
					break
				}
			}
			m.view = Filter(m.all, m.min)
			m.idx, m.offset = 0, 0
			m.msg = "Filtro: severidad >= " + i18n.SeverityLabel(m.min)
		}
	}
	return m, nil
}

func (m model) View() string {
	help := "→/n siguiente · ←/p anterior · ↑↓ desplazar · r revisado · c copiar comandos · f filtro · q salir"
	if len(m.view) == 0 {
		return "No hay acciones con severidad >= " + i18n.SeverityLabel(m.min) + ".\n\n" + help + "\n"
	}
	a := m.view[m.idx]
	body := Render(m.idx, len(m.view), a, m.st.Reviewed[a.Findings[0].Fingerprint] != "")
	lines := strings.Split(body, "\n")
	if m.height > 6 && len(lines) > m.height-4 {
		start := m.offset
		if start > len(lines)-(m.height-4) {
			start = len(lines) - (m.height - 4)
		}
		lines = lines[start : start+m.height-4]
	}
	reviewed := 0
	for _, x := range m.view {
		if m.st.Reviewed[x.Findings[0].Fingerprint] != "" {
			reviewed++
		}
	}
	status := fmt.Sprintf("Revisados %d/%d", reviewed, len(m.view))
	if m.msg != "" {
		status += " · " + m.msg
	}
	return strings.Join(lines, "\n") + "\n" + status + "\n" + help + "\n"
}
