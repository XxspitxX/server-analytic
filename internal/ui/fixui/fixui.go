package fixui

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	rs "server-analytic/pkg/reportschema"
	"server-analytic/pkg/reportschema/fixplan"
)

// Estados de una marca del operador (FR-013).
const (
	StatusDone = "done"
	StatusSkip = "skip"
)

// Mark es la marca de una solución.
type Mark struct {
	Status string `json:"status"`
	At     string `json:"at"`
	ScanID string `json:"scan_id"`
}

// State son las marcas persistidas en <data-dir>/fixes/state.json.
type State struct {
	Fixes map[string]Mark `json:"fixes"`
}

// NewState devuelve un estado vacío.
func NewState() State { return State{Fixes: map[string]Mark{}} }

// LoadState lee el estado (o uno vacío).
func LoadState(path string) State {
	s := NewState()
	if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- ruta propia de la herramienta
		_ = json.Unmarshal(b, &s)
		if s.Fixes == nil {
			s.Fixes = map[string]Mark{}
		}
	}
	return s
}

// Saver guarda el estado (lo implementa outfs en la CLI).
type Saver func(State) error

// Applier es el modo Apply y la sesión paso a paso (internal/apply). nil = no disponible.
type Applier interface {
	// Enabled indica si se puede aplicar la solución en este host y, si no, por qué.
	Enabled(fx rs.Fix) (bool, string)
	// Preview devuelve los comandos exactos (argv) y las advertencias de impacto.
	Preview(fx rs.Fix) (cmds []string, warnings []string, err error)
	// StepsPreview devuelve la lista exacta de pasos de la sesión paso a paso, una línea por
	// paso: se muestra antes de la confirmación escrita (salvaguarda 3).
	StepsPreview(fx rs.Fix) []string
}

// ModeSteps es el modo de ApplyRequest para la sesión paso a paso.
const ModeSteps = "steps"

// ApplyRequest es lo que el operador confirmó: la CLI lo ejecuta fuera de la vista para que la
// salida del gestor de paquetes se vea en vivo.
type ApplyRequest struct {
	Fix     rs.Fix
	Confirm string
	// Mode: "" o "apply" = aplicar entera; "steps" = sesión paso a paso.
	Mode string
	// PreConfirmed indica que el ID ya se escribió en la vista (después de ver la lista de
	// pasos), así que la sesión no lo vuelve a pedir.
	PreConfirmed bool
}

// OSC52 devuelve una función que copia texto al portapapeles con la secuencia OSC 52.
func OSC52(out io.Writer) func(string) {
	return func(s string) {
		fmt.Fprintf(out, "\x1b]52;c;%s\x07", base64.StdEncoding.EncodeToString([]byte(s)))
	}
}

// Options configura la vista.
type Options struct {
	Report  *rs.Report
	State   State
	Save    Saver
	Copy    func(string) // por defecto OSC 52 a Out
	Out     io.Writer
	Apply   Applier
	StartID string // abre directamente el detalle de esta solución
	MinSev  string
}

type mode int

const (
	modeList mode = iota
	modeDetail
	modeConfirm
)

var levels = []string{rs.SeverityInfo, rs.SeverityLow, rs.SeverityMedium, rs.SeverityHigh, rs.SeverityCritical}

type model struct {
	opt     Options
	r       *rs.Report
	byFP    map[string]*rs.Finding
	all     []rs.Fix
	view    []rs.Fix
	idx     int
	mode    mode
	expand  bool
	offset  int
	height  int
	min     string
	msg     string
	preview []string
	warns   []string
	input   string
	request *ApplyRequest
	// stepsMode: la confirmación es para la sesión paso a paso (tecla r).
	stepsMode bool
}

// New crea el modelo Bubble Tea.
func New(o Options) tea.Model {
	if o.State.Fixes == nil {
		o.State = NewState()
	}
	if o.Out == nil {
		o.Out = os.Stdout
	}
	if o.Copy == nil {
		o.Copy = OSC52(o.Out)
	}
	if o.MinSev == "" {
		o.MinSev = rs.SeverityMedium // igual que el modo guiado; f cambia el filtro
	}
	m := model{opt: o, r: o.Report, byFP: map[string]*rs.Finding{}, min: o.MinSev}
	for i := range o.Report.Findings {
		m.byFP[o.Report.Findings[i].Fingerprint] = &o.Report.Findings[i]
	}
	if o.Report.FixPlan != nil {
		m.all = o.Report.FixPlan.Fixes
	}
	if o.StartID != "" {
		// La solución pedida se abre aunque su severidad esté debajo del filtro (fix <ID>, el
		// enlace "Resolver"): el filtro baja hasta ella.
		for _, f := range m.all {
			if f.ID == o.StartID && rs.SeverityRank(f.Severity) < rs.SeverityRank(m.min) {
				m.min = f.Severity
			}
		}
	}
	m.view = filter(m.all, m.min)
	if o.StartID != "" {
		for i, f := range m.view {
			if f.ID == o.StartID {
				m.idx, m.mode = i, modeDetail
			}
		}
	}
	return m
}

// Result devuelve la solución confirmada para aplicar (o nil) al cerrar la vista.
func Result(m tea.Model) *ApplyRequest {
	if mm, ok := m.(model); ok {
		return mm.request
	}
	return nil
}

func filter(fixes []rs.Fix, min string) []rs.Fix {
	var out []rs.Fix
	for _, f := range fixes {
		if rs.SeverityRank(f.Severity) >= rs.SeverityRank(min) {
			out = append(out, f)
		}
	}
	return out
}

func (m model) Init() tea.Cmd { return nil }

func (m model) current() (rs.Fix, bool) {
	if len(m.view) == 0 {
		return rs.Fix{}, false
	}
	return m.view[m.idx], true
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.height = v.Height
	case tea.KeyMsg:
		if m.mode == modeConfirm {
			return m.updateConfirm(v)
		}
		// Varias teclas juntas (pegado o entrada rápida): se procesan de a una.
		if v.Type == tea.KeyRunes && len(v.Runes) > 1 {
			var mm tea.Model = m
			var cmd tea.Cmd
			for i, r := range v.Runes {
				mm, cmd = mm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
				if cmd != nil || mm.(model).mode == modeConfirm {
					// tras 'a' el resto es la confirmación; tras 'q' se sale
					rest := v.Runes[i+1:]
					if mm.(model).mode == modeConfirm && len(rest) > 0 {
						return mm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: rest})
					}
					return mm, cmd
				}
			}
			return mm, nil
		}
		m.msg = ""
		switch v.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "esc", "backspace", "left":
			if m.mode == modeDetail {
				m.mode, m.offset, m.expand = modeList, 0, false
			}
		case "enter", "right":
			if m.mode == modeList && len(m.view) > 0 {
				m.mode, m.offset = modeDetail, 0
			}
		case "down", "j":
			if m.mode == modeList {
				if m.idx < len(m.view)-1 {
					m.idx++
				}
			} else {
				m.offset++
			}
		case "up", "k":
			if m.mode == modeList {
				if m.idx > 0 {
					m.idx--
				}
			} else if m.offset > 0 {
				m.offset--
			}
		case "e":
			m.expand = !m.expand
		case "d":
			m.toggle(StatusDone)
		case "s":
			m.toggle(StatusSkip)
		case "c":
			if fx, ok := m.current(); ok {
				cmds := m.commands(fx)
				if len(cmds) == 0 {
					m.msg = "This fix has no commands to copy."
				} else {
					m.opt.Copy(strings.Join(cmds, "\n"))
					m.msg = fmt.Sprintf("%d command(s) copied to the clipboard (review them before running).", len(cmds))
				}
			}
		case "f":
			for i, l := range levels {
				if l == m.min {
					m.min = levels[(i+1)%len(levels)]
					break
				}
			}
			m.view = filter(m.all, m.min)
			m.idx, m.offset = 0, 0
			m.msg = "Filter: severity >= " + m.min
		case "a":
			return m.startApply()
		case "r":
			if m.mode == modeDetail {
				return m.startSteps()
			}
		}
	}
	return m, nil
}

func (m *model) toggle(status string) {
	fx, ok := m.current()
	if !ok {
		return
	}
	if m.opt.State.Fixes[fx.ID].Status == status {
		delete(m.opt.State.Fixes, fx.ID)
		m.msg = "Mark removed."
	} else {
		m.opt.State.Fixes[fx.ID] = Mark{Status: status, At: time.Now().UTC().Format(time.RFC3339), ScanID: m.r.ScanID}
		m.msg = "Marked as " + status + "."
	}
	if m.opt.Save != nil {
		if err := m.opt.Save(m.opt.State); err != nil {
			m.msg = "Could not save the marks: " + err.Error()
		}
	}
}

func (m model) startApply() (tea.Model, tea.Cmd) {
	fx, ok := m.current()
	if !ok {
		return m, nil
	}
	switch {
	case m.opt.Apply == nil:
		m.msg = "Apply is not available in this build. Use the steps above."
		return m, nil
	case !fx.Applyable:
		m.msg = "Guide only: " + fx.GuideOnlyReason
		return m, nil
	}
	if en, why := m.opt.Apply.Enabled(fx); !en {
		m.msg = why
		return m, nil
	}
	cmds, warns, err := m.opt.Apply.Preview(fx)
	if err != nil {
		m.msg = "Cannot apply: " + err.Error()
		return m, nil
	}
	m.preview, m.warns, m.input, m.mode = cmds, warns, "", modeConfirm
	return m, nil
}

// startSteps abre la confirmación de la sesión paso a paso: la lista exacta de pasos y el ID
// escrito (salvaguarda 3). Está disponible para toda solución, aplicable o solo guía (FR-001).
func (m model) startSteps() (tea.Model, tea.Cmd) {
	if _, ok := m.current(); !ok {
		return m, nil
	}
	if m.opt.Apply == nil {
		m.msg = "Step by step is not available in this build. Use the steps above."
		return m, nil
	}
	fx, _ := m.current()
	m.preview, m.warns, m.input, m.mode, m.stepsMode = m.opt.Apply.StepsPreview(fx), nil, "", modeConfirm, true
	return m, nil
}

func (m model) updateConfirm(v tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch v.Type {
	case tea.KeyCtrlC, tea.KeyEsc:
		m.mode, m.msg, m.stepsMode = modeDetail, "Cancelled: nothing was run.", false
		return m, nil
	case tea.KeyEnter:
		fx, _ := m.current()
		if m.stepsMode {
			if m.input != fx.ID {
				m.mode, m.msg, m.stepsMode = modeDetail, "Cancelled: nothing was run.", false
				return m, nil
			}
			m.request = &ApplyRequest{Fix: fx, Mode: ModeSteps, PreConfirmed: true}
			return m, tea.Quit
		}
		m.request = &ApplyRequest{Fix: fx, Confirm: m.input}
		return m, tea.Quit
	case tea.KeyBackspace:
		if len(m.input) > 0 {
			m.input = m.input[:len(m.input)-1]
		}
	case tea.KeyRunes, tea.KeySpace:
		if len(m.input) < 32 {
			m.input += string(v.Runes)
		}
	}
	return m, nil
}

func (m model) commands(fx rs.Fix) []string {
	rep := fixplan.Representative(fx, fixplan.Covered(fx, m.byFP))
	var out []string
	if rep != nil && rep.Remediation != nil {
		for _, s := range rep.Remediation.Steps {
			if s.Command != nil {
				out = append(out, *s.Command)
			}
		}
	}
	return out
}

// statusOf combina la marca con el análisis actual (data-model, FixState).
func statusOf(st State, fx rs.Fix, scanID string) string {
	mk, ok := st.Fixes[fx.ID]
	if !ok {
		return ""
	}
	if mk.Status == StatusDone && mk.ScanID != "" && mk.ScanID != scanID {
		return "marked done but still detected"
	}
	return mk.Status
}

var sevShort = map[string]string{rs.SeverityCritical: "CRIT", rs.SeverityHigh: "HIGH", rs.SeverityMedium: "MED", rs.SeverityLow: "LOW", rs.SeverityInfo: "INFO"}

// header es el encabezado común de la lista y del modo texto.
func header(r *rs.Report) string {
	var b strings.Builder
	if r.Status != "" && r.Status != rs.ScanComplete {
		fmt.Fprintf(&b, "Scan incomplete (%s): this plan may be partial.\n", r.Status)
	}
	if r.FixPlan == nil || len(r.FixPlan.Fixes) == 0 {
		b.WriteString("No fixes needed: this scan found nothing to correct.\n")
		return b.String()
	}
	t := r.FixPlan.Totals
	fmt.Fprintf(&b, "Fix plan — %d fixes cover %d findings  (%d critical · %d high · %d medium)\n",
		t.Fixes, t.FindingsCovered, t.BySeverity.Critical, t.BySeverity.High, t.BySeverity.Medium)
	if rc := r.FixPlan.Recap; rc != nil {
		n := 0
		for _, x := range rc.Resolved {
			n += x.Findings
		}
		fmt.Fprintf(&b, "Previous scan: %d fixes resolved (%d findings) · %d new\n", len(rc.Resolved), n, len(rc.New))
	}
	return b.String()
}

func row(fx rs.Fix, status string) string {
	tag := "guide only"
	if fx.Applyable {
		tag = "[apply]"
	}
	title := fx.Title
	if r := []rune(title); len(r) > 56 {
		title = string(r[:55]) + "…"
	}
	s := fmt.Sprintf("%s  %-4s  %-56s %4d findings  %s", fx.ID, sevShort[fx.Severity], title, fx.Counts.Total, tag)
	if status != "" {
		s += "  · " + status
	}
	return s
}

func (m model) View() string {
	help := "↑/↓ move · enter details · a apply · d done · s skip · c copy commands · f filter · q quit"
	var b strings.Builder
	switch m.mode {
	case modeConfirm:
		fx, _ := m.current()
		if m.stepsMode {
			fmt.Fprintf(&b, "Resolve %s step by step\n\nSteps (%d):\n", fx.ID, len(m.preview))
			for _, l := range m.preview {
				b.WriteString("  " + l + "\n")
			}
			b.WriteString("\nEach step that the tool runs asks for its own confirmation. Guide commands are never run by the tool.\n")
			fmt.Fprintf(&b, "\nType %s to start (anything else cancels): %s█\n\nesc cancel\n", fx.ID, m.input)
			return b.String()
		}
		fmt.Fprintf(&b, "Apply %s — the following commands will run on this machine:\n", fx.ID)
		for _, c := range m.preview {
			b.WriteString("  " + c + "\n")
		}
		for _, w := range m.warns {
			b.WriteString("WARNING: " + w + "\n")
		}
		fmt.Fprintf(&b, "\nType %s to confirm (anything else cancels): %s█\n\nesc cancel\n", fx.ID, m.input)
		return b.String()
	case modeDetail:
		fx, ok := m.current()
		if !ok {
			return "No fixes.\n"
		}
		lines := strings.Split(m.detail(fx), "\n")
		if m.height > 6 && len(lines) > m.height-3 {
			start := m.offset
			if start > len(lines)-(m.height-3) {
				start = len(lines) - (m.height - 3)
			}
			lines = lines[start : start+m.height-3]
		}
		b.WriteString(strings.Join(lines, "\n") + "\n")
		if m.msg != "" {
			b.WriteString(m.msg + "\n")
		}
		b.WriteString(m.detailHelp() + "\n")
		return b.String()
	}
	b.WriteString(header(m.r) + "\n")
	for i, fx := range m.view {
		cur := "  "
		if i == m.idx {
			cur = "▸ "
		}
		b.WriteString(cur + row(fx, statusOf(m.opt.State, fx, m.r.ScanID)) + "\n")
	}
	if len(m.view) == 0 && len(m.all) > 0 {
		b.WriteString("  (no fixes with severity >= " + m.min + "; press f)\n")
	}
	if m.msg != "" {
		b.WriteString("\n" + m.msg + "\n")
	}
	b.WriteString("\n" + help + "\n")
	return b.String()
}

func (m model) detail(fx rs.Fix) string {
	var b strings.Builder
	c := fx.Counts
	var parts []string
	for _, p := range []struct {
		n int
		s string
	}{{c.Critical, "critical"}, {c.High, "high"}, {c.Medium, "medium"}, {c.Low, "low"}, {c.Info, "info"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", p.n, p.s))
		}
	}
	fmt.Fprintf(&b, "%s · %s · resolves %d findings (%s)\n", fx.ID, fx.Title, c.Total, strings.Join(parts, ", "))
	covered := fixplan.Covered(fx, m.byFP)
	rep := fixplan.Representative(fx, covered)
	if rep != nil {
		if rep.Risk != "" {
			b.WriteString("\nRiesgo: " + rep.Risk + "\n")
		}
		if rep.Remediation != nil {
			fam := rep.Remediation.OSFamily
			if rep.Remediation.DistroFamily != nil {
				fam = *rep.Remediation.DistroFamily
			}
			fmt.Fprintf(&b, "\nPasos (%s):\n", fam)
			for _, s := range rep.Remediation.Steps {
				fmt.Fprintf(&b, "  %d. %s\n", s.Order, s.Description)
				if s.Command != nil {
					b.WriteString("     $ " + *s.Command + "\n")
				}
			}
		}
		if rep.Verification != nil {
			b.WriteString("\nVerificación: " + rep.Verification.Description + "\n")
			if rep.Verification.Command != nil {
				b.WriteString("     $ " + *rep.Verification.Command + "\n")
			}
		}
	}
	if len(fx.Target.Paths) > 0 {
		fmt.Fprintf(&b, "\nTargets (%d): %s\n", len(fx.Target.Paths), strings.Join(firstN(fx.Target.Paths, 5), ", "))
	}
	var flags []string
	if fx.RequiresAdmin {
		flags = append(flags, "Requires admin")
	}
	if fx.RequiresReboot {
		flags = append(flags, "requires reboot")
	}
	if fx.Applyable {
		flags = append(flags, "apply available (a)")
	} else {
		flags = append(flags, "guide only: "+fx.GuideOnlyReason)
	}
	if m.opt.Apply != nil {
		flags = append(flags, "step by step (r)")
	}
	b.WriteString("\n" + strings.Join(flags, " · ") + "\n")
	if st := statusOf(m.opt.State, fx, m.r.ScanID); st != "" {
		b.WriteString("Status: " + st + "\n")
	}
	if m.expand {
		fmt.Fprintf(&b, "\nCovered findings (%d):\n", len(covered))
		for _, f := range covered {
			fmt.Fprintf(&b, "  [%s] %s\n", sevShort[f.Severity], f.Title)
		}
	} else {
		fmt.Fprintf(&b, "\nCovered findings (%d) ▸ e to expand\n", len(covered))
	}
	return b.String()
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return append(append([]string{}, s[:n]...), fmt.Sprintf("… +%d", len(s)-n))
	}
	return s
}

// PrintPlain imprime el plan en texto (fix --list, sin terminal). Nunca aplica nada.
func PrintPlain(w io.Writer, r *rs.Report, st State) {
	fmt.Fprint(w, header(r))
	if r.FixPlan == nil {
		return
	}
	fmt.Fprintln(w)
	for _, fx := range r.FixPlan.Fixes {
		fmt.Fprintln(w, row(fx, statusOf(st, fx, r.ScanID)))
		if fx.FixCommand != "" {
			fmt.Fprintln(w, "      fix: "+fx.FixCommand)
		}
		if !fx.Applyable {
			fmt.Fprintln(w, "      guide only: "+fx.GuideOnlyReason)
		}
	}
}

// detailHelp es la ayuda del detalle (contracts/cli-steps.md). Sin Applier no se ofrece r.
func (m model) detailHelp() string {
	if m.opt.Apply == nil {
		return "esc back · ↑/↓ scroll · e covered findings · a apply · d done · s skip · c copy · q quit"
	}
	return "esc back · ↑/↓ scroll · e covered findings · a apply · r resolve step by step · d done · s skip · c copy · q quit"
}
