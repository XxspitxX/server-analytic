package fixui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	rs "server-analytic/pkg/reportschema"
)

func key(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "backspace":
		return tea.KeyMsg{Type: tea.KeyBackspace}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func sampleReport(status string) *rs.Report {
	cmd := "sudo apt-get install --only-upgrade openssl"
	ver := "dpkg-query -W openssl"
	to := "3.0.15"
	fin := []rs.Finding{
		{Fingerprint: "a", Severity: rs.SeverityCritical, Title: "openssl CVE-1", Risk: "riesgo openssl", Domain: rs.DomainOSPackages,
			Evidence:     map[string]interface{}{"fixed_version": "3.0.15"},
			Remediation:  &rs.Remediation{Steps: []rs.RemediationStep{{Order: 1, Description: "Actualizar openssl", Command: &cmd}}},
			Verification: &rs.Verification{Description: "versión >= 3.0.15", Command: &ver}},
		{Fingerprint: "b", Severity: rs.SeverityHigh, Title: "openssl CVE-2", Domain: rs.DomainOSPackages},
		{Fingerprint: "c", Severity: rs.SeverityMedium, Title: "Puerto 3306 expuesto", Domain: rs.DomainNetworkPorts},
	}
	return &rs.Report{ScanID: "scan-2", Status: status, Findings: fin, FixPlan: &rs.FixPlan{
		Fixes: []rs.Fix{
			{ID: "FIX-AAAAAA", Action: rs.FixUpgrade, Title: "Actualizar openssl a 3.0.15", ToVersion: &to, Severity: rs.SeverityCritical,
				Counts: rs.FixCounts{Critical: 1, High: 1, Total: 2}, Fingerprints: []string{"a", "b"}, Applyable: true, FixCommand: "sudo ./run.sh fix FIX-AAAAAA"},
			{ID: "FIX-BBBBBB", Action: rs.FixClosePort, Title: "Cerrar el puerto 3306/tcp", Severity: rs.SeverityMedium,
				Counts: rs.FixCounts{Medium: 1, Total: 1}, Fingerprints: []string{"c"}, GuideOnlyReason: "may cut access to a running service"},
		},
		Totals: rs.FixTotals{Fixes: 2, FindingsCovered: 3, BySeverity: rs.SeverityCounts{Critical: 1, High: 1, Medium: 1}},
	}}
}

type fakeClip struct{ got string }

func (f *fakeClip) copy(s string) { f.got = s }

func newModel(t *testing.T, r *rs.Report, st State) (tea.Model, *State, *fakeClip) {
	t.Helper()
	saved := &State{}
	clip := &fakeClip{}
	m := New(Options{Report: r, State: st, Save: func(s State) error { *saved = s; return nil }, Copy: clip.copy})
	return m, saved, clip
}

func TestListView(t *testing.T) {
	m, _, _ := newModel(t, sampleReport(rs.ScanComplete), NewState())
	v := m.View()
	for _, want := range []string{"Fix plan — 2 fixes cover 3 findings", "FIX-AAAAAA", "CRIT", "Actualizar openssl a 3.0.15", "2 findings", "[apply]", "guide only", "q quit"} {
		if !strings.Contains(v, want) {
			t.Fatalf("falta %q en la lista:\n%s", want, v)
		}
	}
	if strings.Contains(v, "Scan incomplete") {
		t.Fatal("un análisis completo no debe avisar")
	}
}

func TestIncompleteScanWarning(t *testing.T) {
	m, _, _ := newModel(t, sampleReport(rs.ScanInterrupted), NewState())
	if !strings.Contains(m.View(), "Scan incomplete (interrupted): this plan may be partial.") {
		t.Fatalf("falta el aviso de análisis incompleto:\n%s", m.View())
	}
}

func TestDetailView(t *testing.T) {
	m, _, _ := newModel(t, sampleReport(rs.ScanComplete), NewState())
	m, _ = m.Update(key("enter"))
	v := m.View()
	for _, want := range []string{"FIX-AAAAAA · Actualizar openssl a 3.0.15 · resolves 2 findings (1 critical, 1 high)",
		"riesgo openssl", "sudo apt-get install --only-upgrade openssl", "dpkg-query -W openssl", "Covered findings (2)"} {
		if !strings.Contains(v, want) {
			t.Fatalf("falta %q en el detalle:\n%s", want, v)
		}
	}
	m, _ = m.Update(key("e"))
	if !strings.Contains(m.View(), "openssl CVE-2") {
		t.Fatal("e debe desplegar los hallazgos cubiertos")
	}
	m, _ = m.Update(key("esc"))
	if !strings.Contains(m.View(), "Fix plan —") {
		t.Fatal("esc vuelve a la lista")
	}
}

func TestMarksPersistAndCopy(t *testing.T) {
	m, saved, clip := newModel(t, sampleReport(rs.ScanComplete), NewState())
	m, _ = m.Update(key("d"))
	if saved.Fixes["FIX-AAAAAA"].Status != StatusDone || saved.Fixes["FIX-AAAAAA"].ScanID != "scan-2" {
		t.Fatalf("d debe guardar done: %+v", saved)
	}
	m, _ = m.Update(key("down"))
	m, _ = m.Update(key("s"))
	if saved.Fixes["FIX-BBBBBB"].Status != StatusSkip {
		t.Fatalf("s debe guardar skip: %+v", saved)
	}
	m, _ = m.Update(key("down")) // no pasa del último
	m, _ = m.Update(key("k"))    // vuelve al primero
	m, _ = m.Update(key("c"))
	if clip.got != "sudo apt-get install --only-upgrade openssl" {
		t.Fatalf("c debe copiar los comandos: %q", clip.got)
	}
	_ = m
}

func TestMarkedDoneButStillDetected(t *testing.T) {
	st := NewState()
	st.Fixes["FIX-AAAAAA"] = Mark{Status: StatusDone, ScanID: "scan-1"} // marcada en un análisis anterior
	m, _, _ := newModel(t, sampleReport(rs.ScanComplete), st)
	if !strings.Contains(m.View(), "marked done but still detected") {
		t.Fatalf("debe avisar que sigue detectada:\n%s", m.View())
	}
}

func TestFilterAndQuit(t *testing.T) {
	m, _, _ := newModel(t, sampleReport(rs.ScanComplete), NewState())
	m, _ = m.Update(key("f")) // medium → high
	if strings.Contains(m.View(), "FIX-BBBBBB") {
		t.Fatal("con filtro high no debe verse la solución medium")
	}
	_, cmd := m.Update(key("q"))
	if cmd == nil {
		t.Fatal("q debe salir")
	}
}

func TestApplyNotAvailableWithoutApplier(t *testing.T) {
	m, _, _ := newModel(t, sampleReport(rs.ScanComplete), NewState())
	m, _ = m.Update(key("a"))
	if !strings.Contains(m.View(), "Apply is not available in this build") {
		t.Fatalf("sin Applier: %s", m.View())
	}
}

func TestPlainList(t *testing.T) {
	var b strings.Builder
	PrintPlain(&b, sampleReport(rs.ScanPartial), NewState())
	out := b.String()
	for _, want := range []string{"Scan incomplete (partial)", "FIX-AAAAAA", "FIX-BBBBBB", "sudo ./run.sh fix FIX-AAAAAA", "guide only: may cut access"} {
		if !strings.Contains(out, want) {
			t.Fatalf("falta %q:\n%s", want, out)
		}
	}
}

type fakeApplier struct{}

func (fakeApplier) Enabled(rs.Fix) (bool, string) { return true, "" }
func (fakeApplier) Preview(fx rs.Fix) ([]string, []string, error) {
	return []string{"/usr/bin/apt-get install -y --only-upgrade openssl"}, nil, nil
}
func (fakeApplier) StepsPreview(fx rs.Fix) []string {
	return []string{"1. run     $ /usr/bin/apt-get update", "2. manual  $ sudo needrestart -r l (" + fx.ID + ")"}
}

func TestApplyConfirmFlow(t *testing.T) {
	r := sampleReport(rs.ScanComplete)
	m := New(Options{Report: r, State: NewState(), Apply: fakeApplier{}, Copy: func(string) {}})
	// Entrada pegada de golpe: "a" + ID + enter.
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("aFIX-AAAAAA")})
	if !strings.Contains(m.View(), "Type FIX-AAAAAA to confirm") || !strings.Contains(m.View(), "/usr/bin/apt-get install -y --only-upgrade openssl") {
		t.Fatalf("vista previa:\n%s", m.View())
	}
	m, cmd := m.Update(key("enter"))
	if cmd == nil {
		t.Fatal("enter en la confirmación debe cerrar la vista")
	}
	req := Result(m)
	if req == nil || req.Fix.ID != "FIX-AAAAAA" || req.Confirm != "FIX-AAAAAA" {
		t.Fatalf("request = %+v", req)
	}
	// Esc cancela sin pedir nada.
	m2 := New(Options{Report: r, State: NewState(), Apply: fakeApplier{}, Copy: func(string) {}})
	m2, _ = m2.Update(key("a"))
	m2, _ = m2.Update(key("esc"))
	if Result(m2) != nil || !strings.Contains(m2.View(), "Cancelled: nothing was run.") {
		t.Fatalf("esc: %s", m2.View())
	}
}

// Tecla r: lista exacta de pasos y luego el ID escrito (salvaguarda 3); la sesión corre fuera
// de la vista con el ID ya confirmado.
func TestResolveStepsKey(t *testing.T) {
	r := sampleReport(rs.ScanComplete)
	for _, id := range []string{"FIX-AAAAAA", "FIX-BBBBBB"} { // aplicable y solo guía (FR-001)
		m := New(Options{Report: r, State: NewState(), Apply: fakeApplier{}, Copy: func(string) {}, StartID: id, MinSev: rs.SeverityInfo})
		if !strings.Contains(m.View(), "esc back · ↑/↓ scroll · e covered findings · a apply · r resolve step by step · d done · s skip · c copy · q quit") {
			t.Fatalf("ayuda del detalle:\n%s", m.View())
		}
		m, _ = m.Update(key("r"))
		v := m.View()
		iTitle, iSteps, iType := strings.Index(v, "Resolve "+id+" step by step"), strings.Index(v, "Steps (2):"), strings.Index(v, "Type "+id+" to start")
		if iTitle < 0 || iSteps < iTitle || iType < iSteps || !strings.Contains(v, "2. manual  $ sudo needrestart -r l ("+id+")") {
			t.Fatalf("título, lista y luego el ID:\n%s", v)
		}
		m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(id)})
		m, cmd := m.Update(key("enter"))
		req := Result(m)
		if cmd == nil || req == nil || req.Mode != ModeSteps || !req.PreConfirmed || req.Fix.ID != id {
			t.Fatalf("%s: %+v", id, req)
		}
	}
	m := New(Options{Report: r, State: NewState(), Apply: fakeApplier{}, Copy: func(string) {}, StartID: "FIX-AAAAAA"})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("rFIX-BBBBBB")})
	m, _ = m.Update(key("enter"))
	if Result(m) != nil || !strings.Contains(m.View(), "Cancelled: nothing was run.") || !strings.Contains(m.View(), "resolves 2 findings") {
		t.Fatalf("ID incorrecto: vuelve al detalle sin pedir nada:\n%s", m.View())
	}
	// Sin Applier no se ofrece r.
	m2 := New(Options{Report: r, State: NewState(), Copy: func(string) {}, StartID: "FIX-AAAAAA"})
	if strings.Contains(m2.View(), "r resolve step by step") {
		t.Fatal("sin Applier la ayuda no ofrece r")
	}
}

// fix <ID> abre esa solución aunque su severidad esté debajo del filtro por defecto (medium):
// por ejemplo el archivo de prueba EICAR, que es "info".
func TestStartIDBelowFilterOpensDetail(t *testing.T) {
	r := sampleReport(rs.ScanComplete)
	r.FixPlan.Fixes = append(r.FixPlan.Fixes, rs.Fix{ID: "FIX-CCCCCC", Action: rs.FixQuarantine, Title: "Poner en cuarentena eicar.com",
		Severity: rs.SeverityInfo, Counts: rs.FixCounts{Info: 1, Total: 1}, Applyable: true})
	m := New(Options{Report: r, State: NewState(), Apply: fakeApplier{}, Copy: func(string) {}, StartID: "FIX-CCCCCC"})
	if v := m.View(); !strings.Contains(v, "FIX-CCCCCC · Poner en cuarentena eicar.com") {
		t.Fatalf("debe abrir el detalle de la solución pedida:\n%s", v)
	}
	m, _ = m.Update(key("a"))
	if !strings.Contains(m.View(), "Apply FIX-CCCCCC") {
		t.Fatalf("a actúa sobre la solución pedida:\n%s", m.View())
	}
}
