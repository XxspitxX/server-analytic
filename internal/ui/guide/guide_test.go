package guide

import (
	"bytes"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"server-analytic/internal/findings"
	rs "server-analytic/pkg/reportschema"
)

func plan() []findings.Action {
	cmd := "sudo apt-get install --only-upgrade openssl"
	mk := func(sev, title string) rs.Finding {
		return findings.New(findings.Spec{RuleID: "SA-T-T-001", HostID: "h", Domain: rs.DomainHardening, Severity: sev, Title: title, Risk: "r", EvidenceKey: title,
			Remediation: &rs.Remediation{Steps: []rs.RemediationStep{{Order: 1, Description: "actualizar", Command: &cmd}}}, Verification: &rs.Verification{Description: "ver"}})
	}
	return findings.BuildActionPlan([]rs.Finding{mk(rs.SeverityCritical, "uno"), mk(rs.SeverityMedium, "dos"), mk(rs.SeverityLow, "tres")})
}

func key(s string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)} }

func TestGuideNavigationAndReview(t *testing.T) {
	var saved State
	var out bytes.Buffer
	m := tea.Model(New(plan(), rs.SeverityMedium, State{Reviewed: map[string]string{}}, func(s State) error { saved = s; return nil }, &out))
	if !strings.Contains(m.View(), "[1/2]") || !strings.Contains(m.View(), "uno") {
		t.Fatalf("vista inicial: %s", m.View())
	}
	m, _ = m.Update(key("n"))
	if !strings.Contains(m.View(), "[2/2]") {
		t.Fatal("siguiente")
	}
	m, _ = m.Update(key("r"))
	if len(saved.Reviewed) != 1 || !strings.Contains(m.View(), "Revisados 1/2") {
		t.Fatalf("revisado: %+v", saved)
	}
	m, _ = m.Update(key("c"))
	if !strings.Contains(out.String(), "\x1b]52;c;") {
		t.Fatal("OSC52 copia")
	}
	m, _ = m.Update(key("f"))
	if !strings.Contains(m.View(), "[1/1]") {
		t.Fatalf("filtro high: %s", m.View())
	}
	_, cmd := m.Update(key("q"))
	if cmd == nil {
		t.Fatal("q debe salir")
	}
}

func TestPlainPrintsAll(t *testing.T) {
	var b bytes.Buffer
	PrintPlain(&b, Filter(plan(), rs.SeverityInfo), State{Reviewed: map[string]string{}})
	if strings.Count(b.String(), "Pasos:") != 3 || !strings.Contains(b.String(), "$ sudo apt-get") {
		t.Fatal(b.String())
	}
}
