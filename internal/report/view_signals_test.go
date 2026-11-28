package report

import (
	"os"
	"strings"
	"testing"

	rs "server-analytic/pkg/reportschema"
)

// TestMalwareConfidenceGrouping (spec 010, US4 T023): los hallazgos de malware se etiquetan por
// confianza (confirmado vs heurístico), muestran la ficha (nada se omite, FR-015) y ofrecen el
// marcado de falso positivo por la consola (FR-012/FR-013/FR-014).
func TestMalwareConfidenceGrouping(t *testing.T) {
	cases := map[string]string{
		"report-malware-update":   "Malware confirmado",   // confidence=signature
		"report-malware-noaction": "Posible / heurístico", // confidence=heuristic
	}
	for name, wantLabel := range cases {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile("../../testdata/golden/" + name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			r, err := ReadReport(raw)
			if err != nil {
				t.Fatal(err)
			}
			h, err := HTML(BuildView(r, nil))
			if err != nil {
				t.Fatal(err)
			}
			s := string(h)
			if !strings.Contains(s, wantLabel) {
				t.Errorf("falta la etiqueta de grupo de malware %q", wantLabel)
			}
			if !strings.Contains(s, "Ficha del malware") {
				t.Error("el hallazgo de malware no debe omitirse: debe mostrar su ficha (FR-015)")
			}
			if !strings.Contains(s, "server-analytic console") {
				t.Error("la ficha debe ofrecer marcar falso positivo desde la consola (FR-014)")
			}
		})
	}
}

// TestMalwareGroupClassification (US4): clasificación por confianza sin reducir detección.
func TestMalwareGroupClassification(t *testing.T) {
	mk := func(conf, verdict string) *rs.MalwareIntel {
		return &rs.MalwareIntel{Confidence: conf, Verdict: verdict}
	}
	cases := []struct {
		mi   *rs.MalwareIntel
		want string
	}{
		{mk(rs.ConfidenceExact, rs.VerdictNoAction), "confirmed"},
		{mk(rs.ConfidenceSignature, rs.VerdictNoAction), "confirmed"},
		{mk(rs.ConfidenceHeuristic, rs.VerdictRemove), "confirmed"}, // veredicto de acción
		{mk(rs.ConfidenceHeuristic, rs.VerdictNoAction), "heuristic"},
		{mk("", rs.VerdictNoAction), "heuristic"}, // desconocida ⇒ heuristic
		{nil, ""},
	}
	for _, c := range cases {
		if got := malwareGroup(c.mi); got != c.want {
			t.Errorf("malwareGroup(%+v) = %q, want %q", c.mi, got, c.want)
		}
	}
}

// TestGenericRemediationNotice (spec 010, US3 T019): cuando la remediación es genérica, el reporte
// lo dice explícitamente en vez de un texto genérico silencioso (FR-011).
func TestGenericRemediationNotice(t *testing.T) {
	r := fixplanReport(t)
	set := false
	for i := range r.Findings {
		if r.Findings[i].Remediation != nil {
			r.Findings[i].Remediation.Generic = true
			set = true
			break
		}
	}
	if !set {
		r.Findings[0].Remediation = &rs.Remediation{Generic: true, Steps: []rs.RemediationStep{{Order: 1, Description: "paso general"}}}
	}
	h, err := HTML(BuildView(r, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(h), "Sin comando específico para este sistema") {
		t.Fatal("falta el aviso explícito de remediación genérica (FR-011)")
	}
}

// TestInteractiveNodesEscape (spec 010, US? Polish T027, Principio VII): los datos del sistema
// analizado se escapan en los nodos interactivos nuevos (resumen con badge de malware, atributos
// de filtrado). Ningún dato controlable por un atacante se inyecta como HTML.
func TestInteractiveNodesEscape(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/golden/report-malware-noaction.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := ReadReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	evil := `<script>alert('xss')</script>`
	r.Findings[0].Title = evil
	if r.Findings[0].MalwareIntel != nil {
		r.Findings[0].MalwareIntel.Description = evil
	}
	h, err := HTML(BuildView(r, nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(h), evil) {
		t.Fatal("el dato del sistema analizado no debe aparecer sin escapar (XSS, Principio VII)")
	}
	if !strings.Contains(string(h), "&lt;script&gt;") {
		t.Fatal("el dato debe aparecer escapado")
	}
}

// TestAttackPathsRender (spec 011, US3 T023): los caminos de ataque se renderizan como una sección
// prominente del reporte (el riesgo encadenado va primero, FR-009).
func TestAttackPathsRender(t *testing.T) {
	r := fixplanReport(t)
	r.AttackPaths = []rs.AttackPath{{
		ID: "SA-PATH-001", Title: "Entrada por servicio expuesto vulnerable", Severity: rs.SeverityCritical,
		Why: "servicio accesible con versión vulnerable", FindingFingerprints: []string{r.Findings[0].Fingerprint}, ConditionsMet: true,
	}}
	h, err := HTML(BuildView(r, nil))
	if err != nil {
		t.Fatal(err)
	}
	s := string(h)
	for _, want := range []string{`id="sec-paths"`, "Caminos de ataque", "Entrada por servicio expuesto vulnerable", "SA-PATH-001"} {
		if !strings.Contains(s, want) {
			t.Errorf("falta en el reporte: %q", want)
		}
	}
}

// TestConfidenceRender (spec 012, US4 T016): el reporte muestra la confianza y la evidencia de los
// incidentes (malware y vulnerabilidad) con el mismo vocabulario, y la disponibilidad del fix.
func TestConfidenceRender(t *testing.T) {
	r := fixplanReport(t)
	// Un hallazgo de vuln confirmado con evidencia; otro malware sospechoso.
	r.Findings[0].Confidence = rs.ConfidenceConfirmed
	r.Findings[0].EvidenceSignals = []rs.Signal{{Kind: "version_in_range", Source: "osv", Strength: rs.StrengthStrong}}
	if len(r.Findings) > 1 {
		r.Findings[1].Confidence = rs.ConfidenceSuspected
	}
	if len(r.FixPlan.Fixes) > 0 {
		r.FixPlan.Fixes[0].FixAvailability = rs.FixAvailNoFixData
	}
	h, err := HTML(BuildView(r, nil))
	if err != nil {
		t.Fatal(err)
	}
	s := string(h)
	for _, want := range []string{"Confianza:", "Confirmado", "version_in_range", "No se pudo determinar el fix"} {
		if !strings.Contains(s, want) {
			t.Errorf("falta en el reporte: %q", want)
		}
	}
}
