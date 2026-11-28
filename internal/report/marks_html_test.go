package report

import (
	"strings"
	"testing"

	rs "server-analytic/pkg/reportschema"
)

// Spec 008: los reportes estáticos muestran las marcas del operador (vigentes y vencidas).
func TestOperatorMarksInReports(t *testing.T) {
	r := fixplanReport(t)
	r.Findings[0].Evidence["operator_mark"] = rs.OperatorMark{Kind: rs.MarkFalsePositive, Reason: "binario propio del equipo", By: "ana", At: "2026-11-24T10:00:00Z"}
	r.Findings[0].Evidence["original_severity"] = "high"
	r.Findings[0].Severity = rs.SeverityInfo
	if len(r.Findings) > 1 {
		r.Findings[1].Evidence["operator_mark_expired"] = map[string]any{"kind": "accepted", "reason": "riesgo aceptado", "by": "ana", "at": "t", "sha256_marked": strings.Repeat("a", 64)}
	}
	h := render(t, r)
	if !strings.Contains(h, "Falso positivo (marcado por el operador)") || !strings.Contains(h, "binario propio del equipo") || !strings.Contains(h, `data-mark="1"`) {
		t.Fatal("el HTML debe mostrar la marca con su motivo")
	}
	if !strings.Contains(h, `id="fmark"`) {
		t.Fatal("el HTML debe permitir filtrar los marcados por el operador")
	}
	if len(r.Findings) > 1 && !strings.Contains(h, "la marca ya no vale") {
		t.Fatal("el HTML debe avisar de la marca vencida")
	}
	md, err := Markdown(BuildView(r, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "Falso positivo (marcado por el operador):** binario propio del equipo") {
		t.Fatalf("el MD debe mostrar la marca")
	}
}
