package report

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestHTMLFixPlanSection(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/golden/report-fixplan.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := ReadReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := HTML(BuildView(r, nil))
	if err != nil {
		t.Fatal(err)
	}
	h := string(b)
	if !strings.Contains(h, `<h2 id="sec-fixes">Plan de soluciones</h2>`) {
		t.Fatal("falta la sección Plan de soluciones")
	}
	if !strings.Contains(h, `data-fix-command="sudo ./run.sh fix FIX-3A9C1E"`) {
		t.Fatal("falta el botón Fix con el comando de la solución")
	}
	// El hallazgo cubierto por FIX-3A9C1E también tiene su botón en el plan de acción.
	if n := strings.Count(h, `data-fix-command="sudo ./run.sh fix FIX-3A9C1E"`); n < 2 {
		t.Fatalf("el hallazgo cubierto debe tener su botón Fix (hay %d)", n)
	}
	// Una solución solo guía sin comando no tiene botón.
	if strings.Contains(h, `data-fix-command=""`) {
		t.Fatal("no debe haber botones con comando vacío")
	}
	// Principio I: el reporte no hace peticiones ni apunta a servicios locales.
	for _, bad := range []string{"fetch(", "XMLHttpRequest", "<form", "http://localhost", "http://127.0.0.1", "WebSocket", "<link ", "src=\"http"} {
		if strings.Contains(h, bad) {
			t.Fatalf("el HTML no debe contener %q", bad)
		}
	}
	if !regexp.MustCompile(`Content-Security-Policy" content="default-src 'none'`).MatchString(h) {
		t.Fatal("falta la CSP default-src 'none'")
	}
	md, err := Markdown(BuildView(r, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "## Plan de soluciones") || !strings.Contains(string(md), "`sudo ./run.sh fix FIX-3A9C1E`") {
		t.Fatal("el Markdown debe incluir la tabla del plan de soluciones")
	}
}
