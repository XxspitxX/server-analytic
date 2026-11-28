package report

import (
	"os"
	"strings"
	"testing"

	rs "server-analytic/pkg/reportschema"
)

func fixplanReport(t *testing.T) *rs.Report {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/golden/report-fixplan.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := ReadReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func render(t *testing.T, r *rs.Report) string {
	t.Helper()
	b, err := HTML(BuildView(r, nil))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestResolveButtonLinux(t *testing.T) {
	r := fixplanReport(t)
	h := render(t, r)
	link := `data-fix-link="server-analytic://fix/FIX-3A9C1E?host=` + r.Host.HostID + `"`
	if !strings.Contains(h, ">Resolver<") || !strings.Contains(h, link) || !strings.Contains(h, `data-fix-command="sudo ./run.sh fix FIX-3A9C1E"`) {
		t.Fatalf("falta el botón Resolver con enlace y comando")
	}
	if strings.Count(h, link) < 2 {
		t.Fatal("el hallazgo cubierto también debe tener el enlace")
	}
	if !strings.Contains(h, "window.location.href=link") || !strings.Contains(h, `id="fixhint"`) {
		t.Fatal("el JS debe navegar al enlace y mostrar el aviso")
	}
	// Sin confirmar que el enlace está registrado en este equipo (Linux), el botón no navega:
	// un esquema sin registrar abre la tienda de aplicaciones (GNOME Software, Microsoft Store).
	if !strings.Contains(h, "go=link&&lx&&on()") || !strings.Contains(h, "./run.sh fix --register-link") || !strings.Contains(h, `id="fixon"`) || !strings.Contains(h, `id="fixstop"`) {
		t.Fatal("la navegación al enlace debe exigir Linux y la confirmación de registro")
	}
	for _, bad := range []string{"fetch(", "XMLHttpRequest", "<form", "http://localhost", "http://127.0.0.1", "WebSocket"} {
		if strings.Contains(h, bad) {
			t.Fatalf("el HTML no debe contener %q", bad)
		}
	}
}

func TestResolveButtonCopiesOnlyElsewhere(t *testing.T) {
	cases := map[string]func(r *rs.Report){
		"windows": func(r *rs.Report) { r.Host.OSFamily = "windows" },
		"darwin":  func(r *rs.Report) { r.Host.OSFamily = "darwin" },
		"legacy":  func(r *rs.Report) { r.Tool.Flavor = "legacy" },
	}
	for name, mutate := range cases {
		r := fixplanReport(t)
		mutate(r)
		h := render(t, r)
		if strings.Contains(h, "data-fix-link=") {
			t.Fatalf("%s: no debe haber enlace", name)
		}
		if !strings.Contains(h, `data-fix-command="sudo ./run.sh fix FIX-3A9C1E"`) {
			t.Fatalf("%s: debe seguir copiando el comando", name)
		}
	}
	// La solución informativa "vigilar" nunca lleva enlace.
	r := fixplanReport(t)
	r.FixPlan.Fixes[0].Key = "pkg-unfixed"
	if fixLink(r.FixPlan.Fixes[0], r) != "" {
		t.Fatal("la solución \"vigilar\" no debe tener enlace")
	}
	// Un host_id inválido tampoco genera enlace.
	r = fixplanReport(t)
	r.Host.HostID = "X"
	if fixLink(r.FixPlan.Fixes[0], r) != "" {
		t.Fatal("host inválido no debe generar enlace")
	}
}

// TestResolveGuidanceLinux (spec 010, US1 T006): el reporte Linux siempre trae el comando a
// copiar y guía clara cuando el enlace no abre: diagnóstico (--link-status) y registro
// (--register-link). Así "Resolver" nunca deja al operador sin saber qué hacer (FR-005/FR-006).
func TestResolveGuidanceLinux(t *testing.T) {
	r := fixplanReport(t)
	h := render(t, r)
	if !strings.Contains(h, `data-fix-command="sudo ./run.sh fix FIX-3A9C1E"`) {
		t.Fatal("el comando a copiar debe estar siempre presente en el botón")
	}
	for _, want := range []string{"server-analytic fix --link-status", "./run.sh fix --register-link", "ya tiene el comando copiado"} {
		if !strings.Contains(h, want) {
			t.Fatalf("falta la guía de \"Resolver\": %q", want)
		}
	}
}

// TestReportInteractiveUI (spec 010, US2 T012): el reporte trae los controles de paginación,
// navegación rápida y orden de tablas, de forma autocontenida (sin recursos externos). Todas las
// filas siguen en el DOM (base para legible-sin-JS, FR-004/SC-006).
func TestReportInteractiveUI(t *testing.T) {
	r := fixplanReport(t)
	h := render(t, r)
	for _, want := range []string{
		`id="jsnav"`, `href="#sec-plan"`, `id="sec-areas"`, // navegación rápida
		`id="ppager"`, `id="pprev"`, `id="pnext"`, `id="fnomatch"`, // paginación
		`table[data-sortable] th.sortable`, `th class="sortable"`, // orden de tablas
	} {
		if !strings.Contains(h, want) {
			t.Errorf("falta el elemento de UI: %q", want)
		}
	}
	// Autocontenido: sin recursos externos ni red (Principio I).
	for _, bad := range []string{"http://", "https://", "//cdn", "src=\"http", "fetch(", "XMLHttpRequest", "WebSocket", "<link rel=\"stylesheet\""} {
		if strings.Contains(h, bad) {
			t.Errorf("el reporte no debe contener %q (recurso externo/red)", bad)
		}
	}
}
