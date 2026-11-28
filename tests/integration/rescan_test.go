//go:build integration

package integration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rs "server-analytic/pkg/reportschema"
)

// TestRescanUpdateLoop (spec 009, T030): el ciclo análisis inicial → arreglar → `scan --update`
// → ver-lo-que-queda actualiza el mismo proyecto en su lugar, sin crear una carpeta nueva por
// corrida (FR-001/SC-001), agrega un punto de progreso por corrida (FR-004) y marca como
// resuelto el hallazgo arreglado (FR-002/SC-002).
func TestRescanUpdateLoop(t *testing.T) {
	e := setup(t)
	img := distros["debian"]

	// Dos corridas de --update en el mismo contenedor (mismo hostname → mismo proyecto), con un
	// arreglo en medio: se quita el binario SUID sembrado (/usr/local/bin/helper).
	// El análisis sale con un código ≠ 0 según la severidad máxima, así que cada scan se envuelve
	// con `|| true` para no cortar la secuencia encadenada.
	scan := `(/sa/server-analytic scan --update --plain --domains filesystem --output-dir /out --data-dir /tmp/sadata --timeout 2m --no-diff || true)`
	script := strings.Join([]string{
		`sh /sa/seed.sh`,
		`/sa/server-analytic db import /sa/test.sadb --data-dir /tmp/sadata >/dev/null`,
		scan, `echo RUN1_DONE`,
		`rm -f /usr/local/bin/helper`, // el arreglo: el SUID deja de existir
		scan, `echo RUN2_DONE`,
		`echo DIRS`, `ls -1 /out`,
	}, " && ")

	out, log := run(t, e, img, script)
	if !strings.Contains(log, "RUN2_DONE") {
		t.Fatalf("las dos corridas no completaron:\n%s", tail(log, 40))
	}

	// FR-001/SC-001: una sola carpeta de proyecto en /out, sin carpetas <hostname>-<timestamp>
	// ni restos de staging.
	ents, _ := os.ReadDir(out)
	var dirs []string
	for _, d := range ents {
		if d.IsDir() {
			dirs = append(dirs, d.Name())
		}
	}
	if len(dirs) != 1 {
		t.Fatalf("FR-001: se esperaba 1 carpeta de proyecto, hay %d: %v", len(dirs), dirs)
	}
	if strings.HasPrefix(dirs[0], ".sa-staging") || strings.Contains(dirs[0], "-20") {
		t.Fatalf("FR-001: la carpeta no es el proyecto estable: %q", dirs[0])
	}

	b, err := os.ReadFile(filepath.Join(out, dirs[0], "report.json"))
	if err != nil {
		t.Fatalf("proyecto ilegible: %v", err)
	}
	var r rs.Report
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if r.SchemaVersion != "1.8.0" {
		t.Errorf("schema_version = %q, esperaba 1.8.0", r.SchemaVersion)
	}

	// FR-004: un punto de progreso por corrida.
	if len(r.ProgressHistory) != 2 {
		t.Errorf("FR-004: se esperaban 2 puntos de progreso, hay %d", len(r.ProgressHistory))
	}

	// FR-002/SC-002: el SUID arreglado quedó resuelto; el secreto .env sigue abierto.
	var suid, env *rs.Finding
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.RuleID == "SA-FS-SUID-001" && f.Evidence["path"] == "/usr/local/bin/helper" {
			suid = f
		}
		if f.RuleID == "SA-FS-SEC-002" && f.Evidence["path"] == "/home/app/.env" {
			env = f
		}
	}
	if suid == nil {
		t.Fatal("el hallazgo SUID no aparece en el proyecto (debería quedar como resuelto)")
	}
	if suid.Status != rs.StatusResolved {
		t.Errorf("SC-002: el SUID arreglado debería ser resolved, es %q", suid.Status)
	}
	if suid.ResolvedAt == nil {
		t.Errorf("el SUID resuelto debería tener resolved_at")
	}
	if env == nil || env.Status != rs.StatusStillOpen {
		t.Errorf("el secreto .env debería seguir abierto (still_open), es %v", env)
	}
}
