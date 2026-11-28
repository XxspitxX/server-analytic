//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	rs "server-analytic/pkg/reportschema"
)

// Edge case de interrupción: SIGINT a mitad del análisis conserva lo hallado.
func TestInterrupt(t *testing.T) {
	e := setup(t)
	script := `sh /sa/seed.sh && /sa/server-analytic db import /sa/test.sadb --data-dir /tmp/sadata >/dev/null &&
(/sa/server-analytic scan --plain --output-dir /out --data-dir /tmp/sadata --full-disk --yes & P=$!; sleep 6; kill -INT $P; wait $P; true);
find / -xdev -name 'findings.ndjson' -not -path '/out/*' 2>/dev/null | sed 's/^/LEAK:/' | head -1`
	out, log := run(t, e, distros["debian"], script)
	if strings.Contains(log, "LEAK:") {
		t.Errorf("quedaron archivos fuera del output-dir: %s", log)
	}
	r, dir := loadReport(t, out)
	if r.Status != rs.ScanInterrupted {
		t.Fatalf("status=%s (esperado interrupted)", r.Status)
	}
	nd, _ := os.ReadFile(filepath.Join(dir, "findings.ndjson"))
	n := strings.Count(string(nd), `"type":"finding"`)
	if n == 0 || n < len(r.Findings) {
		t.Fatalf("ndjson con %d hallazgos, reporte %d", n, len(r.Findings))
	}
	partial := 0
	for _, d := range r.Domains {
		if d.Status == rs.DomainPartial {
			partial++
		}
	}
	if partial == 0 {
		t.Fatal("debe haber dominios sin terminar")
	}
}
