//go:build integration

package integration

import (
	"strings"
	"testing"

	rs "server-analytic/pkg/reportschema"
)

// TestFixPlanGrouping (specs/003, US2, SC-003/SC-004): 100 alertas de malware dentro de un
// paquete del SO y las vulnerabilidades de ese paquete deben quedar en UNA sola solución.
func TestFixPlanGrouping(t *testing.T) {
	e := setup(t)
	// 100 copias de EICAR registradas en la lista de archivos de dpkg del paquete bash (que la
	// base de prueba marca como vulnerable): el inventario las atribuye a bash.
	prep := `mkdir -p /var/www/html/pkgdata && i=0; while [ $i -lt 100 ]; do ` +
		`printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /var/www/html/pkgdata/e$i.com; ` +
		`echo /var/www/html/pkgdata/e$i.com >> /var/lib/dpkg/info/bash.list; i=$((i+1)); done && `
	out, log := run(t, e, "debian:12", prep+scanCmd)
	r, _ := loadReport(t, out)
	if r.FixPlan == nil {
		t.Fatalf("el reporte no tiene fix_plan\n%s", tail(log, 30))
	}
	var bash *rs.Fix
	for i, f := range r.FixPlan.Fixes {
		if f.Target.Name == "bash" {
			bash = &r.FixPlan.Fixes[i]
		}
	}
	if bash == nil {
		t.Fatalf("no hay solución para bash: %+v", r.FixPlan.Fixes)
	}
	malware := 0
	for _, f := range r.Findings {
		if f.Domain == rs.DomainMalware && strings.HasPrefix(str(f.Evidence["path"]), "/var/www/html/pkgdata/") {
			malware++
		}
	}
	if malware != 100 {
		t.Fatalf("se esperaban 100 alertas EICAR, hubo %d", malware)
	}
	if bash.Action != rs.FixUpgrade || bash.Counts.Total < 101 {
		t.Fatalf("bash debe ser 1 upgrade con sus vulnerabilidades + 100 alertas: %+v", *bash)
	}
	if n, f := len(r.FixPlan.Fixes), len(r.Findings); n*10 > f*3 {
		t.Fatalf("SC-004: %d soluciones para %d hallazgos (> 30 %%)", n, f)
	}
	t.Logf("%d hallazgos → %d soluciones; bash: %s (%d)", len(r.Findings), len(r.FixPlan.Fixes), bash.Title, bash.Counts.Total)
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
