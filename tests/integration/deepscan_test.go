//go:build integration

package integration

import (
	"strings"
	"testing"
)

// TestDeepScanClasses (spec 011, US4 T033): las clases nuevas basadas en lectura de archivos —
// config de servidor web insegura y contenedor mal configurado — se detectan en un contenedor con
// casos sembrados, sin conectarse a ningún servicio. (La clase TLS se valida en pruebas unitarias
// con certificados generados en Go.)
func TestDeepScanClasses(t *testing.T) {
	e := setup(t)
	seed := strings.Join([]string{
		`mkdir -p /etc/nginx/conf.d /opt/app`,
		`printf 'server_tokens on;\nautoindex on;\n' > /etc/nginx/conf.d/bad.conf`,
		`printf 'FROM debian:latest\nADD https://x/y /y\n' > /opt/app/Dockerfile`,
		`printf 'services:\n  a:\n    privileged: true\n' > /opt/app/docker-compose.yml`,
	}, " && ")
	scan := `(/sa/server-analytic scan --plain --domains hardening --output-dir /out --data-dir /tmp/d --timeout 2m --no-diff || true)`
	out, log := run(t, e, distros["debian"], seed+" && "+scan)

	r, _ := loadReport(t, out)
	want := map[string]bool{"SA-HARD-WEB-001": false, "SA-HARD-CON-001": false}
	for _, f := range r.Findings {
		if _, ok := want[f.RuleID]; ok {
			want[f.RuleID] = true
		}
	}
	for id, found := range want {
		if !found {
			t.Errorf("no se detectó la clase nueva %s\n%s", id, tail(log, 20))
		}
	}
}
