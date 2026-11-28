//go:build integration

package integration

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"server-analytic/internal/schemacheck"
	rs "server-analytic/pkg/reportschema"
)

// TestConsole (spec 008, T070): la consola corre como usuario y el broker con sudo (root), lee
// un reporte 0600 de root, marca un falso positivo por la API, y los análisis siguientes lo
// muestran en Info y fuera del plan; si el archivo cambia, la marca vence.
func TestConsole(t *testing.T) {
	e := setup(t)
	cmd := exec.Command("go", "build", "-trimpath", "-o", filepath.Join(e.binDir, "server-analytic-console"), "./cmd/server-analytic-console")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	cmd.Dir = "../.."
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build consola: %v\n%s", err, b)
	}
	_ = os.Chmod(filepath.Join(e.binDir, "server-analytic-console"), 0o755)
	// Un archivo que marca la heurística de webshell (tiene sha256 y sigue marcado si cambia).
	if err := os.WriteFile(filepath.Join(e.binDir, "shell.php"), []byte(`<?php system($_GET["c"]); ?>`), 0o644); err != nil {
		t.Fatal(err)
	}

	scan := `/sa/server-analytic scan --plain --output-dir /out --data-dir /tmp/sadata --timeout 2m --skip filesystem >/dev/null 2>&1; `
	asTester := func(c string) string { return `su tester -c '` + c + `'` }
	script := `apt-get -qq update >/dev/null && apt-get -qq install -y sudo curl procps >/dev/null && ` +
		`useradd -m tester && echo 'tester ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/tester && ` +
		`sh /sa/seed.sh && cp /sa/shell.php /var/www/html/shell.php && /sa/server-analytic db import /sa/test.sadb --data-dir /tmp/sadata >/dev/null && mkdir -p /out/scan1 && ` + strings.Replace(scan, "/out", "/out/scan1", 1) +
		`stat -c 'REPORT-PERM %a %U' /out/scan1/*/report.json; ` +
		// La consola como usuario; el broker con sudo.
		// La consola exige una terminal interactiva: script(1) le da una pty y guarda la salida.
		asTester(`script -qfec "/sa/server-analytic-console --exe /sa/server-analytic --no-browser --output-dir /out/scan1 --data-dir /tmp/sadata" /tmp/console.log > /dev/null 2>&1 < /dev/null &`) + `; ` +
		`i=0; while ! grep -q "auth?t=" /tmp/console.log && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done; ` +
		`URL=$(grep -o "http://127.0.0.1:[0-9]*/auth?t=[^ ]*" /tmp/console.log | tr -d "\r"); BASE=${URL%%auth*}; echo "BASE=$BASE"; ` +
		// Procesos por su ejecutable real (pgrep -f también encuentra este mismo script).
		`for d in /proc/[0-9]*; do a=$(tr "\0" " " < $d/cmdline 2>/dev/null); u=$(awk "/^Uid/{print \$2}" $d/status 2>/dev/null); ` +
		`case "$a" in "/sa/server-analytic-console "*) echo "FRONT-UID $u"; echo ${d#/proc/} > /tmp/front.pid;; esac; ` +
		`case "$a" in "/sa/server-analytic console-broker"*) echo "BROKER-UID $u";; esac; done; ` +
		`C="curl -s -b /tmp/jar -c /tmp/jar"; $C -o /dev/null "$URL"; ` +
		`CSRF=$($C "${BASE}api/session" | grep -o "\"csrf\":\"[^\"]*\"" | cut -d\" -f4); ` +
		`ID=$($C "${BASE}api/reports" | grep -o "\"id\":\"[^\"]*\"" | head -1 | cut -d\" -f4); echo "ID=$ID"; ` +
		`$C "${BASE}api/reports" | grep -q "\"readable\":true" && echo READ-ROOT-REPORT; ` +
		`$C -o /dev/null "${BASE}api/report?id=$ID"; ` +
		`$C --compressed "${BASE}api/report/index?id=$ID" | tr "}" "\n" | grep shell.php | head -3; ` +
		`FP=$($C --compressed "${BASE}api/report/index?id=$ID" | tr "}" "\n" | grep "\"dom\":\"malware\"" | grep shell.php | head -1 | grep -o "[0-9a-f]\{64\}" | head -1); echo "FP=$FP"; ` +
		`$C -H "X-SA-CSRF: $CSRF" -H "Content-Type: application/json" -d "{\"id\":\"$ID\",\"fp\":\"$FP\",\"kind\":\"false_positive\",\"reason\":\"binario de prueba del equipo\"}" "${BASE}api/mark" | grep -q "\"mark\"" && echo MARK-OK; ` +
		`$C -H "X-SA-CSRF: $CSRF" -H "Content-Type: application/json" -d "{\"id\":\"$ID\",\"fp\":\"$FP\"}" "${BASE}api/inspect" | grep -q "\"suggestion\"" && echo INSPECT-OK; ` +
		`kill -INT $(cat /tmp/front.pid); sleep 3; ` +
		`left=0; for d in /proc/[0-9]*; do tr "\0" " " < $d/cmdline 2>/dev/null | grep -q "^/sa/server-analytic console-broker" && left=1; done; [ $left = 0 ] && echo NO-BROKER-LEFT; ` +
		`grep -q "Consola cerrada" /tmp/console.log && echo CLOSED-OK; ` +
		`grep -o "\"event\":\"[a-z_]*\"" /tmp/sadata/console/actions.ndjson | sort -u | tr "\n" " "; echo; ` +
		// Segundo análisis: la marca vale. Tercero: el archivo cambió y la marca vence.
		`mkdir -p /out/scan2 /out/scan3 && ` + strings.Replace(scan, "/out", "/out/scan2", 1) +
		`printf " " >> /var/www/html/shell.php; ` + strings.Replace(scan, "/out", "/out/scan3", 1) +
		`cp /tmp/sadata/console/actions.ndjson /out/console-actions.ndjson; echo "FPV=$FP"`
	out, log := run(t, e, "debian:12", script)
	for _, want := range []string{"REPORT-PERM 600 root", "READ-ROOT-REPORT", "MARK-OK", "INSPECT-OK", "NO-BROKER-LEFT", "CLOSED-OK", "BROKER-UID 0",
		`"event":"console_start"`, `"event":"mark"`, `"event":"console_stop"`} {
		if !strings.Contains(log, want) {
			t.Errorf("falta %q\n%s", want, tail(log, 60))
		}
	}
	for _, l := range strings.Split(log, "\n") {
		if strings.HasPrefix(l, "FRONT-UID ") && strings.TrimSpace(strings.TrimPrefix(l, "FRONT-UID ")) == "0" {
			t.Error("la consola (front) nunca corre como root")
		}
	}
	fp := ""
	for _, l := range strings.Split(log, "\n") {
		if strings.HasPrefix(l, "FPV=") {
			fp = strings.TrimPrefix(l, "FPV=")
		}
	}
	if len(fp) != 64 {
		t.Fatalf("no se encontró el hallazgo de malware de shell.php\n%s", tail(log, 60))
	}
	r2 := report(t, filepath.Join(out, "scan2"))
	f2 := find(r2, fp)
	if f2 == nil || f2.Severity != rs.SeverityInfo || f2.Evidence["operator_mark"] == nil {
		t.Fatalf("segundo análisis: el hallazgo marcado debe salir en Info con su marca: %+v", f2)
	}
	if r2.FixPlan != nil {
		for _, fx := range r2.FixPlan.Fixes {
			for _, x := range fx.Fingerprints {
				if x == fp {
					t.Fatalf("el hallazgo marcado no puede estar en el plan (%s)", fx.ID)
				}
			}
		}
	}
	r3 := report(t, filepath.Join(out, "scan3"))
	f3 := find(r3, fp)
	if f3 == nil || f3.Severity == rs.SeverityInfo || f3.Evidence["operator_mark_expired"] == nil {
		t.Fatalf("tercer análisis: el archivo cambió y la marca vence: %+v", f3)
	}
}

func report(t *testing.T, dir string) *rs.Report {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "*", "report.json"))
	sort.Strings(m)
	if len(m) == 0 {
		t.Fatalf("sin reporte en %s", dir)
	}
	b, _ := os.ReadFile(m[len(m)-1])
	if err := schemacheck.ValidateReport(b); err != nil {
		t.Fatalf("reporte inválido: %v", err)
	}
	var r rs.Report
	_ = json.Unmarshal(b, &r)
	return &r
}

func find(r *rs.Report, fp string) *rs.Finding {
	for i := range r.Findings {
		if r.Findings[i].Fingerprint == fp {
			return &r.Findings[i]
		}
	}
	return nil
}
