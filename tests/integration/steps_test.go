//go:build integration

package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"server-analytic/pkg/reportschema/fixplan"
)

// TestStepByStep (specs/005): sesión "resolve step by step" de punta a punta en Debian 12, con
// la terminal simulada por script(1). La sesión no usa Bubble Tea (no hay espera de 5 s), y el
// lector de la sesión no lee de más: lo que se escribe para la shell del operador queda en la
// terminal hasta que la shell lo lee.
func TestStepByStep(t *testing.T) {
	e := setup(t)
	fixQ := fixplan.ID("quarantine:/var/www/html")
	steps := `SHELL=/bin/sh TERM=xterm timeout 240 script -qec "/sa/server-analytic fix ` + fixQ + ` --steps --output-dir /out --data-dir /tmp/sadata" `
	// Cada respuesta se escribe después de una pausa; la shell recibe `exit`. La primera espera
	// 7 s: al iniciar, el binario (init de Bubble Tea/termenv) consulta el color de fondo de la
	// terminal y lee la entrada hasta 5 s por byte; `script` no contesta, así que nada debe
	// escribirse en esa ventana.
	feed := func(answers ...string) string {
		var b strings.Builder
		b.WriteString("(sleep 7")
		for _, a := range answers {
			b.WriteString("; printf '" + a + "\\n'; sleep 2")
		}
		b.WriteString("; sleep 60)")
		return b.String()
	}
	script := `sh /sa/seed.sh && ` + scanCmd + ` >/dev/null; ` +
		// Caso 2: q en el primer paso → detenida, nada se ejecuta.
		feed(fixQ, "q") + ` | ` + steps + `/tmp/stop.txt >/dev/null 2>&1; echo "STOP-RC=$?"; ` +
		`[ -f /var/www/html/eicar.com ] && echo STOP-EICAR-PRESENT; ` +
		// Caso 1: info → c; chmod → m + exit (en la shell) + y; cuarentena → r + y; grep/lsof → s.
		feed(fixQ, "c", "m", "exit", "y", "r", "y", "s") + ` | ` + steps + `/tmp/steps.txt >/dev/null 2>&1; echo "STEPS-RC=$?"; ` +
		`[ ! -e /var/www/html/eicar.com ] && echo STEPS-EICAR-GONE; ls /tmp/sadata/quarantine/*.bin >/dev/null 2>&1 && echo STEPS-QUARANTINED; ` +
		`grep -q 'Steps (4):' /tmp/steps.txt && echo PREVIEW-OK; ` +
		`grep -q 'Your shell' /tmp/steps.txt && echo SHELL-OPENED; ` +
		`grep -o 'Resolved [0-9]* of [0-9]* findings' /tmp/steps.txt; ` +
		`grep -o 'Summary: [^\r]*' /tmp/steps.txt; ` +
		`cp /tmp/sadata/fixes/actions.ndjson /out/actions.ndjson 2>/dev/null; tail -c 3000 /tmp/steps.txt`
	out, log := run(t, e, "debian:12", script)
	for _, want := range []string{"STOP-RC=3", "STOP-EICAR-PRESENT", "STEPS-RC=0", "STEPS-EICAR-GONE", "STEPS-QUARANTINED",
		"PREVIEW-OK", "SHELL-OPENED", "Resolved 1 of 1 findings", "Summary: 1 run · 1 done manually · 1 skipped · 1 info"} {
		if !strings.Contains(log, want) {
			t.Errorf("falta %q\n%s", want, tail(log, 80))
		}
	}
	attempts := readAttempts(t, filepath.Join(out, "actions.ndjson"))
	if len(attempts) != 2 {
		t.Fatalf("dos sesiones registradas: %+v", attempts)
	}
	if a := attempts[0]; a.Mode != "steps" || a.Outcome != "stopped" || len(a.Steps) != 0 {
		t.Fatalf("sesión detenida: %+v", a)
	}
	a := attempts[1]
	var got []string
	for _, s := range a.Steps {
		got = append(got, s.Kind+":"+s.Status)
	}
	if a.Mode != "steps" || a.Outcome != "completed" || strings.Join(got, ",") != "info:done,manual:done_manually,run:done,manual:skipped" {
		t.Fatalf("registro: mode=%s outcome=%s pasos=%v", a.Mode, a.Outcome, got)
	}
	if a.Rescan == nil || a.Rescan.Resolved != a.Rescan.Total {
		t.Fatalf("re-análisis: %+v", a.Rescan)
	}
}
