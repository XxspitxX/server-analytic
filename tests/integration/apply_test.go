//go:build integration

package integration

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"server-analytic/pkg/reportschema/fixplan"
)

// Imágenes completas (con dnf/zypper/apk/pacman) y cómo instalar `script` (util-linux) para
// simular la terminal interactiva sin dependencias nuevas.
var applyDistros = map[string]struct{ image, prep, pkg string }{
	"debian":   {"debian:12", "true", "bash"},
	"rocky":    {"rockylinux:9", "dnf -y -q install util-linux >/dev/null", "bash"},
	"fedora":   {"fedora:40", "dnf -y -q install util-linux >/dev/null", "bash"},
	"oracle":   {"oraclelinux:8", "dnf -y -q install util-linux >/dev/null", "bash"},
	"amzn":     {"amazonlinux:2023", "dnf -y -q install util-linux >/dev/null", "bash"},
	"opensuse": {"opensuse/leap:15", "zypper -n -q install util-linux >/dev/null", "bash"},
	"alpine":   {"alpine:3.20", "apk add -q util-linux-misc >/dev/null", "busybox"},
	"arch":     {"archlinux:base", "true", "bash"},
}

func applySelected() []string {
	if s := os.Getenv("SA_APPLY_DISTROS"); s != "" {
		return strings.Split(s, ",")
	}
	return []string{"debian", "rocky", "fedora", "oracle", "amzn", "opensuse", "alpine", "arch"}
}

// TestApply (specs/003, US3; constitución III v2.0.0): en cada familia, con la terminal
// simulada por `script`: sin TTY no se aplica nada; un ID mal escrito cancela; la cuarentena
// confirmada mueve el archivo y el re-análisis lo da por resuelto; el upgrade ejecuta el
// gestor de paquetes real; con el archivo de política no-apply no se aplica nada.
func TestApply(t *testing.T) {
	e := setup(t)
	fixQ := fixplan.ID("quarantine:/var/www/html")
	for _, name := range applySelected() {
		d, ok := applyDistros[name]
		if !ok {
			t.Fatalf("distro desconocida: %s", name)
		}
		t.Run(name, func(t *testing.T) {
			fixB := fixplan.ID("pkg:" + d.pkg)
			fixCmd := func(id string) string {
				return `TERM=xterm timeout 240 script -qec "/sa/server-analytic fix ` + id + ` --output-dir /out --data-dir /tmp/sadata" /dev/null`
			}
			feed := func(confirm string) string {
				// Bubble Tea consulta el color de fondo de la terminal en su init() y espera la
				// respuesta hasta 5 s leyendo la entrada; `script` no contesta, así que se escribe
				// después de esa ventana.
				return `(sleep 7; printf a; sleep 1; printf '%s' '` + confirm + `'; sleep 1; printf '\r'; sleep 4; printf q)`
			}
			script := d.prep + ` && sh /sa/seed.sh && ` + scanCmd + ` >/dev/null; ` +
				// 1) sin terminal: solo lista el plan, nunca aplica
				`/sa/server-analytic fix ` + fixQ + ` --output-dir /out --data-dir /tmp/sadata </dev/null >/dev/null; ` +
				`[ -f /var/www/html/eicar.com ] && echo CASE1-EICAR-PRESENT; ` +
				// 2) confirmación incorrecta: cancela
				feed("FIX-000000") + ` | ` + fixCmd(fixQ) + ` >/dev/null 2>&1; ` +
				`echo CASE2-RC=$?; [ -f /var/www/html/eicar.com ] && echo CASE2-EICAR-PRESENT; ` +
				// 3) cuarentena confirmada
				feed(fixQ) + ` | ` + fixCmd(fixQ) + ` > /tmp/case3.txt 2>&1; ` +
				`[ ! -e /var/www/html/eicar.com ] && echo CASE3-EICAR-GONE; grep -o 'Resolved [0-9]* of [0-9]* findings' /tmp/case3.txt; ` +
				`ls /tmp/sadata/quarantine/*.bin >/dev/null 2>&1 && echo CASE3-QUARANTINED; ` +
				// 4) upgrade con el gestor de paquetes real
				feed(fixB) + ` | ` + fixCmd(fixB) + ` > /tmp/case4.txt 2>&1; echo CASE4-DONE; ` +
				// 5) política del servidor: no se aplica nada
				`mkdir -p /etc/server-analytic && touch /etc/server-analytic/no-apply; ` +
				feed(fixB) + ` | ` + fixCmd(fixB) + ` > /tmp/case5.txt 2>&1; ` +
				`grep -q 'disabled on this machine by policy' /tmp/case5.txt && echo CASE5-DISABLED; ` +
				`cp /tmp/sadata/fixes/actions.ndjson /out/actions.ndjson 2>/dev/null; echo '--- case3 ---'; tail -c 2500 /tmp/case3.txt; echo '--- case4 ---'; tail -c 1500 /tmp/case4.txt`
			out, log := run(t, e, d.image, script)
			for _, want := range []string{"CASE1-EICAR-PRESENT", "CASE2-EICAR-PRESENT", "CASE3-EICAR-GONE", "CASE3-QUARANTINED", "Resolved 1 of 1 findings", "CASE5-DISABLED"} {
				if !strings.Contains(log, want) {
					t.Errorf("falta %q\n%s", want, tail(log, 120))
				}
			}
			attempts := readAttempts(t, filepath.Join(out, "actions.ndjson"))
			var outcomes []string
			for _, a := range attempts {
				outcomes = append(outcomes, a.FixID+":"+a.Outcome)
			}
			want := []string{fixQ + ":cancelled", fixQ + ":applied", fixB + ":applied"}
			if strings.Join(outcomes, ",") != strings.Join(want, ",") {
				t.Fatalf("intentos = %v, want %v\n%s", outcomes, want, tail(log, 40))
			}
			up := attempts[2]
			if len(up.Steps) == 0 {
				t.Fatal("el upgrade no ejecutó comandos")
			}
			for _, s := range up.Steps {
				if s.ExitCode != 0 || !filepath.IsAbs(s.Argv[0]) {
					t.Fatalf("paso %v: exit %d\n%s", s.Argv, s.ExitCode, s.OutputTail)
				}
			}
			if up.Rescan == nil {
				t.Fatal("el upgrade debe re-analizar los dominios afectados")
			}
			t.Logf("%s: upgrade %v · verificación %+v · rescan %+v", name, up.Steps[len(up.Steps)-1].Argv, up.Verification, up.Rescan)
		})
	}
}

type attempt struct {
	FixID   string `json:"fix_id"`
	Mode    string `json:"mode"`
	Outcome string `json:"outcome"`
	Steps   []struct {
		Argv       []string `json:"argv"`
		ExitCode   int      `json:"exit_code"`
		OutputTail string   `json:"output_tail"`
		Kind       string   `json:"kind"`
		Status     string   `json:"status"`
	} `json:"steps"`
	Verification *struct {
		Passed bool   `json:"passed"`
		Detail string `json:"detail"`
	} `json:"verification"`
	Rescan *struct {
		Resolved int `json:"resolved"`
		Total    int `json:"total"`
	} `json:"rescan"`
}

func readAttempts(t *testing.T, path string) []attempt {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("no hay registro de acciones: %v", err)
	}
	defer f.Close()
	var out []attempt
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		var a attempt
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
			t.Fatalf("línea inválida en actions.ndjson: %v", err)
		}
		out = append(out, a)
	}
	return out
}
