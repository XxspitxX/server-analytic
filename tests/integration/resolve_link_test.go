//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"server-analytic/pkg/reportschema/fixplan"
)

// fakeTerm simula la terminal del escritorio: recibe "<flag> argv…", ejecuta el argv con
// script(1) (TTY real) alimentado por /tmp/term-input.sh y marca el final en /tmp/term-done.
const fakeTerm = `#!/bin/sh
shift
touch /tmp/fake-term-called
cmd=""
for a in "$@"; do cmd="$cmd '$a'"; done
sh /tmp/term-input.sh | TERM=xterm script -qec "$cmd" /tmp/term.log >/dev/null 2>&1
touch /tmp/term-done
`

// TestResolveLink (specs/004): enlace "Resolver" de punta a punta sin GUI, en Debian 12.
func TestResolveLink(t *testing.T) {
	e := setup(t)
	if err := os.WriteFile(filepath.Join(e.binDir, "fake-term"), []byte(fakeTerm), 0o755); err != nil {
		t.Fatal(err)
	}
	fixQ := fixplan.ID("quarantine:/var/www/html")
	// Entrada de la "terminal": Bubble Tea consulta la terminal en su init() (hasta 5 s).
	feed := func(confirm string) string {
		// Dos ventanas de 5 s: la de --link-session y la del fix que se re-ejecuta con sudo.
		return `printf '%s\n' "sleep 13; printf a; sleep 1; printf '` + confirm + `'; sleep 1; printf '\r'; sleep 12; printf '\n'" > /tmp/term-input.sh`
	}
	waitDone := `i=0; while [ ! -f /tmp/term-done ] && [ $i -lt 120 ]; do sleep 1; i=$((i+1)); done; cat /tmp/term.log >> /tmp/all-term.log 2>/dev/null; `
	asTester := func(cmd string) string {
		return `su tester -c 'HOME=/home/tester SA_TERMINAL="/sa/fake-term -e" ` + cmd + `'`
	}
	link := func(fix, host string) string {
		return `/sa/server-analytic fix --from-link "server-analytic://fix/` + fix + `?host=` + host + `" --output-dir /out --data-dir /tmp/sadata`
	}
	script := `apt-get -qq update >/dev/null && apt-get -qq install -y sudo >/dev/null && ` +
		`useradd -m tester && echo 'tester ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/tester && ` +
		`sh /sa/seed.sh && ` + scanCmd + ` >/dev/null; ` +
		`HOST=$(grep -o '"host_id": *"[0-9a-f]*"' /out/*/report.json | head -1 | grep -o '[0-9a-f]\{64\}'); echo "HOST=$HOST"; ` +
		// registro como usuario del escritorio
		asTester(`/sa/server-analytic fix --register-link --output-dir /out --data-dir /tmp/sadata`) + `; ` +
		`grep -q 'x-scheme-handler/server-analytic=server-analytic-fix.desktop;' /home/tester/.config/mimeapps.list && echo REG-OK; ` +
		`grep -q 'fix --from-link %u --output-dir "/out" --data-dir "/tmp/sadata"' /home/tester/.local/share/applications/server-analytic-fix.desktop && echo EXEC-OK; ` +
		// 1) mismo host, ID incorrecto: cancela
		`rm -f /tmp/term-done; ` + feed("FIX-000000") + `; ` + asTester(link(fixQ, `'"$HOST"'`)) + `; ` + waitDone +
		`[ -f /var/www/html/eicar.com ] && echo CASE1-PRESENT; ` +
		// la vista que abre el enlace ofrece la sesión paso a paso (spec 005, US4)
		`grep -q 'r resolve step by step' /tmp/term.log && echo VIEW-HAS-STEPS; ` +
		// 2) otro host: se niega
		`rm -f /tmp/term-done; printf '%s\n' "sleep 7; printf '\n'" > /tmp/term-input.sh; ` +
		asTester(link(fixQ, strings.Repeat("a", 64))) + `; ` + waitDone +
		`grep -q 'belongs to another machine' /tmp/term.log && echo CASE2-REFUSED; [ -f /var/www/html/eicar.com ] && echo CASE2-PRESENT; ` +
		// 3) mismo host, confirmado: cuarentena
		`rm -f /tmp/term-done; ` + feed(fixQ) + `; ` + asTester(link(fixQ, `'"$HOST"'`)) + `; ` + waitDone +
		`[ ! -e /var/www/html/eicar.com ] && echo CASE3-GONE; grep -o 'Resolved [0-9]* of [0-9]* findings' /tmp/term.log; ` +
		// 4) enlace malformado: no abre nada
		`rm -f /tmp/fake-term-called; ` + asTester(`/sa/server-analytic fix --from-link "server-analytic://fix/\$(id)?host=x" --output-dir /out --data-dir /tmp/sadata`) + `; echo "BAD-RC=$?"; ` +
		`[ ! -f /tmp/fake-term-called ] && echo CASE4-NOTHING-OPENED; grep -q rejected /home/tester/.cache/server-analytic/link.log && echo CASE4-LOGGED; ` +
		// baja exacta
		asTester(`/sa/server-analytic fix --unregister-link`) + ` >/dev/null; ` +
		`[ ! -e /home/tester/.local/share/applications/server-analytic-fix.desktop ] && [ ! -e /home/tester/.config/mimeapps.list ] && echo UNREG-OK; ` +
		`cp /tmp/sadata/fixes/actions.ndjson /out/actions.ndjson 2>/dev/null; tail -c 2500 /tmp/all-term.log`
	out, log := run(t, e, "debian:12", script)
	for _, want := range []string{"REG-OK", "EXEC-OK", "CASE1-PRESENT", "VIEW-HAS-STEPS", "CASE2-REFUSED", "CASE2-PRESENT", "CASE3-GONE",
		"Resolved 1 of 1 findings", "BAD-RC=10", "CASE4-NOTHING-OPENED", "CASE4-LOGGED", "UNREG-OK"} {
		if !strings.Contains(log, want) {
			t.Errorf("falta %q\n%s", want, tail(log, 60))
		}
	}
	attempts := readAttempts(t, filepath.Join(out, "actions.ndjson"))
	var got []string
	for _, a := range attempts {
		got = append(got, a.FixID+":"+a.Outcome)
	}
	if strings.Join(got, ",") != fixQ+":cancelled,"+fixQ+":applied" {
		t.Fatalf("intentos = %v (el caso de otro host no debe registrar nada)", got)
	}
}
