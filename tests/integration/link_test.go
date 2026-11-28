//go:build integration

package integration

import (
	"strings"
	"testing"
)

// TestResolveLinkRegistration (spec 010, US1 T031): en un Linux limpio, el diagnóstico informa
// "no registrado", el registro lo asocia (sin sudo, como usuario) y el diagnóstico vuelve a
// informar "registrado". Así el operador sabe por qué "Resolver" abre o no una terminal (SC-003).
func TestResolveLinkRegistration(t *testing.T) {
	e := setup(t)
	script := strings.Join([]string{
		`(useradd -m u >/dev/null 2>&1 || adduser -D u)`,
		`su u -s /bin/sh -c 'export HOME=/home/u; ` +
			`echo "== STATUS1 =="; /sa/server-analytic fix --link-status; ` +
			`echo "== REGISTER =="; /sa/server-analytic fix --register-link; ` +
			`echo "== STATUS2 =="; /sa/server-analytic fix --link-status'`,
	}, " && ")
	_, log := run(t, e, distros["debian"], script)

	i1 := strings.Index(log, "== STATUS1 ==")
	ir := strings.Index(log, "== REGISTER ==")
	i2 := strings.Index(log, "== STATUS2 ==")
	if i1 < 0 || ir < 0 || i2 < 0 {
		t.Fatalf("salida incompleta:\n%s", tail(log, 40))
	}
	status1, register, status2 := log[i1:ir], log[ir:i2], log[i2:]

	if !strings.Contains(status1, "NO está registrado") {
		t.Errorf("STATUS1 debería decir no registrado:\n%s", status1)
	}
	if !strings.Contains(register, "Registered server-analytic:// links") {
		t.Errorf("REGISTER debería confirmar el registro:\n%s", register)
	}
	if !strings.Contains(status2, "está registrado para este usuario") || strings.Contains(status2, "NO está registrado") {
		t.Errorf("STATUS2 debería decir registrado:\n%s", status2)
	}
}
