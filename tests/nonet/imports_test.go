// Package nonet verifica que el escáner no contenga código de red (Principio I).
package nonet

import (
	"os/exec"
	"strings"
	"testing"
)

var forbidden = []string{"net/http", "crypto/tls", "net/smtp", "net/rpc", "net/http/httptrace", "golang.org/x/net/http2"}

func TestNoNetworkImports(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "server-analytic/cmd/server-analytic").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	deps := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		deps[strings.TrimSpace(l)] = true
	}
	for _, f := range forbidden {
		if deps[f] {
			why, _ := exec.Command("go", "mod", "why", "-m", f).CombinedOutput()
			t.Errorf("el escáner importa %s (prohibido por el Principio I)\n%s", f, why)
		}
	}
}

func deps(t *testing.T, pkgs ...string) map[string]bool {
	t.Helper()
	out, err := exec.Command("go", append([]string{"list", "-deps"}, pkgs...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	m := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		m[strings.TrimSpace(l)] = true
	}
	return m
}

// TestConsoleImports (spec 008, research R1 y R16): la consola es el único binario con red y
// nunca arrastra el código que ejecuta comandos, aplica soluciones o analiza el sistema; eso
// vive en el broker, dentro del binario sin red.
func TestConsoleImports(t *testing.T) {
	d := deps(t, "server-analytic/cmd/server-analytic-console")
	for p := range d {
		for _, bad := range []string{"server-analytic/internal/apply", "server-analytic/internal/sysexec", "server-analytic/internal/detectors",
			"server-analytic/internal/inspect", "server-analytic/internal/marks", "server-analytic/internal/broker/serve"} {
			if p == bad || strings.HasPrefix(p, bad+"/") {
				t.Errorf("la consola importa %s", p)
			}
		}
	}
}

// TestNoNetInSharedPackages: los paquetes que comparten la consola y el binario del análisis
// (o que usa el broker) no tienen código de red.
func TestNoNetInSharedPackages(t *testing.T) {
	d := deps(t, "server-analytic/internal/broker", "server-analytic/internal/broker/index", "server-analytic/internal/broker/serve",
		"server-analytic/internal/inspect", "server-analytic/internal/marks", "server-analytic/internal/redact",
		"server-analytic/internal/console/policy", "server-analytic/internal/console/ai/configtmpl")
	for _, f := range forbidden {
		if d[f] {
			t.Errorf("un paquete compartido importa %s", f)
		}
	}
}

// TestNoAIInAnalysis (spec 011, FR-013/FR-015): el análisis corre SIN ninguna IA. El binario de
// análisis NO arrastra el cliente de IA de la consola — cero dependencia de IA en el scan, para
// servidores sin vLLM ni IA local.
func TestNoAIInAnalysis(t *testing.T) {
	d := deps(t, "server-analytic/cmd/server-analytic")
	// configtmpl es solo una plantilla de console.yaml (texto); no es inferencia ni cliente de IA.
	const tmpl = "server-analytic/internal/console/ai/configtmpl"
	for p := range d {
		if p == "server-analytic/internal/console/ai" || (strings.HasPrefix(p, "server-analytic/internal/console/ai/") && p != tmpl) {
			why, _ := exec.Command("go", "mod", "why", p).CombinedOutput()
			t.Errorf("el análisis importa el cliente de IA (%s): debe correr sin IA (FR-015)\n%s", p, why)
		}
	}
}
