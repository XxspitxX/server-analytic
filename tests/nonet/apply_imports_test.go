package nonet

import (
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const applyPkg = "server-analytic/internal/apply"

// TestScanDoesNotImportApply (constitución III v2.0.0, SC-008): el análisis nunca enlaza el
// modo Apply. Solo el archivo del subcomando fix puede importarlo, y ningún paquete que use
// el análisis depende de él.
func TestScanDoesNotImportApply(t *testing.T) {
	files, _ := filepath.Glob("../../internal/cli/*.go")
	fset := token.NewFileSet()
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			if strings.Trim(im.Path.Value, `"`) == applyPkg && filepath.Base(f) != "fix_apply.go" && !strings.HasSuffix(f, "_test.go") {
				t.Errorf("%s importa %s: solo internal/cli/fix_apply.go puede hacerlo", f, applyPkg)
			}
		}
	}
	scanPkgs := []string{
		"server-analytic/internal/engine/...", "server-analytic/internal/detectors/...",
		"server-analytic/internal/report", "server-analytic/internal/ui/live", "server-analytic/internal/inventory",
		"server-analytic/internal/sysexec", "server-analytic/internal/sysfs", "server-analytic/internal/vulndb",
		"server-analytic/internal/remediation", "server-analytic/pkg/reportschema/...",
		// Spec 008: la consola (y su broker) nunca aplica soluciones.
		"server-analytic/internal/broker/...", "server-analytic/internal/inspect", "server-analytic/internal/marks",
		"server-analytic/cmd/server-analytic-console",
	}
	out, err := exec.Command("go", append([]string{"list", "-deps"}, scanPkgs...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(l) == applyPkg {
			t.Fatalf("un paquete del análisis depende de %s", applyPkg)
		}
	}
}

// TestApplyHasNoNetworkCode: Apply invoca al gestor de paquetes del SO, pero no abre
// conexiones por sí mismo (constitución I).
func TestApplyHasNoNetworkCode(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", applyPkg).CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		switch strings.TrimSpace(l) {
		case "net/http", "net/rpc", "crypto/tls", "net/smtp":
			t.Fatalf("%s importa %s", applyPkg, l)
		}
	}
}

const desktopPkg = "server-analytic/internal/desktop"

// desktopFiles son los únicos archivos de internal/cli que pueden importar internal/desktop:
//   - fix_link.go: enlace "Resolver" (constitución III, "Integraciones de escritorio");
//   - console.go y here.go: la consola de análisis local (constitución I, "Consola de análisis
//     local"): lanzar el binario de la consola y abrir la shell del usuario en "Abrir terminal
//     aquí". Ninguno se usa durante el análisis.
var desktopFiles = map[string]bool{"fix_link.go": true, "console.go": true, "here.go": true}

// TestScanDoesNotImportDesktop: solo los archivos de desktopFiles importan internal/desktop; el
// análisis nunca depende de él ni registra nada.
func TestScanDoesNotImportDesktop(t *testing.T) {
	files, _ := filepath.Glob("../../internal/cli/*.go")
	fset := token.NewFileSet()
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			if strings.Trim(im.Path.Value, `"`) == desktopPkg && !desktopFiles[filepath.Base(f)] && !strings.HasSuffix(f, "_test.go") {
				t.Errorf("%s importa %s: solo fix_link.go, console.go y here.go pueden hacerlo", f, desktopPkg)
			}
		}
	}
	scanPkgs := []string{
		"server-analytic/internal/engine/...", "server-analytic/internal/detectors/...",
		"server-analytic/internal/report", "server-analytic/internal/ui/live", "server-analytic/internal/inventory",
		"server-analytic/internal/apply", "server-analytic/pkg/reportschema/...",
		// Spec 008: el broker, la comprobación en vivo y las marcas tampoco abren nada del escritorio.
		"server-analytic/internal/broker/...", "server-analytic/internal/inspect", "server-analytic/internal/marks",
	}
	out, err := exec.Command("go", append([]string{"list", "-deps"}, scanPkgs...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(l) == desktopPkg {
			t.Fatalf("un paquete del análisis depende de %s", desktopPkg)
		}
	}
	out, err = exec.Command("go", "list", "-deps", desktopPkg).CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		switch strings.TrimSpace(l) {
		case "net/http", "net/rpc", "crypto/tls", "net/smtp":
			t.Fatalf("%s importa %s", desktopPkg, l)
		}
	}
}
