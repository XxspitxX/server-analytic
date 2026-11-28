//go:build applyci

// Package applyci prueba el modo Apply con el gestor de paquetes REAL de macOS (brew) y
// Windows (winget) en los runners de CI (job "apply" de .github/workflows/ci.yml). Solo si
// este job pasa se agregan "darwin"/"windows" a fixplan.VerifiedFamilies (constitución VII).
package applyci

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"testing"

	"server-analytic/internal/apply"
	"server-analytic/internal/inventory"
	"server-analytic/internal/outfs"
	rs "server-analytic/pkg/reportschema"
)

func session(t *testing.T, family, pkg string) (*apply.Session, string) {
	t.Helper()
	data := t.TempDir()
	w, err := outfs.New(data)
	if err != nil {
		t.Fatal(err)
	}
	invRes := &inventory.Result{OS: []inventory.Component{{Component: rs.Component{Name: pkg, Version: "0"}}}}
	return apply.New(apply.Config{
		Family: family, OSFamily: runtime.GOOS, Inventory: invRes, DataDir: data, ToolDirs: []string{data}, Writer: w,
		IsTTY: func() bool { return true }, IsAdmin: func() bool { return true }, Exec: apply.RealExecutor{},
		LookPath: lookPath, Verified: map[string]bool{family: true},
	}), data
}

func lookPath(n string) (string, error) {
	for _, d := range []string{"/opt/homebrew/bin", "/usr/local/bin", os.Getenv("LOCALAPPDATA") + `\Microsoft\WindowsApps`} {
		for _, f := range []string{d + "/" + n, d + `\` + n + ".exe"} {
			if st, err := os.Stat(f); err == nil && !st.IsDir() {
				return f, nil
			}
		}
	}
	return "", os.ErrNotExist
}

func TestApplyRealPackageManager(t *testing.T) {
	var family, pkg, action string
	switch runtime.GOOS {
	case "darwin":
		family, pkg, action = "darwin", os.Getenv("SA_APPLYCI_PKG"), rs.FixReinstall
	case "windows":
		family, pkg, action = "windows", os.Getenv("SA_APPLYCI_PKG"), rs.FixUpgrade
	default:
		t.Skip("solo macOS y Windows")
	}
	if pkg == "" {
		t.Fatal("defina SA_APPLYCI_PKG")
	}
	s, _ := session(t, family, pkg)
	fx := rs.Fix{ID: "FIX-ABCDEF", Action: action, Target: rs.FixTarget{Kind: "package", Name: pkg}, Applyable: true}
	var out bytes.Buffer
	if r := s.Apply(context.Background(), fx, "FIX-000000", &out); r.Outcome != apply.OutcomeCancelled {
		t.Fatalf("ID incorrecto debe cancelar: %+v", r)
	}
	r := s.Apply(context.Background(), fx, fx.ID, &out)
	if r.Outcome != apply.OutcomeApplied {
		t.Fatalf("apply real: %+v\n%s", r, out.String())
	}
	t.Logf("%s %s: %+v", family, pkg, r)
}
