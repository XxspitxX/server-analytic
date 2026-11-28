package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"server-analytic/internal/engine"
	"server-analytic/internal/platform"
	"server-analytic/internal/sysfs"
	"server-analytic/internal/termio"
	"server-analytic/internal/ui/fixui"
	rs "server-analytic/pkg/reportschema"
)

// withReport deja el reporte de prueba (con plan de soluciones) como último análisis.
func withReport(t *testing.T) string {
	t.Helper()
	out := t.TempDir()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", "report-fixplan.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(out, "scan-1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "report.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

type stubRun struct {
	reqs []*fixui.ApplyRequest
	code int
	// during corre dentro de run, con el lector compartido.
	during func(lines *termio.Lines)
}

func (s *stubRun) install(t *testing.T) {
	t.Helper()
	old := newApplier
	t.Cleanup(func() { newApplier = old })
	newApplier = func(_ *Global, _ *rs.Report, _ bool, lines *termio.Lines) (fixui.Applier, func(req *fixui.ApplyRequest) int) {
		return nil, func(req *fixui.ApplyRequest) int {
			s.reqs = append(s.reqs, req)
			if s.during != nil {
				s.during(lines)
			}
			return s.code
		}
	}
}

func runFix(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := NewRoot()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append([]string{"fix"}, args...))
	err := root.Execute()
	return out.String(), err
}

func TestFixStepsFlag(t *testing.T) {
	out := withReport(t)
	data := t.TempDir()
	t.Run("fix FIX-ID --steps inicia la sesión sin la vista", func(t *testing.T) {
		s := &stubRun{}
		s.install(t)
		if _, err := runFix(t, "FIX-3A9C1E", "--steps", "--output-dir", out, "--data-dir", data); err != nil {
			t.Fatal(err)
		}
		if len(s.reqs) != 1 || s.reqs[0].Mode != fixui.ModeSteps || s.reqs[0].PreConfirmed || s.reqs[0].Fix.ID != "FIX-3A9C1E" {
			t.Fatalf("%+v", s.reqs)
		}
	})
	t.Run("el código de la sesión es el de salida", func(t *testing.T) {
		s := &stubRun{code: 3}
		s.install(t)
		_, err := runFix(t, "FIX-3A9C1E", "--steps", "--output-dir", out, "--data-dir", data)
		var ee *ExitError
		if !errors.As(err, &ee) || ee.Code != 3 {
			t.Fatalf("%v", err)
		}
	})
	t.Run("sin ID: uso inválido", func(t *testing.T) {
		s := &stubRun{}
		s.install(t)
		_, err := runFix(t, "--steps", "--output-dir", out, "--data-dir", data)
		var ee *ExitError
		if !errors.As(err, &ee) || ee.Code != ExitUsage || len(s.reqs) != 0 {
			t.Fatalf("%v", err)
		}
	})
	t.Run("ID que no está en el análisis", func(t *testing.T) {
		s := &stubRun{}
		s.install(t)
		_, err := runFix(t, "FIX-FFFFFF", "--steps", "--output-dir", out, "--data-dir", data)
		var ee *ExitError
		if !errors.As(err, &ee) || ee.Code != ExitUsage || !strings.Contains(err.Error(), "is not in the latest scan") || len(s.reqs) != 0 {
			t.Fatalf("%v", err)
		}
	})
}

// L7: si la sesión se interrumpe mientras espera una respuesta, la pausa de --wait recibe esa
// lectura pendiente: un solo Enter cierra la terminal del enlace "Resolver".
func TestFixWaitAfterInterruptNeedsOneEnter(t *testing.T) {
	out := withReport(t)
	pr, pw := io.Pipe()
	old := fixStdin
	fixStdin = pr
	t.Cleanup(func() { fixStdin = old; _ = pw.Close() })
	s := &stubRun{code: 130, during: func(lines *termio.Lines) {
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(20 * time.Millisecond); cancel() }()
		_, _ = lines.ReadLine(ctx) // queda pendiente, como en una interrupción
	}}
	s.install(t)
	done := make(chan string, 1)
	go func() {
		o, _ := runFix(t, "FIX-3A9C1E", "--steps", "--wait", "--output-dir", out, "--data-dir", t.TempDir())
		done <- o
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := pw.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case o := <-done:
		if !strings.Contains(o, "Press Enter to close") || strings.Contains(o, "código de salida") {
			t.Fatalf("salida: %q", o)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("con un solo Enter la terminal debe cerrarse")
	}
}

// Revisión de código: un nuevo análisis incompleto no cuenta como "resuelto".
func TestIncompleteRescanIsAnError(t *testing.T) {
	en := map[string]bool{rs.DomainOSPackages: true}
	ok := engine.Result{Domains: []rs.DomainResult{{Domain: rs.DomainOSPackages, Status: rs.DomainDone}}}
	if err := incompleteRescan(context.Background(), ok, en); err != nil {
		t.Fatalf("completo: %v", err)
	}
	for name, d := range map[string]rs.DomainResult{
		"fallido":        {Domain: rs.DomainOSPackages, Status: rs.DomainFailed},
		"tiempo agotado": {Domain: rs.DomainOSPackages, Status: rs.DomainPartial, LimitedBy: []string{rs.LimitedTimeout}},
		"sin base":       {Domain: rs.DomainOSPackages, Status: rs.DomainPartial, LimitedBy: []string{rs.LimitedNoVulnDB}},
		"omitido":        {Domain: rs.DomainOSPackages, Status: rs.DomainSkipped},
	} {
		if incompleteRescan(context.Background(), engine.Result{Domains: []rs.DomainResult{d}}, en) == nil {
			t.Errorf("%s: debe ser un error", name)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if incompleteRescan(ctx, ok, en) == nil {
		t.Error("interrumpido: debe ser un error")
	}
	// Sin base de vulnerabilidades, el re-análisis de paquetes falla en vez de decir "resuelto".
	if _, err := rescanDomains(context.Background(), sysfs.Dir(t.TempDir()), platform.Host{OSFamily: "linux"}, t.TempDir(), t.TempDir(), []string{rs.DomainOSPackages}); err == nil {
		t.Error("sin base: debe ser un error")
	}
}
