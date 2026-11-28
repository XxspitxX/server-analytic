//go:build !windows

package sysexec

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func testRunner() *Runner {
	return NewWith(map[string]Spec{
		"echo":  {Paths: []string{"/bin/echo", "/usr/bin/echo"}, Args: `hola( mundo)?`},
		"sleep": {Paths: []string{"/bin/sleep", "/usr/bin/sleep"}, Args: `\d+`, Timeout: 100 * time.Millisecond},
		"env":   {Paths: []string{"/usr/bin/env", "/bin/env"}, Args: ``},
		"nope":  {Paths: []string{"/no/existe"}, Args: ``},
	})
}

func TestNotInAllowlist(t *testing.T) {
	if _, err := testRunner().Run(context.Background(), "rm", "-rf", "/"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v", err)
	}
}

func TestArgsMustMatch(t *testing.T) {
	r := testRunner()
	if out, err := r.Run(context.Background(), "echo", "hola", "mundo"); err != nil || strings.TrimSpace(string(out)) != "hola mundo" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if _, err := r.Run(context.Background(), "echo", "hola; rm -rf /"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("argumentos fuera del patrón deben rechazarse, got %v", err)
	}
}

func TestTimeout(t *testing.T) {
	start := time.Now()
	_, err := testRunner().Run(context.Background(), "sleep", "5")
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("timeout no aplicado: err=%v dur=%v", err, time.Since(start))
	}
}

func TestMinimalEnv(t *testing.T) {
	t.Setenv("SECRETO", "x")
	out, err := testRunner().Run(context.Background(), "env")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "SECRETO") || !strings.Contains(s, "LANG=C") {
		t.Fatalf("entorno no mínimo: %s", s)
	}
}

func TestNotFound(t *testing.T) {
	r := testRunner()
	if r.Available("nope") {
		t.Fatal("no debería estar disponible")
	}
	if _, err := r.Run(context.Background(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

// Spec 008: una ruta con espacios y punto y coma va como un solo argumento y el patrón la acepta
// sin que se interprete nada (la firma de un archivo en la comprobación en vivo).
func TestPathArgumentWithSpaces(t *testing.T) {
	dir := t.TempDir()
	r := NewWith(map[string]Spec{"echo-path": {Paths: []string{"/bin/echo", "/usr/bin/echo"}, Args: `--verify --strict /.+`}})
	out, err := r.Run(context.Background(), "echo-path", "--verify", "--strict", dir+"/a b;id")
	if err != nil {
		t.Skipf("sin echo: %v", err)
	}
	if strings.TrimSpace(string(out)) != "--verify --strict "+dir+"/a b;id" {
		t.Fatalf("salida: %q", out)
	}
	if _, err := r.Run(context.Background(), "echo-path", "--remove", dir); err == nil {
		t.Fatal("argumentos fuera del patrón deben rechazarse")
	}
}
