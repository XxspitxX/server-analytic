package cli

import (
	"errors"
	"testing"

	"server-analytic/internal/desktop"
)

// Fuera de Linux (o si el escritorio no lo soporta) los flags del enlace devuelven un mensaje
// claro y código de uso (FR-008).
func TestLinkErrUnsupported(t *testing.T) {
	err := linkErr(desktop.ErrUnsupported)
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != ExitUsage || ee.Err.Error() != "Resolve links are only available on Linux for now." {
		t.Fatalf("got %v", err)
	}
	if err := linkErr(errors.New("x")); !errors.As(err, &ee) || ee.Code != ExitRuntime {
		t.Fatalf("otros errores → runtime: %v", err)
	}
}

func TestFixRejectsTooManyArgs(t *testing.T) {
	root := NewRoot()
	root.SetArgs([]string{"fix", "FIX-AAAAAA", "FIX-BBBBBB", "--output-dir", t.TempDir()})
	err := root.Execute()
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != ExitUsage {
		t.Fatalf("got %v", err)
	}
}
