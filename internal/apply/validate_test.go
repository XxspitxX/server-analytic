package apply

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"server-analytic/internal/inventory"
	rs "server-analytic/pkg/reportschema"
)

func inv(names ...string) *inventory.Result {
	r := &inventory.Result{}
	for _, n := range names {
		r.OS = append(r.OS, inventory.Component{Component: rs.Component{Name: n, Version: "1.0"}})
	}
	return r
}

// Salvaguarda 5: los nombres de paquete vienen del sistema analizado y pueden estar
// controlados por un atacante.
func TestValidatePackage(t *testing.T) {
	in := inv("openssl", "libssl3:amd64", "foo;id", "$(id)", "foo bar", "-oAPT::x")
	bad := []string{"foo;id", "foo bar", "$(id)", "-oAPT::x", "foo\nbar", "", strings.Repeat("a", 129), "notinstalled"}
	for _, n := range bad {
		if err := ValidatePackage(n, in); err == nil {
			t.Errorf("%q debería rechazarse", n)
		}
	}
	for _, n := range []string{"openssl", "libssl3:amd64"} {
		if err := ValidatePackage(n, in); err != nil {
			t.Errorf("%q debería aceptarse: %v", n, err)
		}
	}
	if err := ValidatePackage("openssl", nil); err == nil {
		t.Error("sin inventario no se puede validar: debe rechazarse")
	}
}

func TestValidateQuarantinePath(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "tool")
	_ = os.MkdirAll(tool, 0o700)
	good := filepath.Join(dir, "evil.bin")
	_ = os.WriteFile(good, []byte("x"), 0o644)
	inTool := filepath.Join(tool, "x.bin")
	_ = os.WriteFile(inTool, []byte("x"), 0o644)
	link := filepath.Join(dir, "link")
	_ = os.Symlink(good, link)
	sub := filepath.Join(dir, "sub")
	_ = os.MkdirAll(sub, 0o755)

	if err := ValidateQuarantinePath(good, []string{tool}); err != nil {
		t.Fatalf("ruta válida rechazada: %v", err)
	}
	for name, p := range map[string]string{
		"relativa":           "evil.bin",
		"con NUL":            good + "\x00",
		"con salto de línea": good + "\n",
		"symlink":            link,
		"directorio":         sub,
		"dentro de la tool":  inTool,
		"inexistente":        filepath.Join(dir, "nope"),
		"sin limpiar (../)":  filepath.Join(dir, "sub", "..", "evil.bin") + "/../evil.bin",
	} {
		if err := ValidateQuarantinePath(p, []string{tool}); err == nil {
			t.Errorf("%s (%q) debería rechazarse", name, p)
		}
	}
}

func TestResolveBinaryAbsolute(t *testing.T) {
	look := func(n string) (string, error) {
		if n == "apt-get" {
			return "/usr/bin/apt-get", nil
		}
		if n == "rel" {
			return "bin/rel", nil
		}
		return "", os.ErrNotExist
	}
	if p, err := resolveBinary(look, "apt-get"); err != nil || p != "/usr/bin/apt-get" {
		t.Fatalf("got %q %v", p, err)
	}
	if _, err := resolveBinary(look, "rel"); err == nil {
		t.Fatal("una ruta relativa no debe aceptarse")
	}
	if p, err := resolveBinary(look, "dnf", "apt-get"); err != nil || p != "/usr/bin/apt-get" {
		t.Fatalf("alternativa: %q %v", p, err)
	}
}
