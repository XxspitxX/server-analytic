package apply

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestResolveShell(t *testing.T) {
	dir := t.TempDir()
	shells := filepath.Join(dir, "shells")
	bash := filepath.Join(dir, "bash")
	other := filepath.Join(dir, "zsh")
	for _, p := range []string{bash, other} {
		if err := os.WriteFile(p, nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(shells, []byte("# /etc/shells\n/bin/sh\n"+bash+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	cases := []struct {
		name string
		env  map[string]string
		goos string
		want string
	}{
		{"listada y existe", map[string]string{"SHELL": bash}, "linux", bash},
		{"no listada", map[string]string{"SHELL": other}, "linux", "/bin/sh"},
		{"relativa", map[string]string{"SHELL": "bash"}, "linux", "/bin/sh"},
		{"no existe", map[string]string{"SHELL": filepath.Join(dir, "nope")}, "linux", "/bin/sh"},
		{"vacía", map[string]string{}, "linux", "/bin/sh"},
		{"con argumentos", map[string]string{"SHELL": bash + " -c x"}, "linux", "/bin/sh"},
		{"windows COMSPEC", map[string]string{"COMSPEC": `C:\Windows\system32\cmd.exe`}, "windows", `C:\Windows\system32\cmd.exe`},
		{"windows sin COMSPEC", map[string]string{}, "windows", "cmd.exe"},
	}
	for _, c := range cases {
		if got := ResolveShell(env(c.env), shells, c.goos); got != c.want {
			t.Errorf("%s: %q, quiero %q", c.name, got, c.want)
		}
	}
}

// La herramienta nunca escribe en la shell del operador: sin argumentos y con la terminal
// heredada (constitución III, "Modo paso a paso").
func TestRealShellCommand(t *testing.T) {
	cmd := RealShell{Path: "/bin/sh"}.command(context.Background())
	if !reflect.DeepEqual(cmd.Args, []string{"/bin/sh"}) {
		t.Fatalf("sin argumentos: %v", cmd.Args)
	}
	if cmd.Stdin != os.Stdin || cmd.Stdout != os.Stdout || cmd.Stderr != os.Stderr {
		t.Fatal("entrada y salida heredadas, nunca una tubería")
	}
	if err := (RealShell{}).Run(context.Background()); err != ErrNoShell {
		t.Fatalf("sin ruta: %v", err)
	}
}
