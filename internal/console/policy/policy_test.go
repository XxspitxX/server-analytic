package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func touch(t *testing.T, p string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBlocked(t *testing.T) {
	root := t.TempDir()
	pkg := filepath.Join(root, "pkg")
	bin := filepath.Join(pkg, "bin")
	_ = os.MkdirAll(bin, 0o700)
	c := Checker{GOOS: "linux", ExeDir: bin, Getenv: func(string) string { return "" }, SysRoot: filepath.Join(root, "sys")}
	if _, b := c.Blocked(); b {
		t.Fatal("sin política no debe bloquear")
	}
	for _, p := range []string{filepath.Join(root, "sys", "etc", "server-analytic", NoConsole), filepath.Join(bin, NoConsole), filepath.Join(pkg, NoConsole)} {
		touch(t, p)
		f, b := c.Blocked()
		if !b || f != p {
			t.Errorf("%s debe bloquear y nombrar el archivo (got %q %v)", p, f, b)
		}
		_ = os.Remove(p)
	}
	touch(t, filepath.Join(bin, NoConsoleAI))
	if _, b := c.Blocked(); b {
		t.Fatal("no-console-ai no bloquea la consola")
	}
	if f, b := c.AIBlocked(); !b || !strings.HasSuffix(f, NoConsoleAI) {
		t.Fatal("no-console-ai debe deshabilitar la IA")
	}
}

func TestWindowsDir(t *testing.T) {
	d := dirs("windows", "", func(k string) string {
		if k == "ProgramData" {
			return `D:\PD`
		}
		return ""
	}, "/")
	if len(d) != 1 || !strings.Contains(d[0], "server-analytic") || !strings.HasPrefix(d[0], `D:\PD`) {
		t.Fatalf("carpeta de política en Windows: %v", d)
	}
}
