package safeargs

import "testing"

func TestValidators(t *testing.T) {
	cases := []struct {
		name string
		fn   func(string) bool
		in   string
		want bool
	}{
		{"pid ok", PID, "1234", true},
		{"pid inyección", PID, "1;id", false},
		{"pid subshell", PID, "$(id)", false},
		{"pid vacío", PID, "", false},
		{"pid largo", PID, "12345678901", false},
		{"unit ok", Unit, "kinsing.service", true},
		{"unit timer", Unit, "x@1.timer", true},
		{"unit sin sufijo", Unit, "kinsing", false},
		{"unit traversal", Unit, "../../x.service", false},
		{"unit espacio", Unit, "a b.service", false},
		{"unit backtick", Unit, "`id`.service", false},
		{"path ok", Path, "/etc/cron.d/x", true},
		{"path windows", Path, `C:\Users\x\a.exe`, true},
		{"path relativo", Path, "etc/x", false},
		{"path subshell", Path, "/etc/cron.d/x$(id)", false},
		{"path backtick", Path, "/tmp/`id`", false},
		{"path salto", Path, "/tmp/a\nrm -rf /", false},
		{"path comilla", Path, "/tmp/a'b", false},
		{"path doble comilla", Path, `/tmp/a"b`, false},
		{"path punto y coma", Path, "/tmp/a;id", false},
		{"pkg ok", Package, "github.com/foo/bar", true},
		{"pkg npm scoped", Package, "@scope/pkg", true},
		{"pkg espacio", Package, "a b", false},
		{"pkg opción", Package, "-rf", false},
		{"pkg inyección", Package, "x;id", false},
		{"ver ok", Version, "1.2.3-rc1+build", true},
		{"ver epoch", Version, "1:2.3~deb1", true},
		{"ver inyección", Version, "1.0$(id)", false},
		{"ver salto", Version, "1.0\n", false},
		{"ver comilla", Version, "1.0'", false},
	}
	for _, c := range cases {
		if got := c.fn(c.in); got != c.want {
			t.Errorf("%s: %q → %v, se esperaba %v", c.name, c.in, got, c.want)
		}
	}
}
