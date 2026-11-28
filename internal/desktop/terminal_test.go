//go:build linux

package desktop

import (
	"errors"
	"reflect"
	"testing"
)

func lookFrom(avail ...string) func(string) (string, error) {
	set := map[string]bool{}
	for _, a := range avail {
		set[a] = true
	}
	return func(n string) (string, error) {
		if set[n] {
			return "/usr/bin/" + n, nil
		}
		return "", errors.New("not found")
	}
}

func noResolve(p string) (string, error) { return p, nil }

func TestFindTerminalOrder(t *testing.T) {
	none := func(string) string { return "" }
	cases := []struct {
		avail []string
		bin   string
		flag  string
	}{
		{[]string{"xterm", "x-terminal-emulator", "xdg-terminal-exec"}, "/usr/bin/xdg-terminal-exec", ""},
		{[]string{"xterm", "konsole", "x-terminal-emulator"}, "/usr/bin/x-terminal-emulator", "-e"},
		{[]string{"xterm", "ptyxis"}, "/usr/bin/ptyxis", "--"},
		{[]string{"xterm", "gnome-terminal"}, "/usr/bin/gnome-terminal", "--"},
		{[]string{"xterm", "kgx"}, "/usr/bin/kgx", "--"},
		{[]string{"xterm", "konsole"}, "/usr/bin/konsole", "-e"},
		{[]string{"xterm", "xfce4-terminal"}, "/usr/bin/xfce4-terminal", "-x"},
		{[]string{"xterm", "kitty"}, "/usr/bin/kitty", ""},
		{[]string{"xterm", "alacritty"}, "/usr/bin/alacritty", "-e"},
		{[]string{"xterm"}, "/usr/bin/xterm", "-e"},
	}
	for _, c := range cases {
		bin, flag, err := findTerminal(lookFrom(c.avail...), none, noResolve)
		if err != nil || bin != c.bin || flag != c.flag {
			t.Fatalf("%v: got %q %q %v, want %q %q", c.avail, bin, flag, err, c.bin, c.flag)
		}
	}
	if _, _, err := findTerminal(lookFrom(), none, noResolve); !errors.Is(err, ErrNoTerminal) {
		t.Fatalf("sin terminal: %v", err)
	}
}

// x-terminal-emulator apunta a la terminal real: si es una que no acepta "-e" (Ptyxis, la
// de Ubuntu desde 25.10), se usa su flag; si no, "-e".
func TestAlternativeUsesRealTerminalFlag(t *testing.T) {
	none := func(string) string { return "" }
	cases := map[string]string{
		"/usr/bin/ptyxis":                 "--",
		"/usr/bin/kgx":                    "--",
		"/usr/bin/kitty":                  "",
		"/usr/bin/terminator":             "-x",
		"/usr/bin/gnome-terminal.wrapper": "-e",
		"/usr/bin/konsole":                "-e",
	}
	for real, want := range cases {
		to := func(string) (string, error) { return real, nil }
		bin, flag, err := findTerminal(lookFrom("x-terminal-emulator"), none, to)
		if err != nil || bin != "/usr/bin/x-terminal-emulator" || flag != want {
			t.Fatalf("%s: got %q %q %v, want flag %q", real, bin, flag, err, want)
		}
	}
	broken := func(string) (string, error) { return "", errors.New("loop") }
	if _, flag, _ := findTerminal(lookFrom("x-terminal-emulator"), none, broken); flag != "-e" {
		t.Fatalf("sin poder resolver el enlace se usa -e, got %q", flag)
	}
}

func TestSATerminalOverride(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "SA_TERMINAL" {
				return v
			}
			return ""
		}
	}
	bin, flag, err := FindTerminal(lookFrom("xterm"), env("/opt/fake-term -e"))
	if err != nil || bin != "/opt/fake-term" || flag != "-e" {
		t.Fatalf("got %q %q %v", bin, flag, err)
	}
	if _, _, err := FindTerminal(lookFrom("xterm"), env("fake-term -e")); err == nil {
		t.Fatal("SA_TERMINAL relativo debe rechazarse")
	}
}

func TestTerminalArgv(t *testing.T) {
	got := terminalArgv("/usr/bin/gnome-terminal", "--", "/opt/sa/server-analytic", "FIX-3A9C1E", host, "/out", "/data")
	want := []string{"/usr/bin/gnome-terminal", "--", "/opt/sa/server-analytic", "fix", "--link-session", "FIX-3A9C1E", host, "--output-dir", "/out", "--data-dir", "/data"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("argv = %v", got)
	}
	got = terminalArgv("/usr/bin/kitty", "", "/opt/sa/server-analytic", "FIX-3A9C1E", host, "/out", "/data")
	if got[1] != "/opt/sa/server-analytic" {
		t.Fatalf("kitty sin flag: %v", got)
	}
}

func TestOpenTerminalRejectsInvalidIDs(t *testing.T) {
	if err := OpenTerminal("/opt/sa/server-analytic", "FIX-3a9c1e", host, "/out", "/data"); err == nil {
		t.Fatal("ID inválido debe rechazarse antes de abrir nada")
	}
}
