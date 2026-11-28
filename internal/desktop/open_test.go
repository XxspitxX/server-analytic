package desktop

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func look(found ...string) func(string) (string, error) {
	return func(n string) (string, error) {
		for _, f := range found {
			if f == n {
				return "/usr/bin/" + n, nil
			}
		}
		return "", errors.New("no")
	}
}

func TestFolderArgv(t *testing.T) {
	p := "/srv/a b/x;y"
	a, err := folderArgv("linux", p, false, look("xdg-open"))
	if err != nil || len(a) != 2 || a[1] != p {
		t.Fatalf("linux: %v %v", a, err)
	}
	a, _ = folderArgv("linux", p, true, look("gdbus", "xdg-open"))
	if !strings.HasSuffix(a[0], "gdbus") || !strings.Contains(strings.Join(a, " "), "file:///srv/a%20b/x%3By") {
		t.Fatalf("linux seleccionando el archivo: %v", a)
	}
	a, _ = folderArgv("linux", p, true, look("xdg-open"))
	if a[1] != "/srv/a b" {
		t.Fatalf("sin gdbus abre la carpeta del archivo: %v", a)
	}
	a, _ = folderArgv("darwin", p, true, nil)
	if strings.Join(a, "|") != "/usr/bin/open|-R|"+p {
		t.Fatalf("darwin: %v", a)
	}
	a, _ = folderArgv("windows", `C:\a b\x.exe`, true, look())
	if a[1] != `/select,C:\a b\x.exe` {
		t.Fatalf("windows: %v", a)
	}
	for _, bad := range []string{"rel/ativa", "/a\nb", "/a\x1bb", ""} {
		if _, err := folderArgv("linux", bad, false, look("xdg-open")); err == nil {
			t.Errorf("%q debería rechazarse", bad)
		}
	}
}

func TestHereTerminalArgv(t *testing.T) {
	args := HereArgs("/opt/sa/server-analytic", "/srv/a b", `rm -rf "/"; echo $(id)`)
	if args[1] != "here" || args[3] != "/srv/a b" || args[4] != "--text-b64" || strings.ContainsAny(args[5], ";$ \"") {
		t.Fatalf("argumentos de here: %v", args)
	}
	if txt, err := HereText(args[5]); err != nil || txt != `rm -rf "/"; echo $(id)` {
		t.Fatalf("ida y vuelta del texto: %q %v", txt, err)
	}
	mac, _ := terminalArgvFor("darwin", args, nil, nil)
	if mac[0] != "/usr/bin/osascript" || mac[len(mac)-len(args)] != args[0] || !strings.Contains(strings.Join(mac, " "), "quoted form of") {
		t.Fatalf("darwin: los argumentos van como argv, citados por AppleScript: %v", mac)
	}
	for _, l := range darwinTerminalScript {
		if strings.Contains(l, "/srv") {
			t.Fatal("el guion de AppleScript es fijo: no interpola datos")
		}
	}
	win, err := terminalArgvFor("windows", args, func(n string) (string, error) { return `C:\Windows\System32\` + n, nil }, nil)
	if err != nil || !strings.HasSuffix(win[0], "conhost.exe") || win[1] != args[0] {
		t.Fatalf("windows: %v %v", win, err)
	}
}

func TestValidation(t *testing.T) {
	if ValidText(strings.Repeat("x", MaxHereText+1)) == nil || ValidText("a\x07b") == nil || ValidText("a\tb") != nil {
		t.Fatal("texto: máximo 4 KiB, sin caracteres de control salvo tabulador")
	}
	if ValidPath("windows", `C:\x`) != nil || ValidPath("windows", `\x`) == nil || ValidPath("linux", "/x") != nil {
		t.Fatal("rutas absolutas por sistema")
	}
	if _, err := HereText("no-es-base64!"); err == nil {
		t.Fatal("base64 inválido")
	}
	var out bytes.Buffer
	if err := RunHere("relativa", "x", &out); err == nil || out.Len() != 0 {
		t.Fatal("una carpeta relativa no abre nada")
	}
	if err := RunHere("/no/existe/sa", "x", &out); err == nil || out.Len() != 0 {
		t.Fatal("una carpeta inexistente no abre nada")
	}
	if err := RunHere(t.TempDir(), "a\nb", &out); err == nil || out.Len() != 0 {
		t.Fatal("un texto con saltos de línea no abre nada")
	}
}

func TestHereHeader(t *testing.T) {
	want := "server-analytic: folder /srv/app\nSuggested command (not run):\n\n    npm install lodash@4.17.21\n\nCopy it, check it and run it yourself. Type 'exit' to close.\n"
	if got := HereHeader("/srv/app", "npm install lodash@4.17.21"); got != want {
		t.Fatalf("encabezado:\n%q\n%q", got, want)
	}
}

func TestStepsArgsAndBrowser(t *testing.T) {
	a, err := StepsArgs("darwin", "/opt/sa", "FIX-ABC123", "/o", "/d", look("sudo"))
	if err != nil || a[0] != "/usr/bin/sudo" || a[3] != "FIX-ABC123" || a[4] != "--steps" {
		t.Fatalf("pasos macOS: %v %v", a, err)
	}
	if _, err := StepsArgs("windows", "/opt/sa", "FIX-abc", "/o", "", look()); err == nil {
		t.Fatal("ID inválido")
	}
	for u, ok := range map[string]bool{"http://127.0.0.1:4000/": true, "http://[::1]:4000/": true, "http://evil.example/": false,
		"http://127.0.0.1:4000/ --x": false, "file:///etc/passwd": false} {
		if ValidLoopbackURL(u) != ok {
			t.Errorf("%q: %v", u, !ok)
		}
	}
	b, err := browserArgv("darwin", "http://127.0.0.1:1/")
	if err != nil || b[0] != "/usr/bin/open" {
		t.Fatalf("navegador macOS: %v", b)
	}
}

func TestResolveShell(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if s := resolveShell(env(map[string]string{"SHELL": "relativa"}), "/etc/shells", "linux"); s != "/bin/sh" {
		t.Fatal(s)
	}
	if s := resolveShell(env(map[string]string{"COMSPEC": `C:\cmd.exe`}), "", "windows"); s != `C:\cmd.exe` {
		t.Fatal(s)
	}
}
