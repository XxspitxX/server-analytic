//go:build linux

package desktop

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type fakeHome struct {
	home string
	env  map[string]string
}

func newHome(t *testing.T) *fakeHome {
	t.Helper()
	h := t.TempDir()
	return &fakeHome{home: h, env: map[string]string{"HOME": h}}
}

func (f *fakeHome) opts(exe string) RegisterOptions {
	return RegisterOptions{Exe: exe, OutputDir: "/srv/sa/reports", DataDir: "/srv/sa/data",
		Getenv: func(k string) string { return f.env[k] }, User: "tester"}
}

// snapshot devuelve todos los archivos (ruta relativa → contenido) bajo el home.
func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			out[rel+"/"] = ""
			return nil
		}
		b, _ := os.ReadFile(p)
		out[rel] = string(b)
		return nil
	})
	return out
}

func keys(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func TestRegisterWithoutMimeapps(t *testing.T) {
	f := newHome(t)
	before := snapshot(t, f.home)
	res, err := Register(f.opts("/opt/sa/bin/server-analytic"))
	if err != nil {
		t.Fatal(err)
	}
	desk := filepath.Join(f.home, ".local/share/applications/server-analytic-fix.desktop")
	mime := filepath.Join(f.home, ".config/mimeapps.list")
	b, err := os.ReadFile(desk)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[Desktop Entry]", "Type=Application", "NoDisplay=true", "Terminal=false",
		"MimeType=x-scheme-handler/server-analytic;",
		`Exec="/opt/sa/bin/server-analytic" fix --from-link %u --output-dir "/srv/sa/reports" --data-dir "/srv/sa/data"`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("falta %q en el .desktop:\n%s", want, b)
		}
	}
	m, _ := os.ReadFile(mime)
	if string(m) != "[Default Applications]\nx-scheme-handler/server-analytic=server-analytic-fix.desktop;\n" {
		t.Fatalf("mimeapps.list = %q", m)
	}
	if st, err := os.Stat(filepath.Join(f.home, ".local/share/server-analytic/link-registration.json")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("registro: %v %v", err, st)
	}
	if len(res.Created) == 0 {
		t.Fatal("debe informar qué creó")
	}
	if _, err := Unregister(f.opts("")); err != nil {
		t.Fatal(err)
	}
	after := snapshot(t, f.home)
	if strings.Join(keys(after), ",") != strings.Join(keys(before), ",") {
		t.Fatalf("la baja no restauró el árbol:\nantes %v\ndespués %v", keys(before), keys(after))
	}
}

func TestRegisterWithExistingMimeappsIsByteExact(t *testing.T) {
	f := newHome(t)
	mime := filepath.Join(f.home, ".config/mimeapps.list")
	_ = os.MkdirAll(filepath.Dir(mime), 0o755)
	orig := "[Added Associations]\ntext/plain=gedit.desktop;\n\n[Default Applications]\ntext/html=firefox.desktop;\nx-scheme-handler/https=firefox.desktop;\n"
	_ = os.WriteFile(mime, []byte(orig), 0o644)
	if _, err := Register(f.opts("/usr/bin/server-analytic")); err != nil {
		t.Fatal(err)
	}
	m, _ := os.ReadFile(mime)
	if strings.Count(string(m), "x-scheme-handler/server-analytic=server-analytic-fix.desktop;") != 1 ||
		!strings.Contains(string(m), "text/plain=gedit.desktop;") || !strings.Contains(string(m), "x-scheme-handler/https=firefox.desktop;") {
		t.Fatalf("mimeapps.list = %q", m)
	}
	if _, err := Unregister(f.opts("")); err != nil {
		t.Fatal(err)
	}
	m, _ = os.ReadFile(mime)
	if string(m) != orig {
		t.Fatalf("no quedó idéntico:\n%q\nvs\n%q", m, orig)
	}
}

func TestRegisterWithoutDefaultSectionAndNoTrailingNewline(t *testing.T) {
	f := newHome(t)
	mime := filepath.Join(f.home, ".config/mimeapps.list")
	_ = os.MkdirAll(filepath.Dir(mime), 0o755)
	orig := "[Added Associations]\ntext/plain=gedit.desktop;"
	_ = os.WriteFile(mime, []byte(orig), 0o644)
	if _, err := Register(f.opts("/usr/bin/server-analytic")); err != nil {
		t.Fatal(err)
	}
	if _, err := Unregister(f.opts("")); err != nil {
		t.Fatal(err)
	}
	m, _ := os.ReadFile(mime)
	if string(m) != orig {
		t.Fatalf("no quedó idéntico: %q", m)
	}
}

func TestPreviousHandlerRestored(t *testing.T) {
	f := newHome(t)
	mime := filepath.Join(f.home, ".config/mimeapps.list")
	_ = os.MkdirAll(filepath.Dir(mime), 0o755)
	orig := "[Default Applications]\nx-scheme-handler/server-analytic=otra.desktop;\n"
	_ = os.WriteFile(mime, []byte(orig), 0o644)
	if _, err := Register(f.opts("/usr/bin/server-analytic")); err != nil {
		t.Fatal(err)
	}
	m, _ := os.ReadFile(mime)
	if strings.Contains(string(m), "otra.desktop") {
		t.Fatalf("debe reemplazar la línea anterior: %q", m)
	}
	if _, err := Unregister(f.opts("")); err != nil {
		t.Fatal(err)
	}
	m, _ = os.ReadFile(mime)
	if string(m) != orig {
		t.Fatalf("debe restaurar la línea anterior: %q", m)
	}
}

func TestRegisterTwiceDoesNotDuplicate(t *testing.T) {
	f := newHome(t)
	_, _ = Register(f.opts("/a/server-analytic"))
	if _, err := Register(f.opts("/b/server-analytic")); err != nil {
		t.Fatal(err)
	}
	m, _ := os.ReadFile(filepath.Join(f.home, ".config/mimeapps.list"))
	if strings.Count(string(m), "x-scheme-handler/server-analytic=") != 1 {
		t.Fatalf("línea duplicada: %q", m)
	}
	b, _ := os.ReadFile(filepath.Join(f.home, ".local/share/applications/server-analytic-fix.desktop"))
	if !strings.Contains(string(b), `"/b/server-analytic"`) {
		t.Fatal("el .desktop debe actualizarse")
	}
	before := snapshot(t, f.home)
	_ = before
	if _, err := Unregister(f.opts("")); err != nil {
		t.Fatal(err)
	}
	if len(keys(snapshot(t, f.home))) != 1 { // solo "./"
		t.Fatalf("quedaron archivos: %v", keys(snapshot(t, f.home)))
	}
}

func TestExecQuotingAndRejection(t *testing.T) {
	f := newHome(t)
	o := f.opts(`/opt/my apps/sa"$x` + "`" + `\bin`)
	if _, err := Register(o); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(f.home, ".local/share/applications/server-analytic-fix.desktop"))
	if !strings.Contains(string(b), `Exec="/opt/my apps/sa\"\$x\`+"`"+`\\\\bin" fix --from-link %u`) {
		t.Fatalf("cita incorrecta:\n%s", b)
	}
	f2 := newHome(t)
	if _, err := Register(f2.opts("/opt/sa\n/bin")); err == nil {
		t.Fatal("una ruta con salto de línea debe rechazarse")
	}
	o3 := f2.opts("/opt/sa")
	o3.DataDir = "/data%dir"
	_, _ = Register(o3)
	b3, _ := os.ReadFile(filepath.Join(f2.home, ".local/share/applications/server-analytic-fix.desktop"))
	if !strings.Contains(string(b3), `"/data%%dir"`) {
		t.Fatalf("%% debe escaparse como %%%%: %s", b3)
	}
}

func TestUnregisterWithoutRegistration(t *testing.T) {
	f := newHome(t)
	res, err := Unregister(f.opts(""))
	if err != nil || len(res.Removed) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if len(keys(snapshot(t, f.home))) != 1 {
		t.Fatal("no debe crear nada")
	}
}

func TestRelativePathsRejected(t *testing.T) {
	f := newHome(t)
	if _, err := Register(f.opts("server-analytic")); err == nil {
		t.Fatal("el binario debe ser una ruta absoluta")
	}
	f.env["HOME"] = ""
	if _, err := Register(f.opts("/usr/bin/server-analytic")); err == nil {
		t.Fatal("sin HOME debe fallar")
	}
}

// TestStatus (spec 010, US1 T007): Status informa no-registrado antes y registrado después de
// Register, para que el operador diagnostique por qué "Resolver" abre o no una terminal.
func TestStatus(t *testing.T) {
	h := newHome(t)
	st, err := Status(h.opts("/opt/sa/server-analytic"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Registered || st.DesktopExists || st.MimeHandler {
		t.Fatalf("antes de registrar debería estar sin registrar: %+v", st)
	}
	if _, err := Register(h.opts("/opt/sa/server-analytic")); err != nil {
		t.Fatal(err)
	}
	st, err = Status(h.opts("/opt/sa/server-analytic"))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Registered || !st.DesktopExists || !st.MimeHandler {
		t.Fatalf("tras registrar debería estar registrado: %+v", st)
	}
	if _, err := Unregister(h.opts("/opt/sa/server-analytic")); err != nil {
		t.Fatal(err)
	}
	st, _ = Status(h.opts("/opt/sa/server-analytic"))
	if st.Registered {
		t.Fatalf("tras desregistrar debería estar sin registrar: %+v", st)
	}
}
