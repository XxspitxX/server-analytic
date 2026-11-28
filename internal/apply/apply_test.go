package apply

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"server-analytic/internal/inventory"
	"server-analytic/internal/outfs"
	rs "server-analytic/pkg/reportschema"
)

type fakeExec struct {
	calls [][]string
	fail  int // índice (1-based) de la llamada que falla; 0 = ninguna
}

func (f *fakeExec) Run(_ context.Context, argv []string, out io.Writer) (int, string, error) {
	f.calls = append(f.calls, argv)
	if f.fail == len(f.calls) {
		return 100, "E: simulated failure", nil
	}
	_, _ = io.WriteString(out, "ok\n")
	return 0, "ok", nil
}

type env struct {
	cfg  Config
	exec *fakeExec
	data string
	exe  string
}

func newEnv(t *testing.T, family string) *env {
	t.Helper()
	data := t.TempDir()
	exe := t.TempDir()
	w, err := outfs.New(data)
	if err != nil {
		t.Fatal(err)
	}
	fx := &fakeExec{}
	e := &env{exec: fx, data: data, exe: exe}
	upgraded := false
	e.cfg = Config{
		Family: family, OSFamily: "linux", Inventory: inv("openssl"), DataDir: data, ToolDirs: []string{data},
		Writer: w, Getenv: func(string) string { return "" }, ExeDir: exe, PolicyFiles: []string{filepath.Join(exe, "policy-no-apply")},
		IsTTY: func() bool { return true }, IsAdmin: func() bool { return true }, Exec: fx,
		LookPath: func(n string) (string, error) { return "/usr/bin/" + n, nil },
		Reinventory: func(context.Context) (*inventory.Result, error) {
			r := inv("openssl")
			if upgraded || len(fx.calls) > 0 {
				r.OS[0].Version = "3.0.15"
			}
			return r, nil
		},
		Rescan: func(context.Context, []string) (map[string]bool, error) { return map[string]bool{}, nil },
		User:   "root", HostID: "h", ScanID: "s", Now: func() time.Time { return time.Unix(0, 0) },
		Verified: map[string]bool{"debian": true, "rhel": true, "suse": true, "alpine": true, "arch": true},
	}
	return e
}

func upgradeFix() rs.Fix {
	to := "3.0.15"
	return rs.Fix{ID: "FIX-AAAAAA", Action: rs.FixUpgrade, Title: "Actualizar openssl", ToVersion: &to,
		Target: rs.FixTarget{Kind: "package", Name: "openssl"}, Fingerprints: []string{"a", "b"},
		Domains: []string{rs.DomainOSPackages}, RequiresAdmin: true, Applyable: true}
}

func readLog(t *testing.T, data string) []map[string]any {
	t.Helper()
	p := filepath.Join(data, "fixes", "actions.ndjson")
	st, err := os.Stat(p)
	if err != nil {
		t.Fatalf("no hay registro: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("el registro debe ser 0600, es %v", st.Mode().Perm())
	}
	f, _ := os.Open(p)
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("línea inválida: %v", err)
		}
		out = append(out, m)
	}
	return out
}

func apply(e *env, fx rs.Fix, confirm string) (Result, string) {
	var out bytes.Buffer
	r := New(e.cfg).Apply(context.Background(), fx, confirm, &out)
	return r, out.String()
}

func TestRefusedWithoutTTY(t *testing.T) {
	e := newEnv(t, "debian")
	e.cfg.IsTTY = func() bool { return false }
	r, _ := apply(e, upgradeFix(), "FIX-AAAAAA")
	if r.Outcome != OutcomeRefused || r.Code != 10 || len(e.exec.calls) != 0 {
		t.Fatalf("S1: %+v calls=%v", r, e.exec.calls)
	}
	if l := readLog(t, e.data); len(l) != 1 || l[0]["outcome"] != "refused" {
		t.Fatalf("el intento rechazado debe registrarse: %v", l)
	}
}

func TestCancelledOnWrongConfirmation(t *testing.T) {
	for _, c := range []string{"", "y", "yes", "fix-aaaaaa", "FIX-AAAAAA ", "FIX-BBBBBB"} {
		e := newEnv(t, "debian")
		r, _ := apply(e, upgradeFix(), c)
		if r.Outcome != OutcomeCancelled || r.Code != 3 || len(e.exec.calls) != 0 {
			t.Fatalf("S3 con %q: %+v calls=%v", c, r, e.exec.calls)
		}
	}
}

func TestStopsAtFirstError(t *testing.T) {
	e := newEnv(t, "debian")
	e.exec.fail = 1 // apt-get update falla
	r, _ := apply(e, upgradeFix(), "FIX-AAAAAA")
	if r.Outcome != OutcomeFailed || r.Code != 2 || len(e.exec.calls) != 1 {
		t.Fatalf("S6: %+v calls=%v", r, e.exec.calls)
	}
	l := readLog(t, e.data)
	if l[0]["outcome"] != "failed" {
		t.Fatalf("registro: %v", l)
	}
}

func TestAppliedVerifiedAndRescanned(t *testing.T) {
	e := newEnv(t, "debian")
	rescanned := []string{}
	e.cfg.Rescan = func(_ context.Context, d []string) (map[string]bool, error) {
		rescanned = d
		return map[string]bool{"b": true}, nil // "b" sigue presente
	}
	r, out := apply(e, upgradeFix(), "FIX-AAAAAA")
	if r.Outcome != OutcomeApplied || r.Resolved != 1 || r.Total != 2 || r.Code != 1 {
		t.Fatalf("S7: %+v\n%s", r, out)
	}
	if !reflect.DeepEqual(rescanned, []string{rs.DomainOSPackages}) {
		t.Fatalf("debe re-analizar solo los dominios de la solución: %v", rescanned)
	}
	if !strings.Contains(out, "Resolved 1 of 2 findings") {
		t.Fatalf("salida: %s", out)
	}
	l := readLog(t, e.data)
	if len(l) != 1 || l[0]["outcome"] != "applied" || l[0]["verification"] == nil || l[0]["rescan"] == nil {
		t.Fatalf("S8: %v", l)
	}
}

func TestLogIsAppendOnly(t *testing.T) {
	e := newEnv(t, "debian")
	apply(e, upgradeFix(), "nope")
	apply(e, upgradeFix(), "FIX-AAAAAA")
	if l := readLog(t, e.data); len(l) != 2 || l[0]["outcome"] != "cancelled" || l[1]["outcome"] != "applied" {
		t.Fatalf("el registro debe acumular intentos: %v", l)
	}
}

func TestDisabledByPolicy(t *testing.T) {
	cases := map[string]func(e *env){
		"--no-apply":                func(e *env) { e.cfg.NoApply = true },
		"SA_NO_APPLY":               func(e *env) { e.cfg.Getenv = func(k string) string { return map[string]string{"SA_NO_APPLY": "1"}[k] } },
		"no-apply junto al binario": func(e *env) { _ = os.WriteFile(filepath.Join(e.exe, "no-apply"), nil, 0o644) },
		"política del servidor":     func(e *env) { _ = os.WriteFile(filepath.Join(e.exe, "policy-no-apply"), nil, 0o644) },
	}
	for name, set := range cases {
		e := newEnv(t, "debian")
		set(e)
		s := New(e.cfg)
		if ok, _ := s.Enabled(upgradeFix()); ok {
			t.Fatalf("S10 %s: debería estar deshabilitado", name)
		}
		r, _ := apply(e, upgradeFix(), "FIX-AAAAAA")
		if r.Outcome != OutcomeRefused || len(e.exec.calls) != 0 {
			t.Fatalf("S10 %s: %+v", name, r)
		}
	}
}

func TestRefusedWithoutAdmin(t *testing.T) {
	e := newEnv(t, "debian")
	e.cfg.IsAdmin = func() bool { return false }
	if ok, why := New(e.cfg).Enabled(upgradeFix()); ok || !strings.Contains(why, "administrator rights") {
		t.Fatalf("sin admin: %v %q", ok, why)
	}
	r, _ := apply(e, upgradeFix(), "FIX-AAAAAA")
	if r.Outcome != OutcomeRefused || len(e.exec.calls) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestInjectedPackageNameNeverRuns(t *testing.T) {
	e := newEnv(t, "debian")
	e.cfg.Inventory = inv("foo;id")
	fx := upgradeFix()
	fx.Target.Name = "foo;id"
	if _, _, err := New(e.cfg).Preview(fx); err == nil {
		t.Fatal("la vista previa debe rechazar el nombre")
	}
	r, _ := apply(e, fx, fx.ID)
	if r.Outcome != OutcomeRefused || len(e.exec.calls) != 0 {
		t.Fatalf("S5: %+v calls=%v", r, e.exec.calls)
	}
}

func TestArgvPerFamily(t *testing.T) {
	want := map[string][][]string{
		"debian": {{"/usr/bin/apt-get", "update"}, {"/usr/bin/apt-get", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "install", "-y", "--only-upgrade", "openssl"}},
		"rhel":   {{"/usr/bin/dnf", "-y", "upgrade", "openssl"}},
		"suse":   {{"/usr/bin/zypper", "--non-interactive", "update", "openssl"}},
		"alpine": {{"/usr/bin/apk", "update"}, {"/usr/bin/apk", "upgrade", "openssl"}},
		"arch":   {{"/usr/bin/pacman", "-Syu", "--noconfirm", "openssl"}},
	}
	for fam, w := range want {
		e := newEnv(t, fam)
		steps, err := New(e.cfg).steps(upgradeFix())
		if err != nil {
			t.Fatalf("%s: %v", fam, err)
		}
		var got [][]string
		for _, s := range steps {
			got = append(got, s.Argv)
		}
		if !reflect.DeepEqual(got, w) {
			t.Fatalf("%s: argv = %v, want %v", fam, got, w)
		}
	}
	e := newEnv(t, "debian")
	fx := upgradeFix()
	fx.Action = rs.FixReinstall
	steps, _ := New(e.cfg).steps(fx)
	if got := steps[len(steps)-1].Argv; !reflect.DeepEqual(got, []string{"/usr/bin/apt-get", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "install", "-y", "--reinstall", "openssl"}) {
		t.Fatalf("reinstall debian: %v", got)
	}
}

func TestSingleFixAPI(t *testing.T) {
	// S2: Apply recibe exactamente una solución; no hay variante en bloque.
	m, ok := reflect.TypeOf(&Session{}).MethodByName("Apply")
	if !ok {
		t.Fatal("falta Apply")
	}
	if m.Type.In(2) != reflect.TypeOf(rs.Fix{}) {
		t.Fatalf("Apply debe recibir un único rs.Fix, recibe %v", m.Type.In(2))
	}
	for i := 0; i < reflect.TypeOf(&Session{}).NumMethod(); i++ {
		if n := reflect.TypeOf(&Session{}).Method(i).Name; strings.Contains(strings.ToLower(n), "all") {
			t.Fatalf("no debe existir un método en bloque: %s", n)
		}
	}
}

func TestQuarantine(t *testing.T) {
	e := newEnv(t, "debian")
	victimDir := t.TempDir()
	p := filepath.Join(victimDir, "evil.bin")
	content := []byte("X5O!P%@AP EICAR")
	_ = os.WriteFile(p, content, 0o755)
	sum := sha256.Sum256(content)
	fx := rs.Fix{ID: "FIX-CCCCCC", Action: rs.FixQuarantine, Title: "cuarentena", Fingerprints: []string{"m"},
		Domains: []string{rs.DomainMalware}, Target: rs.FixTarget{Kind: "file_set", Name: victimDir, Paths: []string{p}}, Applyable: true, RequiresAdmin: true}
	r, out := apply(e, fx, "FIX-CCCCCC")
	if r.Outcome != OutcomeApplied {
		t.Fatalf("%+v\n%s", r, out)
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("el original debe salir de su ubicación")
	}
	q := filepath.Join(e.data, "quarantine", hex.EncodeToString(sum[:])+".bin")
	st, err := os.Stat(q)
	if err != nil || st.Mode().Perm() != 0o400 {
		t.Fatalf("cuarentena: %v %v", err, st)
	}
	l := readLog(t, e.data)
	qs, _ := l[0]["quarantine"].([]any)
	if len(qs) != 1 || qs[0].(map[string]any)["original_path"] != p {
		t.Fatalf("el registro debe guardar la ruta original: %v", l[0])
	}
}

func TestImpactWarnings(t *testing.T) {
	e := newEnv(t, "debian")
	e.cfg.Inventory = inv("libc6")
	fx := upgradeFix()
	fx.Target.Name = "libc6"
	_, warns, err := New(e.cfg).Preview(fx)
	if err != nil || len(warns) == 0 {
		t.Fatalf("libc6 debe advertir el impacto: %v %v", warns, err)
	}
}

func TestSupportedFamilies(t *testing.T) {
	if !Supported(rs.FixUpgrade, "debian") || !Supported(rs.FixQuarantine, "darwin") {
		t.Fatal("upgrade en debian y cuarentena en cualquier familia deben estar soportados")
	}
	for _, c := range [][2]string{{rs.FixUpgrade, "darwin"}, {rs.FixUpgrade, "windows"}, {rs.FixClosePort, "debian"}, {rs.FixUpdateDependency, "debian"}} {
		if Supported(c[0], c[1]) {
			t.Fatalf("%s en %s no debe ser aplicable sin prueba verificada", c[0], c[1])
		}
	}
}

// T037 (spec 007, FR-016): lo que sigue vulnerable después del nuevo análisis se lista con su
// ubicación (máximo 5 y "and N more") y queda en el registro. La sesión paso a paso termina
// por el mismo finishFix.
func TestNotResolvedListsLocations(t *testing.T) {
	e := newEnv(t, "debian")
	fx := upgradeFix()
	fx.Fingerprints = []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	where := map[string]string{"b": "/srv/b", "c": "/srv/c", "d": "/srv/d", "e": "/srv/e", "f": "/srv/f", "g": "/srv/g", "h": "/srv/c"}
	e.cfg.Rescan = func(context.Context, []string) (map[string]bool, error) {
		return map[string]bool{"b": true, "c": true, "d": true, "e": true, "f": true, "g": true, "h": true}, nil
	}
	e.cfg.Where = func(fp string) string { return where[fp] }
	r, out := apply(e, fx, "FIX-AAAAAA")
	if r.Resolved != 1 || r.Code != 1 {
		t.Fatalf("%+v\n%s", r, out)
	}
	want := "Not resolved: still vulnerable at\n  /srv/b\n  /srv/c\n  /srv/d\n  /srv/e\n  /srv/f\n  and 1 more\n"
	if !strings.Contains(out, want) {
		t.Fatalf("salida:\n%s\nwant:\n%s", out, want)
	}
	l := readLog(t, e.data)
	still, _ := l[0]["rescan"].(map[string]any)["still_at"].([]any)
	if len(still) != 6 {
		t.Fatalf("el registro guarda las ubicaciones únicas: %v", l[0]["rescan"])
	}
	// Todo resuelto: no hay lista.
	e = newEnv(t, "debian")
	e.cfg.Where = func(fp string) string { return "/x" }
	_, out = apply(e, upgradeFix(), "FIX-AAAAAA")
	if strings.Contains(out, "Not resolved") {
		t.Fatalf("sin pendientes no hay lista:\n%s", out)
	}
}

// Revisión de código: la verificación compara con las reglas del ecosistema (dpkg/rpm) y, con
// varias versiones instaladas, mira la mayor.
func TestVerifyUsesEcosystemVersionRules(t *testing.T) {
	comp := func(name, ver, eco string) inventory.Component {
		return inventory.Component{Component: rs.Component{Name: name, Version: ver, Ecosystem: eco}}
	}
	cases := []struct {
		name      string
		installed []inventory.Component
		eco, to   string
		passed    bool
	}{
		{"~deb es anterior a la corregida", []inventory.Component{comp("openssl", "1.2.3-1~deb11u1", "Debian:11")}, "Debian:11", "1.2.3-1", false},
		{"epoch solo en la instalada", []inventory.Component{comp("openssl", "1:1.1.1k-12", "Debian:12")}, "Debian:12", "1.1.1k-12", true},
		{"varios kernels: la mayor", []inventory.Component{comp("kernel", "5.14.0-70.el9", "Rocky Linux:9"), comp("kernel", "5.14.0-427.el9", "Rocky Linux:9")}, "Rocky Linux:9", "5.14.0-400.el9", true},
	}
	for _, c := range cases {
		e := newEnv(t, "debian")
		pkg := c.installed[0].Name
		e.cfg.Inventory = &inventory.Result{OS: []inventory.Component{comp(pkg, "0.1", c.eco)}}
		e.cfg.Reinventory = func(context.Context) (*inventory.Result, error) { return &inventory.Result{OS: c.installed}, nil }
		to := c.to
		fx := rs.Fix{ID: "FIX-AAAAAA", Action: rs.FixUpgrade, ToVersion: &to, Target: rs.FixTarget{Kind: "package", Name: pkg, Ecosystem: c.eco}}
		v := New(e.cfg).verify(context.Background(), fx, e.cfg.Inventory)
		if v.Passed != c.passed {
			t.Errorf("%s: passed=%v (%s), want %v", c.name, v.Passed, v.Detail, c.passed)
		}
	}
}

// Revisión de código: varias copias idénticas (el mismo webshell en tres carpetas) se ponen en
// cuarentena todas; el contenido queda una vez y ninguna copia queda en su lugar.
func TestQuarantineIdenticalCopies(t *testing.T) {
	e := newEnv(t, "debian")
	content := []byte("<?php system($_GET['c']); ?>")
	var paths []string
	for _, d := range []string{"a", "b", "c"} {
		dir := filepath.Join(t.TempDir(), d)
		_ = os.MkdirAll(dir, 0o755)
		p := filepath.Join(dir, "shell.php")
		_ = os.WriteFile(p, content, 0o644)
		paths = append(paths, p)
	}
	fx := rs.Fix{ID: "FIX-DDDDDD", Action: rs.FixQuarantine, Title: "cuarentena", Fingerprints: []string{"m1", "m2", "m3"},
		Domains: []string{rs.DomainMalware}, Target: rs.FixTarget{Kind: "file_set", Name: "/x", Paths: paths}, Applyable: true, RequiresAdmin: true}
	r, out := apply(e, fx, "FIX-DDDDDD")
	if r.Outcome != OutcomeApplied {
		t.Fatalf("%+v\n%s", r, out)
	}
	for _, p := range paths {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s sigue en su lugar", p)
		}
	}
	sum := sha256.Sum256(content)
	if b, err := os.ReadFile(filepath.Join(e.data, "quarantine", hex.EncodeToString(sum[:])+".bin")); err != nil || string(b) != string(content) {
		t.Fatalf("contenido en cuarentena: %v", err)
	}
}
