//go:build integration

package integration

// Spec 007 (quickstart §3): seguir la guía de una dependencia, tal como la muestra el reporte,
// resuelve el hallazgo. Los paquetes de prueba se construyen en el host con Go (análisis U1):
// wheels de Python, binarios Go con una dependencia real (proxy de módulos local) y paquetes
// .deb con su repositorio apt local. Dentro del contenedor no hay red para nada de esto.
//
// Cubre: paquete en un venv y en el Python base (el mismo paquete, dos soluciones), un
// requirements.txt, un binario de un paquete Debian y un binario de un proveedor. npm, RHEL,
// Alpine y "código en el equipo" se comprueban por forma de comando (pruebas doradas de
// internal/detectors/appdeps); ver validation.md.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	modzip "golang.org/x/mod/zip"

	"golang.org/x/mod/module"

	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"
)

// --- construcción de paquetes de prueba (host) ---------------------------------------------

// buildWheel escribe sa_demo_py-<v>-py3-none-any.whl en dir.
func buildWheel(t *testing.T, dir, v string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	di := "sa_demo_py-" + v + ".dist-info/"
	files := map[string]string{
		"sa_demo_py/__init__.py": "VERSION = \"" + v + "\"\n",
		di + "METADATA":          "Metadata-Version: 2.1\nName: sa-demo-py\nVersion: " + v + "\n\n",
		di + "WHEEL":             "Wheel-Version: 1.0\nGenerator: sa-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
	}
	record := ""
	for _, n := range []string{"sa_demo_py/__init__.py", di + "METADATA", di + "WHEEL"} {
		sum := sha256.Sum256([]byte(files[n]))
		record += fmt.Sprintf("%s,sha256=%s,%d\n", n, base64.RawURLEncoding.EncodeToString(sum[:]), len(files[n]))
		w, _ := zw.Create(n)
		_, _ = w.Write([]byte(files[n]))
	}
	record += di + "RECORD,,\n"
	w, _ := zw.Create(di + "RECORD")
	_, _ = w.Write([]byte(record))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sa_demo_py-"+v+"-py3-none-any.whl"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// buildGoBinaries compila, con un proxy de módulos en disco, un programa que enlaza
// example.com/sademo/lib en las versiones 1.0.0 y 1.1.0. Devuelve las rutas de los binarios.
func buildGoBinaries(t *testing.T, work string) (old, fixed string) {
	t.Helper()
	proxy := filepath.Join(work, "proxy")
	for _, v := range []string{"v1.0.0", "v1.1.0"} {
		src := filepath.Join(work, "libsrc-"+v)
		_ = os.MkdirAll(src, 0o755)
		_ = os.WriteFile(filepath.Join(src, "go.mod"), []byte("module example.com/sademo/lib\n\ngo 1.21\n"), 0o644)
		_ = os.WriteFile(filepath.Join(src, "lib.go"), []byte("package lib\n\nconst Version = \""+v+"\"\n"), 0o644)
		at := filepath.Join(proxy, "example.com", "sademo", "lib", "@v")
		_ = os.MkdirAll(at, 0o755)
		var zbuf bytes.Buffer
		if err := modzip.CreateFromDir(&zbuf, module.Version{Path: "example.com/sademo/lib", Version: v}, src); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(at, v+".zip"), zbuf.Bytes(), 0o644)
		_ = os.WriteFile(filepath.Join(at, v+".mod"), []byte("module example.com/sademo/lib\n\ngo 1.21\n"), 0o644)
		_ = os.WriteFile(filepath.Join(at, v+".info"), []byte(`{"Version":"`+v+`","Time":"2026-01-01T00:00:00Z"}`), 0o644)
	}
	_ = os.WriteFile(filepath.Join(proxy, "example.com", "sademo", "lib", "@v", "list"), []byte("v1.0.0\nv1.1.0\n"), 0o644)
	build := func(v string) string {
		app := filepath.Join(work, "app-"+v)
		_ = os.MkdirAll(app, 0o755)
		_ = os.WriteFile(filepath.Join(app, "go.mod"), []byte("module example.com/sademo/app\n\ngo 1.21\n\nrequire example.com/sademo/lib "+v+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(app, "main.go"), []byte("package main\n\nimport (\n\t\"fmt\"\n\n\t\"example.com/sademo/lib\"\n)\n\nfunc main() { fmt.Println(lib.Version) }\n"), 0o644)
		out := filepath.Join(work, "sademo-"+v)
		cmd := exec.Command("go", "build", "-o", out, ".")
		cmd.Dir = app
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOPROXY=file://"+filepath.ToSlash(proxy),
			"GOSUMDB=off", "GOFLAGS=-mod=mod", "GONOSUMDB=*", "GOPRIVATE=", "GOTOOLCHAIN=local", "GOWORK=off")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", v, err, b)
		}
		return out
	}
	return build("v1.0.0"), build("v1.1.0")
}

func tarGz(t *testing.T, files map[string][]byte, modes map[string]int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	dirs := map[string]bool{}
	for name := range files {
		for d := filepath.Dir(name); d != "." && d != "/"; d = filepath.Dir(d) {
			dirs[d+"/"] = true
		}
	}
	var ds []string
	for d := range dirs {
		ds = append(ds, d)
	}
	sort.Strings(ds) // los padres antes que los hijos
	for _, d := range ds {
		_ = tw.WriteHeader(&tar.Header{Name: d, Mode: 0o755, ModTime: time.Unix(1700000000, 0), Typeflag: tar.TypeDir})
	}
	for name, data := range files {
		mode := int64(0o644)
		if m, ok := modes[name]; ok {
			mode = m
		}
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), ModTime: time.Unix(1700000000, 0), Typeflag: tar.TypeReg})
		_, _ = tw.Write(data)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// buildDeb escribe sa-demo-bin_<v>_amd64.deb con /opt/sademo/bin/sademo y devuelve su ruta.
func buildDeb(t *testing.T, dir, v string, bin []byte) string {
	t.Helper()
	control := fmt.Sprintf("Package: sa-demo-bin\nVersion: %s\nArchitecture: amd64\nMaintainer: sa-test <test@example.invalid>\nDescription: paquete de prueba (spec 007)\n", v)
	ctl := tarGz(t, map[string][]byte{"./control": []byte(control)}, nil)
	data := tarGz(t, map[string][]byte{"./opt/sademo/bin/sademo": bin}, map[string]int64{"./opt/sademo/bin/sademo": 0o755})
	var ar bytes.Buffer
	ar.WriteString("!<arch>\n")
	member := func(name string, b []byte) {
		fmt.Fprintf(&ar, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, 1700000000, 0, 0, "100644", len(b))
		ar.Write(b)
		if len(b)%2 == 1 {
			ar.WriteByte('\n')
		}
	}
	member("debian-binary", []byte("2.0\n"))
	member("control.tar.gz", ctl)
	member("data.tar.gz", data)
	p := filepath.Join(dir, fmt.Sprintf("sa-demo-bin_%s_amd64.deb", v))
	if err := os.WriteFile(p, ar.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeAptIndex escribe Packages para un repositorio apt local con los .deb indicados.
func writeAptIndex(t *testing.T, dir string, debs map[string]string) {
	t.Helper()
	var idx strings.Builder
	for v, p := range debs {
		b, _ := os.ReadFile(p)
		sum := sha256.Sum256(b)
		fmt.Fprintf(&idx, "Package: sa-demo-bin\nVersion: %s\nArchitecture: amd64\nMaintainer: sa-test <test@example.invalid>\nFilename: ./%s\nSize: %d\nSHA256: %s\nDescription: paquete de prueba (spec 007)\n\n",
			v, filepath.Base(p), len(b), hex.EncodeToString(sum[:]))
	}
	if err := os.WriteFile(filepath.Join(dir, "Packages"), []byte(idx.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

type depfixEnv struct {
	dir string // montado en /sa (solo lectura)
}

func setupDepfix(t *testing.T) depfixEnv {
	t.Helper()
	dir := t.TempDir()
	work := t.TempDir()
	sadb, pub := vulndbtest.Build(t, vulndbtest.Spec{Pkgs: vulndbtest.DepFix("Debian:12")})
	if err := copyFile(sadb, filepath.Join(dir, "test.sadb")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-X 'server-analytic/internal/vulndb.trustedPubKey="+pub+"'", "-o", filepath.Join(dir, "server-analytic"), "./cmd/server-analytic")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	cmd.Dir = "../.."
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	wheels := filepath.Join(dir, "wheels")
	_ = os.MkdirAll(wheels, 0o755)
	buildWheel(t, wheels, "1.0.0")
	buildWheel(t, wheels, "1.1.0")
	old, fixed := buildGoBinaries(t, work)
	repo := filepath.Join(dir, "repo")
	_ = os.MkdirAll(repo, 0o755)
	ob, _ := os.ReadFile(old)
	fb, _ := os.ReadFile(fixed)
	debs := map[string]string{"1.0.0": buildDeb(t, repo, "1.0.0", ob), "1.1.0": buildDeb(t, repo, "1.1.0", fb)}
	writeAptIndex(t, repo, debs)
	for name, src := range map[string]string{"sademo-old": old, "sademo-fixed": fixed} {
		if err := copyFile(src, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	// sudo de prueba: el contenedor corre como root; ejecuta el comando tal cual.
	_ = os.WriteFile(filepath.Join(dir, "sudo"), []byte("#!/bin/sh\nexec \"$@\"\n"), 0o755)
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chmod(p, info.Mode()|0o755)
		}
		return nil
	})
	return depfixEnv{dir: dir}
}

// --- contenedor de larga vida --------------------------------------------------------------

type box struct {
	t   *testing.T
	id  string
	out string
}

func startBox(t *testing.T, e depfixEnv, image string) *box {
	t.Helper()
	if err := exec.Command(runtime(), "image", "inspect", image).Run(); err != nil {
		t.Skipf("imagen %s no disponible localmente", image)
	}
	out := t.TempDir()
	_ = os.Chmod(out, 0o777)
	b, err := exec.Command(runtime(), "run", "-d", "--network", "none", "-v", e.dir+":/sa:ro", "-v", out+":/out", image, "sleep", "900").CombinedOutput()
	if err != nil {
		t.Fatalf("run %s: %v\n%s", image, err, b)
	}
	bx := &box{t: t, id: strings.TrimSpace(string(b)), out: out}
	t.Cleanup(func() { _ = exec.Command(runtime(), "rm", "-f", bx.id).Run() })
	bx.sh("cp /sa/sudo /usr/local/bin/sudo && chmod 755 /usr/local/bin/sudo")
	return bx
}

func (b *box) sh(script string) string {
	b.t.Helper()
	out, err := exec.Command(runtime(), "exec", b.id, "sh", "-c", script).CombinedOutput()
	if err != nil {
		b.t.Fatalf("exec %q: %v\n%s", script, err, out)
	}
	return string(out)
}

// scan analiza dentro del contenedor y devuelve el reporte.
func (b *box) scan(n int) *rs.Report {
	b.t.Helper()
	dir := fmt.Sprintf("/out/scan%d", n)
	b.sh(`/sa/server-analytic db import /sa/test.sadb --data-dir /tmp/sadata >/dev/null && /sa/server-analytic scan --plain --output-dir ` + dir +
		` --data-dir /tmp/sadata --timeout 3m >/dev/null 2>&1; chmod -R a+rwX /out; true`)
	r, _ := loadReport(b.t, filepath.Join(b.out, fmt.Sprintf("scan%d", n)))
	return r
}

// findingAt devuelve el primer hallazgo de dependencia en la ubicación loc.
func findingAt(r *rs.Report, name, loc string) *rs.Finding {
	for i := range r.Findings {
		f := &r.Findings[i]
		c, _ := f.Evidence["component"].(map[string]any)
		if c != nil && c["name"] == name && c["location"] == loc {
			return f
		}
	}
	return nil
}

// commands devuelve los comandos de la guía, en orden.
func commands(f *rs.Finding) []string {
	var out []string
	for _, s := range f.Remediation.Steps {
		if s.Command != nil {
			out = append(out, *s.Command)
		}
	}
	return out
}

// runGuide ejecuta los comandos de la guía tal cual, en una sola shell (los "cd" valen para los
// pasos siguientes), con env como única diferencia (origen local de paquetes).
func (b *box) runGuide(f *rs.Finding, env string) string {
	b.t.Helper()
	script := env + " && " + strings.Join(commands(f), " && ")
	if f.Verification != nil && f.Verification.Command != nil {
		script += " && " + *f.Verification.Command
	}
	return b.sh(script)
}

// --- casos ------------------------------------------------------------------------------

// TestDepFixPython: venv y Python base (mismo paquete, dos soluciones) y requirements.txt.
func TestDepFixPython(t *testing.T) {
	e := setupDepfix(t)
	b := startBox(t, e, "python:3.12-slim")
	pip := "PIP_NO_INDEX=1 PIP_FIND_LINKS=/sa/wheels PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore"
	b.sh(pip + ` sh -c 'python3 -m venv /srv/app/.venv && /srv/app/.venv/bin/python -m pip install -q sa-demo-py==1.0.0 && python3 -m pip install -q sa-demo-py==1.0.0'`)
	b.sh(`mkdir -p /srv/req && printf 'sa-demo-py==1.0.0\n' > /srv/req/requirements.txt && python3 -m venv /srv/req/.venv`)
	venvMeta := "/srv/app/.venv/lib/python3.12/site-packages/sa_demo_py-1.0.0.dist-info/METADATA"
	baseMeta := "/usr/local/lib/python3.12/site-packages/sa_demo_py-1.0.0.dist-info/METADATA"
	r := b.scan(1)
	fv, fb, fr := findingAt(r, "sa-demo-py", venvMeta), findingAt(r, "sa-demo-py", baseMeta), findingAt(r, "sa-demo-py", "/srv/req/requirements.txt")
	if fv == nil || fb == nil || fr == nil {
		t.Fatalf("faltan hallazgos: venv=%v base=%v req=%v", fv != nil, fb != nil, fr != nil)
	}
	if got := commands(fv); len(got) != 1 || got[0] != "'/srv/app/.venv/bin/python' -m pip install --upgrade 'sa-demo-py>=1.1.0'" {
		t.Fatalf("venv: %v", got)
	}
	if got := commands(fb); len(got) != 1 || !strings.Contains(got[0], "'/usr/local/bin/python3.12' -m pip install --upgrade") {
		t.Fatalf("base: %v", got)
	}
	// Seguir la guía del venv: solo ese entorno queda corregido.
	out := b.runGuide(fv, "export "+pip)
	if !strings.Contains(out, "Version: 1.1.0") {
		t.Fatalf("verificación del venv:\n%s", out)
	}
	// requirements.txt: el operador cambia la línea como dice la guía y sigue los comandos.
	if !strings.Contains(fr.Remediation.Steps[1].Description, "`sa-demo-py==1.0.0` por `sa-demo-py>=1.1.0`") {
		t.Fatalf("requirements: %s", fr.Remediation.Steps[1].Description)
	}
	b.sh(`sed -i 's/^sa-demo-py==1.0.0$/sa-demo-py>=1.1.0/' /srv/req/requirements.txt`)
	out = b.runGuide(fr, "export "+pip)
	if !strings.Contains(out, "Version: 1.1.0") {
		t.Fatalf("verificación de requirements:\n%s", out)
	}
	r2 := b.scan(2)
	if findingAt(r2, "sa-demo-py", venvMeta) != nil || findingAt(r2, "sa-demo-py", "/srv/req/requirements.txt") != nil {
		t.Fatal("el venv y el requirements.txt deben quedar resueltos")
	}
	if findingAt(r2, "sa-demo-py", baseMeta) == nil {
		t.Fatal("el Python base no se tocó: debe seguir vulnerable (no resuelto)")
	}
}

// TestDepFixBinary: binario de un paquete Debian y binario de un proveedor.
func TestDepFixBinary(t *testing.T) {
	e := setupDepfix(t)
	b := startBox(t, e, "debian:12-slim")
	b.sh(`dpkg -i /sa/repo/sa-demo-bin_1.0.0_amd64.deb >/dev/null && mkdir -p /opt/acme/bin && cp /sa/sademo-old /opt/acme/bin/agent && chmod 755 /opt/acme/bin/agent`)
	r := b.scan(1)
	pkgF := findingAt(r, "example.com/sademo/lib", "/opt/sademo/bin/sademo")
	venF := findingAt(r, "example.com/sademo/lib", "/opt/acme/bin/agent")
	if pkgF == nil || venF == nil {
		t.Fatalf("faltan hallazgos: paquete=%v proveedor=%v", pkgF != nil, venF != nil)
	}
	want := "sudo apt-get update && sudo apt-get install --only-upgrade sa-demo-bin"
	if got := commands(pkgF); len(got) != 1 || got[0] != want {
		t.Fatalf("paquete del SO: %v", got)
	}
	for _, c := range commands(venF) {
		t.Fatalf("un programa de proveedor no lleva comandos: %q", c)
	}
	if !strings.Contains(venF.Remediation.Steps[0].Description, "aplicación acme (carpeta /opt/acme)") {
		t.Fatalf("proveedor: %s", venF.Remediation.Steps[0].Description)
	}
	// Repositorio apt local como única diferencia (sin red).
	repo := `rm -f /etc/apt/sources.list.d/* /etc/apt/sources.list && echo 'deb [trusted=yes] file:/sa/repo ./' > /etc/apt/sources.list`
	out := b.runGuide(pkgF, repo)
	if !strings.Contains(out, "1.1.0") {
		t.Fatalf("verificación del paquete:\n%s", out)
	}
	// El operador reemplaza el programa del proveedor por la versión corregida.
	b.sh(`cp /sa/sademo-fixed /opt/acme/bin/agent`)
	r2 := b.scan(2)
	if findingAt(r2, "example.com/sademo/lib", "/opt/sademo/bin/sademo") != nil || findingAt(r2, "example.com/sademo/lib", "/opt/acme/bin/agent") != nil {
		t.Fatal("los dos programas deben quedar resueltos")
	}
}
