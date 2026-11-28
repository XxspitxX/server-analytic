//go:build integration

// Package integration ejecuta el escáner real dentro de contenedores de varias
// distribuciones con problemas sembrados (quickstart.md §3, §4 y §5).
// Variables: RUNTIME (docker|podman), SA_DISTROS (lista de claves de distros a probar).
package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"server-analytic/internal/schemacheck"
	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"
)

// Imágenes por distribución (la clave "generic" usa Debian con os-release modificado).
var distros = map[string]string{
	"debian": "debian:12-slim", "ubuntu": "ubuntu:24.04", "rocky": "rockylinux:9-minimal", "alma": "almalinux:8-minimal",
	"opensuse": "opensuse/leap:15", "alpine": "alpine:3.20", "amzn": "amazonlinux:2023", "arch": "archlinux:base",
	"oracle": "oraclelinux:8-slim", "fedora": "fedora:40", "generic": "debian:12-slim",
}

// Paquete siempre presente por familia, marcado vulnerable en la base de prueba.
var basePkgs = map[string]string{"debian": "bash", "ubuntu": "bash", "generic": "bash", "alpine": "busybox", "arch": "bash"}

func runtime() string {
	if r := os.Getenv("RUNTIME"); r != "" {
		return r
	}
	return "docker"
}

func selected() []string {
	if s := os.Getenv("SA_DISTROS"); s != "" {
		return strings.Split(s, ",")
	}
	return []string{"debian", "ubuntu", "rocky", "alma", "opensuse", "alpine", "amzn", "arch", "oracle", "fedora", "generic"}
}

type env struct {
	binDir string
	pub    string
}

func setup(t *testing.T) env {
	t.Helper()
	dir := t.TempDir()
	// Base de prueba: marca vulnerables paquetes base de cada familia en todos sus ecosistemas.
	var pkgs []vulndbtest.Pkg
	rec := []vulndb.Record{{ID: "SA-TEST-0001", Aliases: []string{"CVE-2099-0001"}, Severity: "high", Summary: "vulnerabilidad sembrada",
		Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: "999:999"}}}}}}
	for _, eco := range []string{"Debian:11", "Debian:12", "Debian:13", "Ubuntu:22.04:LTS", "Ubuntu:24.04:LTS", "Alpine:v3.19", "Alpine:v3.20", "Alpine:v3.21",
		"Rocky Linux:9", "AlmaLinux:8", "openSUSE:Leap 15.6", "Amazon Linux:2023", "Arch Linux", "Oracle Linux:8", "Fedora:40"} {
		for _, p := range []string{"bash", "busybox", "glibc", "coreutils", "filesystem"} {
			pkgs = append(pkgs, vulndbtest.Pkg{Ecosystem: eco, Name: p, Records: rec})
		}
	}
	sadb, pub := vulndbtest.Build(t, vulndbtest.Spec{Pkgs: pkgs})
	if err := copyFile(sadb, filepath.Join(dir, "test.sadb")); err != nil {
		t.Fatal(err)
	}
	build := func(out, pkg, ldflags string) {
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", filepath.Join(dir, out), pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
		cmd.Dir = "../.."
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", out, err, b)
		}
	}
	build("server-analytic", "./cmd/server-analytic", "-X 'server-analytic/internal/vulndb.trustedPubKey="+pub+"'")
	build("listener", "./tests/integration/listener", "")
	if err := copyFile("seed.sh", filepath.Join(dir, "seed.sh")); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o755)
	for _, f := range []string{"server-analytic", "listener", "seed.sh", "test.sadb"} {
		_ = os.Chmod(filepath.Join(dir, f), 0o755)
	}
	return env{binDir: dir, pub: pub}
}

func tail(s string, n int) string {
	l := strings.Split(s, "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func copyFile(a, b string) error {
	d, err := os.ReadFile(a)
	if err != nil {
		return err
	}
	return os.WriteFile(b, d, 0o755)
}

// run ejecuta un script dentro del contenedor y devuelve el directorio de salida montado.
func run(t *testing.T, e env, image, script string) (string, string) {
	t.Helper()
	out := t.TempDir()
	_ = os.Chmod(out, 0o777)
	// Los reportes se crean con 0600/0700 dentro del contenedor (root): se registran los
	// permisos reales y luego se abren para que el usuario del host pueda leerlos.
	script += `; RC=$?; echo "SCAN_EXIT=$RC"; for f in /out/*/*; do stat -c 'PERM %a %n' "$f"; done; stat -c 'PERM %a %n' /out/*/; chmod -R a+rwX /out; exit 0`
	args := []string{"run", "--rm", "-v", e.binDir + ":/sa:ro", "-v", out + ":/out", image, "sh", "-c", script}
	cmd := exec.Command(runtime(), args...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() > 4 {
			t.Fatalf("contenedor %s: %v\n%s", image, err, b)
		}
	}
	return out, string(b)
}

func loadReport(t *testing.T, out string) (*rs.Report, string) {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(out, "*", "report.json"))
	if len(m) == 0 {
		t.Fatalf("no se generó report.json en %s", out)
	}
	b, err := os.ReadFile(m[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := schemacheck.ValidateReport(b); err != nil {
		t.Fatalf("report.json inválido: %v", err)
	}
	var r rs.Report
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return &r, filepath.Dir(m[0])
}

func has(r *rs.Report, rule string, match func(rs.Finding) bool) bool {
	for _, f := range r.Findings {
		if f.RuleID == rule && (match == nil || match(f)) {
			return true
		}
	}
	return false
}

const scanCmd = `/sa/server-analytic db import /sa/test.sadb --data-dir /tmp/sadata >/dev/null && /sa/server-analytic scan --plain --output-dir /out --data-dir /tmp/sadata --timeout 2m`

func TestSeededScan(t *testing.T) {
	e := setup(t)
	for _, d := range selected() {
		img, ok := distros[d]
		if !ok {
			t.Fatalf("distro desconocida %s", d)
		}
		t.Run(d, func(t *testing.T) {
			prep := ""
			if d == "generic" {
				prep = `printf 'ID=foolinux\nNAME="Foo Linux"\nVERSION_ID=1\n' > /etc/os-release; `
			}
			start := time.Now()
			out, log := run(t, e, img, prep+"sh /sa/seed.sh && "+scanCmd)
			if m, _ := filepath.Glob(filepath.Join(out, "*", "report.json")); len(m) == 0 {
				t.Fatalf("sin reporte; salida del contenedor:\n%s", tail(log, 40))
			}
			r, dir := loadReport(t, out)
			t.Logf("%s: %d hallazgos en %v (exit %d)", d, len(r.Findings), time.Since(start).Round(time.Second), r.Summary.ExitCode)
			if r.Privilege != rs.PrivilegeAdmin {
				t.Errorf("como root debe ser admin")
			}
			if d == "generic" {
				if r.Host.DistroFamily == nil || *r.Host.DistroFamily != "generic" {
					t.Errorf("distro_family debe ser generic: %v", r.Host.DistroFamily)
				}
			} else if pkg, ok := basePkgs[d]; ok {
				if !has(r, "SA-VULN-OS-001", func(f rs.Finding) bool {
					c, _ := f.Evidence["component"].(map[string]any)
					return c != nil && c["name"] == pkg
				}) {
					t.Errorf("1) paquete vulnerable sembrado (%s) no detectado", pkg)
				}
			} else if !has(r, "SA-VULN-OS-001", nil) {
				t.Errorf("1) ningún paquete vulnerable detectado")
			}
			if !has(r, "SA-NET-EXP-001", func(f rs.Finding) bool { return fmt.Sprint(f.Evidence["port"]) == "4444" }) {
				t.Errorf("2) puerto 4444 expuesto no detectado")
			}
			procOK := false
			for _, f := range r.Findings {
				if f.Domain == rs.DomainProcesses && strings.HasPrefix(fmt.Sprint(f.Evidence["exe_path"]), "/tmp/.x/") && strings.Contains(fmt.Sprint(f.Evidence["reasons"]), "temp_path") {
					procOK = true
				}
			}
			if !procOK {
				t.Errorf("2) proceso en /tmp no detectado")
			}
			if !has(r, "SA-FS-SUID-001", func(f rs.Finding) bool { return f.Evidence["path"] == "/usr/local/bin/helper" }) {
				t.Errorf("3) SUID inusual no detectado")
			}
			if !has(r, "SA-MAL-YARA-001", func(f rs.Finding) bool { return f.Evidence["path"] == "/var/www/html/eicar.com" }) {
				t.Errorf("4) EICAR no detectado")
			}
			if !has(r, "SA-HARD-LNX-001", nil) {
				t.Errorf("5) PermitRootLogin yes no detectado")
			}
			if !has(r, "SA-FS-SEC-002", func(f rs.Finding) bool { return f.Evidence["path"] == "/home/app/.env" }) {
				t.Errorf("6) secreto en .env no detectado")
			}
			if r.Summary.ExitCode < 3 {
				t.Errorf("código de salida %d (esperado 3 o 4)", r.Summary.ExitCode)
			}
			for _, f := range []string{"report.json", "findings.ndjson", "report.html", "report.md", "sbom.cdx.json"} {
				if !strings.Contains(log, "PERM 600 /out/"+filepath.Base(dir)+"/"+f) {
					t.Errorf("%s no tiene permisos 0600 dentro del contenedor", f)
				}
			}
			if !strings.Contains(log, "PERM 700 /out/"+filepath.Base(dir)+"/") {
				t.Errorf("el directorio del análisis no tiene permisos 0700")
			}
			b, _ := os.ReadFile(filepath.Join(dir, "report.json"))
			if strings.Contains(string(b), "wJalrXUtnFEMI") {
				t.Error("el secreto aparece en el reporte")
			}
			checkLiveTiming(t, filepath.Join(dir, "findings.ndjson"))
			_ = log
		})
	}
}

// checkLiveTiming verifica SC-002a: primer progreso < 10 s y nunca > 5 s sin progreso.
func checkLiveTiming(t *testing.T, path string) {
	f, err := os.Open(path)
	if err != nil {
		t.Error(err)
		return
	}
	defer f.Close()
	var start, last time.Time
	firstProgress := time.Duration(-1)
	maxGap := time.Duration(0)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		var e struct {
			Type string `json:"type"`
			TS   string `json:"ts"`
		}
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		ts, _ := time.Parse(time.RFC3339Nano, e.TS)
		if e.Type == "scan_started" {
			start, last = ts, ts
		}
		if e.Type == "progress" {
			if firstProgress < 0 {
				firstProgress = ts.Sub(start)
			}
			if g := ts.Sub(last); g > maxGap {
				maxGap = g
			}
			last = ts
		}
	}
	if firstProgress < 0 || firstProgress > 10*time.Second {
		t.Errorf("SC-002a: primer progreso a los %v (> 10 s)", firstProgress)
	}
	if maxGap > 5*time.Second {
		t.Errorf("SC-002a: %v sin progreso (> 5 s)", maxGap)
	}
}

func TestUnprivilegedScan(t *testing.T) {
	e := setup(t)
	out, _ := run(t, e, distros["debian"], `useradd -m u >/dev/null 2>&1 || adduser -D u; chmod 777 /out; su u -s /bin/sh -c "`+strings.ReplaceAll(scanCmd, `"`, `\"`)+`"`)
	r, _ := loadReport(t, out)
	if r.Privilege != rs.PrivilegeLimited || len(r.SkippedForPrivilege) == 0 {
		t.Fatalf("sin root: privilege=%s skipped=%d", r.Privilege, len(r.SkippedForPrivilege))
	}
	if r.Status == rs.ScanInterrupted {
		t.Fatal("el análisis no debe abortar sin privilegios")
	}
}
