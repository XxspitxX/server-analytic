package fixplan

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	rs "server-analytic/pkg/reportschema"
)

func vuln(fp, pkg, ver, fixed, sev string, score int) rs.Finding {
	return rs.Finding{
		Fingerprint: fp, RuleID: "SA-VULN-OS-001", Domain: rs.DomainOSPackages, Severity: sev, PriorityScore: score,
		Evidence: map[string]interface{}{
			"component":     map[string]interface{}{"name": pkg, "version": ver, "ecosystem": "debian"},
			"fixed_version": fixed,
		},
	}
}

func malware(fp, path, sev string) rs.Finding {
	return rs.Finding{Fingerprint: fp, RuleID: "SA-MAL-HASH-001", Domain: rs.DomainMalware, Severity: sev, PriorityScore: 70,
		Evidence: map[string]interface{}{"path": path}}
}

func byAction(fixes []rs.Fix, action string) []rs.Fix {
	var out []rs.Fix
	for _, f := range fixes {
		if f.Action == action {
			out = append(out, f)
		}
	}
	return out
}

// TestResolvedAndUnverifiedExcludedFromPlan: spec 009 FR-005 — tras un re-análisis, el plan solo
// incluye lo que sigue abierto (y las regresiones); los resueltos y los no verificados salen.
func TestResolvedAndUnverifiedExcludedFromPlan(t *testing.T) {
	open := vuln("fpopen", "openssl", "3.0.2-1", "3.0.15-1", rs.SeverityHigh, 60)
	open.Status = rs.StatusStillOpen
	regressed := vuln("fpreg", "curl", "7.1-1", "7.2-1", rs.SeverityHigh, 60)
	regressed.Status = rs.StatusRegressed
	resolved := vuln("fpres", "bash", "5.0-1", "5.1-1", rs.SeverityCritical, 90)
	resolved.Status = rs.StatusResolved
	unverified := vuln("fpunv", "nginx", "1.1-1", "1.2-1", rs.SeverityCritical, 90)
	unverified.Status = rs.StatusUnverified

	fixes := Build([]rs.Finding{open, regressed, resolved, unverified}, nil, "linux", "debian")
	covered := map[string]bool{}
	for _, f := range fixes {
		for _, fp := range f.Fingerprints {
			covered[fp] = true
		}
	}
	if !covered["fpopen"] || !covered["fpreg"] {
		t.Errorf("el plan debe incluir abiertos y regresados: %v", covered)
	}
	if covered["fpres"] || covered["fpunv"] {
		t.Errorf("el plan no debe incluir resueltos ni no verificados: %v", covered)
	}
}

func TestSamePackageVulnsBecomeOneUpgrade(t *testing.T) {
	var fs []rs.Finding
	fixed := []string{"3.0.11-1", "3.0.15-1", "3.0.9-2", "3.0.13-1"}
	for i := 0; i < 40; i++ {
		sev := rs.SeverityHigh
		if i < 3 {
			sev = rs.SeverityCritical
		}
		fs = append(fs, vuln(fmt.Sprintf("fp%02d", i), "openssl", "3.0.2-1", fixed[i%len(fixed)], sev, 60+i%10))
	}
	fixes := Build(fs, nil, "linux", "debian")
	if len(fixes) != 1 {
		t.Fatalf("got %d fixes, want 1", len(fixes))
	}
	f := fixes[0]
	if f.Action != rs.FixUpgrade || f.Counts.Total != 40 || f.Counts.Critical != 3 || f.Severity != rs.SeverityCritical {
		t.Fatalf("fix = %+v", f)
	}
	if f.ToVersion == nil || *f.ToVersion != "3.0.15-1" {
		t.Fatalf("to_version = %v, want 3.0.15-1 (la mínima que corrige todas = la mayor)", f.ToVersion)
	}
	if f.Title != "Actualizar openssl a 3.0.15-1" {
		t.Fatalf("title = %q", f.Title)
	}
}

func TestMalwareInOwnedPackageMergesIntoUpgrade(t *testing.T) {
	owners := map[string]string{}
	var fs []rs.Finding
	for i := 0; i < 100; i++ {
		p := fmt.Sprintf("/usr/lib/libfoo/plugin%03d.so", i)
		owners[p] = "libfoo"
		fs = append(fs, malware(fmt.Sprintf("m%03d", i), p, rs.SeverityHigh))
	}
	only := Build(fs, owners, "linux", "debian")
	if len(only) != 1 || only[0].Action != rs.FixReinstall || only[0].Counts.Total != 100 {
		t.Fatalf("100 alertas de un paquete deben ser 1 reinstall: %+v", only)
	}
	if only[0].Title != "Reinstalar libfoo (100 alertas de malware)" {
		t.Fatalf("title = %q", only[0].Title)
	}
	// Si el paquete además tiene vulnerabilidades, todo se fusiona en una sola solución upgrade.
	fs = append(fs, vuln("v1", "libfoo", "1.0", "1.2", rs.SeverityMedium, 40))
	merged := Build(fs, owners, "linux", "debian")
	if len(merged) != 1 || merged[0].Action != rs.FixUpgrade || merged[0].Counts.Total != 101 {
		t.Fatalf("debe fusionarse en un upgrade de 101: %+v", merged)
	}
}

func TestMalwareInAppDependency(t *testing.T) {
	fs := []rs.Finding{
		malware("a", "/srv/app/node_modules/foo/lib/a.js", rs.SeverityHigh),
		malware("b", "/srv/app/node_modules/foo/lib/b.js", rs.SeverityHigh),
		malware("c", "/srv/app/node_modules/@scope/bar/x.js", rs.SeverityHigh),
	}
	fixes := Build(fs, nil, "linux", "debian")
	deps := byAction(fixes, rs.FixReinstallDependency)
	if len(deps) != 2 {
		t.Fatalf("want 2 reinstall_dependency (foo y @scope/bar), got %+v", fixes)
	}
	for _, d := range deps {
		if d.Target.Name == "foo" && d.Counts.Total != 2 {
			t.Fatalf("foo debe cubrir 2: %+v", d)
		}
	}
}

func TestUnattributedMalwareQuarantinedByDirectory(t *testing.T) {
	fs := []rs.Finding{
		malware("a", "/tmp/.x/a", rs.SeverityCritical),
		malware("b", "/tmp/.x/b", rs.SeverityCritical),
		malware("c", "/home/u/c", rs.SeverityHigh),
	}
	q := byAction(Build(fs, nil, "linux", "debian"), rs.FixQuarantine)
	if len(q) != 2 {
		t.Fatalf("want 2 quarantine (por directorio), got %+v", q)
	}
	if q[0].Target.Kind != "file_set" || len(q[0].Target.Paths) != 2 {
		t.Fatalf("la primera (crítica) agrupa 2 rutas: %+v", q[0])
	}
}

func TestPortsAndConfig(t *testing.T) {
	fs := []rs.Finding{
		{Fingerprint: "p1", RuleID: "SA-NET-EXP-001", Domain: rs.DomainNetworkPorts, Severity: rs.SeverityHigh,
			Evidence: map[string]interface{}{"protocol": "tcp", "port": float64(3306), "address": "0.0.0.0"}},
		{Fingerprint: "p2", RuleID: "SA-NET-EXP-002", Domain: rs.DomainNetworkPorts, Severity: rs.SeverityMedium,
			Evidence: map[string]interface{}{"protocol": "tcp6", "port": float64(3306), "address": "::"}},
		{Fingerprint: "h1", RuleID: "SA-HARD-SSH-001", Domain: rs.DomainHardening, Severity: rs.SeverityMedium,
			Evidence: map[string]interface{}{"target": "/etc/ssh/sshd_config"}},
		{Fingerprint: "h2", RuleID: "SA-HARD-SSH-002", Domain: rs.DomainHardening, Severity: rs.SeverityLow,
			Evidence: map[string]interface{}{"target": "/etc/ssh/sshd_config"}},
		{Fingerprint: "h3", RuleID: "SA-HARD-SYS-001", Domain: rs.DomainHardening, Severity: rs.SeverityLow,
			Evidence: map[string]interface{}{"target": "net.ipv4.ip_forward"}},
	}
	fixes := Build(fs, nil, "linux", "debian")
	if p := byAction(fixes, rs.FixClosePort); len(p) != 1 || p[0].Counts.Total != 2 || p[0].Target.Port != 3306 {
		t.Fatalf("tcp y tcp6 del mismo puerto → 1 close_port: %+v", p)
	}
	if c := byAction(fixes, rs.FixEditConfig); len(c) != 1 || c[0].Counts.Total != 2 {
		t.Fatalf("mismo archivo → 1 edit_config: %+v", c)
	}
	if m := byAction(fixes, rs.FixManual); len(m) != 1 {
		t.Fatalf("sysctl sin archivo → individual: %+v", m)
	}
}

func TestEveryFindingInExactlyOneFix(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/fixplan/findings-mixed.json")
	if err != nil {
		t.Fatal(err)
	}
	var fs []rs.Finding
	if err := json.Unmarshal(raw, &fs); err != nil {
		t.Fatal(err)
	}
	var owners map[string]string
	ob, _ := os.ReadFile("../../../testdata/fixplan/owners.json")
	_ = json.Unmarshal(ob, &owners)
	fixes := Build(fs, owners, "linux", "debian")
	seen := map[string]string{}
	for _, f := range fixes {
		for _, fp := range f.Fingerprints {
			if prev, dup := seen[fp]; dup {
				t.Fatalf("%s está en %s y en %s", fp, prev, f.ID)
			}
			seen[fp] = f.ID
		}
	}
	for _, f := range fs {
		if _, ok := seen[f.Fingerprint]; !ok {
			t.Fatalf("hallazgo %s (%s) fuera del plan", f.Fingerprint, f.Severity)
		}
	}
	if len(fixes) > len(fs)*3/10 {
		t.Fatalf("SC-004: %d soluciones para %d hallazgos (> 30 %%)", len(fixes), len(fs))
	}
}

func TestStableID(t *testing.T) {
	re := regexp.MustCompile(`^FIX-[0-9A-F]{6}$`)
	a, b := ID("pkg:openssl"), ID("pkg:openssl")
	if a != b || !re.MatchString(a) || a == ID("pkg:openssh") {
		t.Fatalf("ID inestable o inválido: %s %s", a, b)
	}
}

func TestSortOrder(t *testing.T) {
	fs := []rs.Finding{
		vuln("1", "a", "1", "2", rs.SeverityMedium, 50),
		vuln("2", "b", "1", "2", rs.SeverityCritical, 10),
		vuln("3", "c", "1", "2", rs.SeverityHigh, 90),
		vuln("4", "d", "1", "2", rs.SeverityHigh, 90),
		vuln("5", "d", "1", "2", rs.SeverityHigh, 90),
	}
	fixes := Build(fs, nil, "linux", "debian")
	got := []string{}
	for _, f := range fixes {
		got = append(got, f.Target.Name)
	}
	// crítica primero; entre altas de igual score, más hallazgos primero (d: 2); luego medium.
	want := []string{"b", "d", "c", "a"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("orden = %v, want %v", got, want)
	}
}

func TestNormalizedPathsMatchOwners(t *testing.T) {
	owners := map[string]string{"/usr/lib/libfoo/x.so": "libfoo"}
	fs := []rs.Finding{malware("a", "/usr/lib//libfoo/./x.so", rs.SeverityHigh)}
	fixes := Build(fs, owners, "linux", "debian")
	if len(fixes) != 1 || fixes[0].Action != rs.FixReinstall {
		t.Fatalf("la ruta normalizada debe encontrar al dueño: %+v", fixes)
	}
}

func TestBuildPerformance(t *testing.T) {
	var fs []rs.Finding
	for i := 0; i < 10000; i++ {
		fs = append(fs, vuln(fmt.Sprintf("f%05d", i), fmt.Sprintf("pkg%03d", i%500), "1.0", "1.1", rs.SeverityMedium, i%100))
	}
	start := time.Now()
	fixes := Build(fs, nil, "linux", "debian")
	if d := time.Since(start); d > time.Second {
		t.Fatalf("10 000 hallazgos en %v (> 1 s)", d)
	}
	if len(fixes) != 500 {
		t.Fatalf("got %d fixes, want 500", len(fixes))
	}
}

func TestUnfixedPackagesBecomeOneWatchFix(t *testing.T) {
	var fs []rs.Finding
	for i := 0; i < 30; i++ {
		f := vuln(fmt.Sprintf("u%02d", i), fmt.Sprintf("lib%02d", i), "1.0", "", rs.SeverityHigh, 50)
		f.RuleID = "SA-VULN-OS-003"
		fs = append(fs, f)
	}
	fs = append(fs, vuln("fx", "lib00", "1.0", "1.1", rs.SeverityMedium, 40)) // lib00 sí tiene corrección
	fixes := Build(fs, nil, "linux", "debian")
	if len(fixes) != 2 {
		t.Fatalf("want 2 (vigilar 29 + actualizar lib00), got %d: %+v", len(fixes), fixes)
	}
	if fixes[1].Action != rs.FixManual {
		t.Fatal("la solución informativa \"vigilar\" debe ir al final aunque sea más grave")
	}
	var watch, up rs.Fix
	for _, f := range fixes {
		if f.Action == rs.FixManual {
			watch = f
		} else {
			up = f
		}
	}
	if watch.Counts.Total != 29 || len(watch.Target.Paths) != 29 || watch.Title != "Vigilar 29 paquetes con vulnerabilidades sin corrección publicada" {
		t.Fatalf("watch = %+v", watch)
	}
	if up.Action != rs.FixUpgrade || up.Target.Name != "lib00" || up.Counts.Total != 2 {
		t.Fatalf("lib00 debe quedar como upgrade con sus 2 hallazgos: %+v", up)
	}
}

func TestIndividualFixKeepsFindingTitle(t *testing.T) {
	fs := []rs.Finding{{Fingerprint: "a", RuleID: "SA-ACC-UID0-001", Domain: rs.DomainAccounts, Severity: rs.SeverityCritical, Title: "Cuenta con UID 0: toor"}}
	fixes := Build(fs, nil, "linux", "debian")
	if fixes[0].Title != "Cuenta con UID 0: toor" {
		t.Fatalf("title = %q", fixes[0].Title)
	}
}

// Spec 007 (R6): versiones de desarrollo y primera versión publicada.
func TestDevVersions(t *testing.T) {
	cases := []struct {
		v    string
		dev  bool
		hint string
	}{
		{"0.58.1-0.20261009181718-2f1f834330b2", true, "0.58.1"},
		{"v1.2.3-rc.1.0.20240101120000-abcdefabcdef", true, "1.2.3"},
		{"0.0.0-20240101120000-abcdefabcdef", true, ""},
		{"2.0.0-rc1", true, ""},
		{"4.0.0-beta.2", true, ""},
		{"1.0.dev3", true, ""},
		{"3.1.0b1", true, ""},
		{"0.52.0", false, ""},
		{"1:2.38-1ubuntu1", false, ""},
		{"13.0.0", false, ""},
	}
	for _, c := range cases {
		if IsDevVersion(c.v) != c.dev || ReleaseHint(c.v) != c.hint {
			t.Errorf("%s: dev=%v hint=%q, want %v %q", c.v, IsDevVersion(c.v), ReleaseHint(c.v), c.dev, c.hint)
		}
	}
	if got := PickVersion([]string{"0.52.0", "0.58.1-0.20261009181718-2f1f834330b2"}, ""); got != "0.58.1-0.20261009181718-2f1f834330b2" {
		t.Errorf("PickVersion = %q", got)
	}
}

// dep arma un hallazgo de dependencia con la evidencia de la spec 007.
func dep(fp, name, loc, origin string, extra map[string]interface{}, fixed, target string) rs.Finding {
	comp := map[string]interface{}{"name": name, "ecosystem": "Go", "location": loc, "origin": origin}
	for k, v := range extra {
		comp[k] = v
	}
	ev := map[string]interface{}{"component": comp, "fixed_version": fixed}
	if target != "" {
		ev["target_version"] = target
	}
	return rs.Finding{Fingerprint: fp, RuleID: "SA-VULN-APP-001", Domain: rs.DomainAppDependencies, Severity: rs.SeverityHigh, PriorityScore: 40, Title: name + " vulnerable", Evidence: ev}
}

// T030 (spec 007): versión única, versión de desarrollo, título por origen, motivo por origen,
// sin soluciones para archivos de prueba, y una solución por dueño (análisis C1).
func TestDepFixPlan(t *testing.T) {
	pseudo := "0.58.1-0.20261009181718-2f1f834330b2"
	venv := map[string]interface{}{"env": map[string]interface{}{"kind": "venv", "root": "/home/u/proj/.venv", "scope": "user"}}
	gk := map[string]interface{}{"owner": map[string]interface{}{"kind": "vendor", "name": "GitKrakenCLI", "dir": "/home/u/.local/share/GitKrakenCLI"}}
	ospkg := map[string]interface{}{"owner": map[string]interface{}{"kind": "os_package", "name": "sa-demo-bin"}}
	src := map[string]interface{}{"owner": map[string]interface{}{"kind": "source", "dir": "/home/u/proj-go"}}
	fixture := dep("t1", "sa-demo-py", "/home/u/proj-x/testdata/requirements.txt", "manifest", map[string]interface{}{"project_dir": "/home/u/proj-x/testdata"}, "1.1.0", "1.1.0")
	fixture.Evidence["test_fixture"] = true
	fixture.Severity = rs.SeverityInfo
	findings := []rs.Finding{
		// mismo componente, dos avisos con versiones distintas: una sola versión (la de target)
		dep("c1", "golang.org/x/crypto", "/home/u/proj-go/go.mod", "manifest", map[string]interface{}{"project_dir": "/home/u/proj-go"}, "0.52.0", pseudo),
		dep("c2", "golang.org/x/crypto", "/home/u/proj-go/go.mod", "manifest", map[string]interface{}{"project_dir": "/home/u/proj-go"}, pseudo, pseudo),
		dep("p1", "sa-demo-py", "/home/u/proj/.venv/lib/python3.12/site-packages/sa_demo_py-1.0.0.dist-info/METADATA", "installed", venv, "1.1.0", "1.1.0"),
		// dos copias de la CLI de un proveedor con dependencias distintas: una solución
		dep("v1", "golang.org/x/crypto", "/home/u/.local/share/GitKrakenCLI/versions/1/gk", "binary", gk, "0.52.0", "0.52.0"),
		dep("v2", "golang.org/x/net", "/home/u/.local/share/GitKrakenCLI/versions/2/gk", "binary", gk, "0.40.0", "0.40.0"),
		// programa de un paquete del SO que además tiene su propia vulnerabilidad: se unen
		dep("o1", "example.com/sademo/lib", "/usr/bin/sademo", "binary", ospkg, "1.1.0", "1.1.0"),
		vuln("o2", "sa-demo-bin", "1.0.0", "1.1.0", rs.SeverityHigh, 40),
		dep("s1", "example.com/sademo/lib", "/home/u/proj-go/dist/sademo", "binary", src, "1.1.0", "1.1.0"),
		fixture,
	}
	fixes := Build(findings, nil, "linux", "debian")
	byFP := map[string]rs.Fix{}
	for _, f := range fixes {
		for _, fp := range f.Fingerprints {
			byFP[fp] = f
		}
	}
	if _, ok := byFP["t1"]; ok {
		t.Error("un archivo de prueba no genera solución")
	}
	c := byFP["c1"]
	if byFP["c2"].ID != c.ID || c.ToVersion == nil || *c.ToVersion != pseudo || !c.ToVersionDev ||
		c.Title != "Actualizar golang.org/x/crypto a "+pseudo+" en /home/u/proj-go (versión de desarrollo)" || c.GuideOnlyReason != ReasonDependencyFile {
		t.Errorf("manifiesto: %+v", c)
	}
	p := byFP["p1"]
	if p.Title != "Actualizar sa-demo-py a 1.1.0 en /home/u/proj/.venv" || p.GuideOnlyReason != ReasonOwnEnvironment || p.ToVersionDev {
		t.Errorf("instalado: %q %q", p.Title, p.GuideOnlyReason)
	}
	v := byFP["v1"]
	if byFP["v2"].ID != v.ID || v.Key != "app:vendor:/home/u/.local/share/GitKrakenCLI" || v.ToVersion != nil ||
		v.Title != "Actualizar GitKrakenCLI (2 dependencias vulnerables)" || len(v.Target.Paths) != 2 || v.GuideOnlyReason != ReasonShipsWithApp {
		t.Errorf("proveedor: %+v", v)
	}
	o := byFP["o1"]
	if byFP["o2"].ID != o.ID || o.Key != "pkg:sa-demo-bin" || o.Action != rs.FixUpgrade || o.ToVersion == nil || *o.ToVersion != "1.1.0" {
		t.Errorf("paquete del SO: %+v", o)
	}
	s := byFP["s1"]
	if s.Key != "dep:Go:example.com/sademo/lib:owner:/home/u/proj-go" || s.Title != "Actualizar example.com/sademo/lib a 1.1.0 en /home/u/proj-go" {
		t.Errorf("código en el equipo: %+v", s)
	}
	// Programa de un paquete del SO sin solución propia del paquete: solución por paquete.
	alone := Build([]rs.Finding{dep("o1", "example.com/sademo/lib", "/usr/bin/sademo", "binary", ospkg, "1.1.0", "1.1.0"),
		dep("o3", "golang.org/x/net", "/usr/bin/sademo-helper", "binary", ospkg, "0.40.0", "0.40.0")}, nil, "linux", "debian")
	if len(alone) != 1 || alone[0].Key != "app:os_package:sa-demo-bin" || alone[0].Title != "Actualizar el paquete sa-demo-bin (2 dependencias vulnerables en sus programas)" {
		t.Errorf("paquete del SO solo: %+v", alone)
	}
}

// Revisión de código: un único paquete sin corrección publicada conserva la clave "pkg:<nombre>"
// (y su ecosistema), así que el programa de ese paquete se une a su solución.
func TestSingleUnfixedPackageMergesOwnedBinary(t *testing.T) {
	ospkg := map[string]interface{}{"owner": map[string]interface{}{"kind": "os_package", "name": "python3-urllib3"}}
	fixes := Build([]rs.Finding{
		vuln("u1", "python3-urllib3", "1.26.5", "", rs.SeverityHigh, 40),
		dep("b1", "golang.org/x/net", "/usr/lib/python3/dist-packages/urllib3/helper", "binary", ospkg, "0.40.0", "0.40.0"),
	}, nil, "linux", "debian")
	if len(fixes) != 1 || fixes[0].Key != "pkg:python3-urllib3" || fixes[0].Target.Ecosystem != "debian" || len(fixes[0].Fingerprints) != 2 {
		t.Fatalf("una sola solución por paquete: %+v", fixes)
	}
}

// Spec 008 (FR-019): un hallazgo marcado por el operador no genera soluciones ni cuenta en
// ningún grupo.
func TestOperatorMarkedFindingsLeaveThePlan(t *testing.T) {
	marked := malware("fp-m", "/tmp/x", rs.SeverityHigh)
	marked.Evidence["operator_mark"] = rs.OperatorMark{Kind: rs.MarkFalsePositive, Reason: "binario propio", By: "ana", At: "t"}
	fs := []rs.Finding{marked, vuln("fp-v", "openssl", "3.0.2-1", "3.0.15-1", rs.SeverityHigh, 60)}
	fixes := Build(fs, nil, "linux", "debian")
	if len(fixes) != 1 || fixes[0].Counts.Total != 1 {
		t.Fatalf("solo la vulnerabilidad genera solución: %+v", fixes)
	}
	for _, fp := range fixes[0].Fingerprints {
		if fp == "fp-m" {
			t.Fatal("el hallazgo marcado no puede estar en el plan")
		}
	}
}

// TestFixAvailability (spec 012, US3 T013): disponible con versión real; sin corrección → no_fix_data
// (no afirma "no hay fix", X1); solo dev → dev_only.
func TestFixAvailability(t *testing.T) {
	v := "3.0.15-1"
	cases := []struct {
		fix  rs.Fix
		want string
	}{
		{rs.Fix{ToVersion: &v}, rs.FixAvailAvailable},
		{rs.Fix{ToVersion: &v, ToVersionDev: true}, rs.FixAvailDevOnly},
		{rs.Fix{Key: unfixedKey}, rs.FixAvailNoFixData},
		{rs.Fix{}, rs.FixAvailNoFixData},
	}
	for _, c := range cases {
		if got := fixAvailability(c.fix); got != c.want {
			t.Errorf("fixAvailability(%+v) = %q, want %q", c.fix, got, c.want)
		}
	}
}
