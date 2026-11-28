package appdeps

import (
	"strings"
	"testing"

	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/inventory"
	"server-analytic/internal/platform"
	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"
)

func rec(id, fixed string) []vulndb.Record {
	return []vulndb.Record{{ID: id, CVSS: &rs.CVSS{Version: "3.1", Score: 9.0},
		Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}
}

func TestAppDeps(t *testing.T) {
	db := vulndbtest.Open(t, vulndbtest.Spec{Pkgs: []vulndbtest.Pkg{
		{Ecosystem: "npm", Name: "lodash", Records: rec("GHSA-35jh-r3h4-6jhm", "4.17.21")},
		{Ecosystem: "npm", Name: "minimist", Records: rec("GHSA-xvch-5gv4-984h", "1.2.6")},
		{Ecosystem: "PyPI", Name: "django", Records: rec("PYSEC-2021-1", "3.2.1")},
		{Ecosystem: "PyPI", Name: "jinja2", Records: rec("PYSEC-2021-2", "2.11.3")},
		{Ecosystem: "PyPI", Name: "requests", Records: rec("PYSEC-2023-74", "2.31.0")},
		{Ecosystem: "Maven", Name: "org.apache.logging.log4j:log4j-core", Records: rec("GHSA-jfh8-c2jp-5v3q", "2.15.0")},
		{Ecosystem: "Maven", Name: "com.fasterxml.jackson.core:jackson-databind", Records: rec("GHSA-x", "2.9.10.1")},
		{Ecosystem: "RubyGems", Name: "rack", Records: rec("GHSA-r", "2.0.8")},
		{Ecosystem: "Packagist", Name: "guzzlehttp/guzzle", Records: rec("GHSA-g", "6.5.8")},
		{Ecosystem: "NuGet", Name: "Newtonsoft.Json", Records: rec("GHSA-n", "13.0.1")},
		{Ecosystem: "crates.io", Name: "smallvec", Records: rec("RUSTSEC-2021-0003", "1.6.1")},
	}})
	env := detectortest.Env(t, "../../../testdata/appdeps", platform.Host{}, db, nil)
	env.Inventory = nil
	env.Inventory = detectortestInventory(env)
	r := detectortest.Run(t, Detector{}, env)
	if len(r.Findings) != 11 {
		for _, f := range r.Findings {
			t.Log(f.Title)
		}
		t.Fatalf("hallazgos=%d, want 11", len(r.Findings))
	}
	for _, f := range r.Findings {
		if f.RuleID != RuleID || f.Remediation == nil || len(f.Remediation.Steps) < 1 || f.Verification == nil {
			t.Fatalf("hallazgo incompleto: %+v", f)
		}
		loc := f.Evidence["component"].(map[string]any)["location"].(string)
		if loc == "" || loc[0] != '/' {
			t.Fatalf("ubicación: %q", loc)
		}
		if f.Evidence["component"].(map[string]any)["name"] == "lodash" {
			// spec 007: ruta citada para sh y comando de la herramienta del proyecto.
			if *f.Remediation.Steps[1].Command != "npm install lodash@4.17.21" || *f.Remediation.Steps[0].Command != "cd '/srv/node'" {
				t.Fatalf("comandos npm: %v / %v", *f.Remediation.Steps[0].Command, *f.Remediation.Steps[1].Command)
			}
		}
	}
}

func TestFixCommand(t *testing.T) {
	cases := map[string]string{
		FixCommand("npm", "a", "1.0", "yarn.lock"):           "yarn upgrade a@1.0",
		FixCommand("PyPI", "b", "2.0", "x.txt"):              "pip install 'b>=2.0'",
		FixCommand("Go", "golang.org/x/net", "0.1.0", "bin"): "go get golang.org/x/net@v0.1.0 && go mod tidy",
		FixCommand("crates.io", "c", "1.1", "Cargo.lock"):    "cargo update -p c --precise 1.1",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}

// T029 (spec 007): una sola versión por componente y archivos de prueba como Info.
func TestTargetVersionAndTestFixture(t *testing.T) {
	db := vulndbtest.Open(t, vulndbtest.Spec{Pkgs: vulndbtest.DepFix()})
	host := platform.Host{OSFamily: "linux", Distro: platform.Distro{Family: "debian"}}
	env := detectortest.Env(t, "../../../testdata/depfix/root", host, db, nil)
	env.Inventory = inventory.NewCollector(env.FS, inventory.Options{Host: host, SkipOS: true, AppRoots: []string{"/home"}})
	r := detectortest.Run(t, Detector{}, env)
	pseudo := "0.58.1-0.20261009181718-2f1f834330b2"
	var crypto, fixture, req int
	for _, f := range r.Findings {
		comp := f.Evidence["component"].(map[string]any)
		loc := comp["location"].(string)
		switch {
		case comp["name"] == "golang.org/x/crypto":
			crypto++
			if f.Evidence["target_version"] != pseudo || f.Evidence["target_dev"] != true || f.Evidence["target_release_hint"] != "0.58.1" {
				t.Errorf("crypto %s: target=%v dev=%v hint=%v", f.Evidence["vuln_id"], f.Evidence["target_version"], f.Evidence["target_dev"], f.Evidence["target_release_hint"])
			}
			text := f.Verification.Description
			for _, s := range f.Remediation.Steps {
				text += s.Description
			}
			if strings.Contains(text, "0.52.0") || !strings.Contains(text, pseudo) {
				t.Errorf("crypto %s: los pasos deben usar solo la versión de la solución:\n%s", f.Evidence["vuln_id"], text)
			}
		case strings.Contains(loc, "/testdata/"):
			fixture++
			if f.Severity != rs.SeverityInfo || f.Evidence["test_fixture"] != true || f.Evidence["original_severity"] != rs.SeverityHigh {
				t.Errorf("archivo de prueba: severity=%s evidence=%v", f.Severity, f.Evidence)
			}
			if len(f.Remediation.Steps) != 1 || !strings.Contains(f.Remediation.Steps[0].Description, "Archivo de prueba") {
				t.Errorf("guía del archivo de prueba: %+v", f.Remediation.Steps)
			}
		case loc == "/home/u/proj-req/requirements.txt":
			req++
			if f.Severity != rs.SeverityHigh || comp["origin"] != rs.OriginManifest {
				t.Errorf("requirements: %s %v", f.Severity, comp)
			}
			cmd := ""
			for _, s := range f.Remediation.Steps {
				if s.Command != nil {
					cmd += *s.Command + "|"
				}
			}
			if cmd != "cd '/home/u/proj-req'|'/home/u/proj-req/.venv/bin/python' -m pip install -r 'requirements.txt'|" {
				t.Errorf("requirements usa el intérprete del proyecto: %q", cmd)
			}
		}
	}
	if crypto != 2 || fixture != 1 || req != 1 {
		t.Fatalf("crypto=%d fixture=%d req=%d", crypto, fixture, req)
	}
}
