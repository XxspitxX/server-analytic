package ospackages

import (
	"testing"

	"server-analytic/internal/detectors"
	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/platform"
	"server-analytic/internal/schemacheck"
	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"

	"encoding/json"
)

func db(t *testing.T) *vulndb.DB {
	return vulndbtest.Open(t, vulndbtest.Spec{
		Pkgs: []vulndbtest.Pkg{
			{Ecosystem: "Debian:12", Name: "openssl", Records: []vulndb.Record{{
				ID: "DSA-5532-1", Aliases: []string{"CVE-2023-5363"}, Summary: "openssl security update",
				CVSS:   &rs.CVSS{Version: "3.1", Score: 7.5},
				Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: "3.0.11-1~deb12u3"}}}},
			}}},
			{Ecosystem: "Alpine:v3.20", Name: "openssl", Records: []vulndb.Record{{ID: "CVE-2024-5535", Severity: "low",
				Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: "3.3.1-r1"}}}}}}},
		},
		KEV: []string{"CVE-2023-5363"},
	})
}

func TestDebianVulnerablePackage(t *testing.T) {
	sys := detectortest.FakeSystem{
		Procs: []detectors.Proc{{PID: 10, Exe: "/usr/bin/openssl"}},
		Socks: []detectors.Socket{{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 4433, State: "LISTEN", PID: 10}},
	}
	env := detectortest.Env(t, "../../../testdata/inventory/debian", platform.Host{}, db(t), sys)
	r := detectortest.Run(t, Detector{}, env)
	fs := r.ByRule(RuleID)
	if len(fs) != 1 {
		t.Fatalf("hallazgos=%d: %+v", len(fs), r.Findings)
	}
	f := fs[0]
	comp := f.Evidence["component"].(map[string]any)
	if comp["name"] != "openssl" || comp["version"] != "3.0.11-1~deb12u2" || f.Evidence["fixed_version"] != "3.0.11-1~deb12u3" || f.Evidence["vuln_id"] != "DSA-5532-1" {
		t.Fatalf("evidencia: %+v", f.Evidence)
	}
	if f.Severity != rs.SeverityHigh || !f.KnownExploited || f.CVSS == nil || f.Exposure != rs.ExposureNetwork || f.EvidenceKey != "openssl|DSA-5532-1" {
		t.Fatalf("hallazgo: %+v", f)
	}
	if f.Remediation == nil || f.Remediation.Generic || f.Verification == nil {
		t.Fatalf("remediación debian: %+v", f.Remediation)
	}
	if *f.Remediation.Steps[1].Command != "sudo apt-get install --only-upgrade openssl" {
		t.Fatalf("comando: %s", *f.Remediation.Steps[1].Command)
	}
	if f.PriorityBand != "P1" {
		t.Fatalf("alta+KEV+expuesto+activo debe ser P1: %d %s", f.PriorityScore, f.PriorityBand)
	}
	// El hallazgo debe validar contra el esquema dentro de un evento.
	b, _ := json.Marshal(map[string]any{"v": 1, "seq": 0, "ts": f.DetectedAt, "type": "finding", "finding": f})
	if err := schemacheck.ValidateEvent(b); err != nil {
		t.Fatalf("esquema: %v", err)
	}
}

func TestAlpine(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/inventory/alpine", platform.Host{}, db(t), nil)
	r := detectortest.Run(t, Detector{}, env)
	// libcrypto3 tiene origen openssl: debe coincidir por nombre fuente.
	if len(r.Findings) != 1 || r.Findings[0].Severity != rs.SeverityLow {
		t.Fatalf("%+v", r.Findings)
	}
	if *r.Findings[0].Remediation.Steps[0].Command != "sudo apk update && sudo apk upgrade libcrypto3" {
		t.Fatalf("comando alpine: %s", *r.Findings[0].Remediation.Steps[0].Command)
	}
}

func TestNoDB(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/inventory/debian", platform.Host{}, nil, nil)
	r := detectortest.Run(t, Detector{}, env)
	if len(r.Findings) != 0 || !r.HasLimit(rs.LimitedNoVulnDB) {
		t.Fatalf("sin base debe limitar no_vulndb: %+v", r)
	}
}

func TestGenericMode(t *testing.T) {
	h := platform.Host{OSFamily: "linux", Distro: platform.Distro{ID: "foolinux", Family: "generic"}}
	env := detectortest.Env(t, "../../../testdata/inventory/debian", h, db(t), nil)
	r := detectortest.Run(t, Detector{}, env)
	if !r.HasLimit(rs.LimitedGenericMode) {
		t.Fatal("modo genérico debe registrarse")
	}
}

func TestInactiveKernel(t *testing.T) {
	run := "7.0.0-43-generic"
	cases := map[string]bool{
		"linux-headers-7.0.0-38-generic": true, "linux-image-7.0.0-43-generic": false, "openssl": false, "linux-firmware": false,
	}
	for n, want := range cases {
		if got := InactiveKernel(n, "x", run); got != want {
			t.Errorf("%s: %v", n, got)
		}
	}
	if !InactiveKernel("kernel-core", "5.14.0-362.8.1.el9_3", "5.14.0-427.13.1.el9_4.x86_64") || InactiveKernel("kernel-core", "5.14.0-427.13.1.el9_4", "5.14.0-427.13.1.el9_4.x86_64") {
		t.Error("rpm kernel")
	}
}

// TestUnverifiableFinding (spec 012, US2 FR-008): un match no verificable se presenta como un
// hallazgo informativo con confianza unverifiable (no afirmado, baja prioridad), no en silencio.
func TestUnverifiableFinding(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/inventory/debian", platform.Host{}, db(t), nil)
	f := buildUnverifiable(env, rs.Component{Name: "foo", Version: "raro", Ecosystem: "Debian:12"},
		[]vulndb.Match{{Record: vulndb.Record{ID: "CVE-2099-1"}, Unverifiable: true}})
	if f.Confidence != rs.ConfidenceUnverifiable {
		t.Fatalf("confianza = %q, esperaba unverifiable", f.Confidence)
	}
	if f.Severity != rs.SeverityInfo {
		t.Errorf("severidad = %q, esperaba info (baja prioridad, no infla amenazas)", f.Severity)
	}
	if f.Evidence["unverifiable"] != true {
		t.Error("la evidencia debe marcar unverifiable")
	}
}
