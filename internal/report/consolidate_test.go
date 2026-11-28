package report

import (
	"testing"

	rs "server-analytic/pkg/reportschema"
)

func vulnFinding(fp, name, ver, loc string) rs.Finding {
	return rs.Finding{
		Fingerprint: fp, Domain: rs.DomainAppDependencies, VulnIDs: []string{"CVE-1"},
		Evidence: map[string]any{"component": map[string]any{"name": name, "version": ver, "location": loc}},
	}
}

// TestConsolidate (spec 013, T015/SC-007): N ubicaciones de la misma vuln+paquete+versión → 1
// hallazgo con las ubicaciones como evidencia; contado una vez.
func TestConsolidate(t *testing.T) {
	fs := []rs.Finding{
		vulnFinding("a", "stdlib", "1.23.12", "/bin/x1"),
		vulnFinding("b", "stdlib", "1.23.12", "/bin/x2"),
		vulnFinding("c", "stdlib", "1.23.12", "/bin/x3"),
		vulnFinding("d", "otra", "1.0", "/bin/y"), // grupo de 1 → intacto
		{Fingerprint: "m", Domain: rs.DomainMalware}, // no consolidable
	}
	out := Consolidate(fs)
	if len(out) != 3 { // stdlib(1) + otra(1) + malware(1)
		t.Fatalf("esperaba 3 hallazgos consolidados, hay %d", len(out))
	}
	var std *rs.Finding
	for i := range out {
		c, _ := out[i].Evidence["component"].(map[string]any)
		if c != nil && c["name"] == "stdlib" {
			std = &out[i]
		}
	}
	if std == nil || std.AffectedCount != 3 || len(std.AffectedLocations) != 3 {
		t.Fatalf("stdlib debería consolidar 3 ubicaciones: %+v", std)
	}
	if std.AffectedLocations[0] != "/bin/x1" { // orden determinista
		t.Errorf("ubicaciones deben ir ordenadas: %v", std.AffectedLocations)
	}
}

// TestConsolidateEmptyLocations (code-review #5): agrupa hallazgos sin ubicación sin perder el conteo.
func TestConsolidateEmptyLocations(t *testing.T) {
	fs := []rs.Finding{vulnFinding("a", "pkg", "1.0", ""), vulnFinding("b", "pkg", "1.0", "")}
	out := Consolidate(fs)
	if len(out) != 1 {
		t.Fatalf("esperaba 1 consolidado, hay %d", len(out))
	}
	if out[0].AffectedCount != 2 {
		t.Errorf("el conteo no debe perderse aunque la ubicación sea vacía: count=%d", out[0].AffectedCount)
	}
}
