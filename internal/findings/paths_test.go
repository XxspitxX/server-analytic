package findings

import (
	"testing"

	rs "server-analytic/pkg/reportschema"
)

func svc(fp string, reachable, vuln bool) rs.Finding {
	return rs.Finding{Fingerprint: fp, Domain: rs.DomainNetworkPorts, Severity: rs.SeverityHigh,
		Evidence: map[string]any{"externally_reachable": reachable, "vulnerable_version": vuln}}
}
func cred(fp, issue string) rs.Finding {
	return rs.Finding{Fingerprint: fp, Domain: rs.DomainAccounts, Severity: rs.SeverityCritical,
		Evidence: map[string]any{"issue": issue}}
}

func pathIDs(ps []rs.AttackPath) map[string]rs.AttackPath {
	m := map[string]rs.AttackPath{}
	for _, p := range ps {
		m[p.ID] = p
	}
	return m
}

// TestCorrelateAllConditions (spec 011, US3 T019): un camino se emite SOLO cuando TODAS sus
// condiciones están presentes (FR-008); faltando una, no se emite; determinista (FR-015).
func TestCorrelateAllConditions(t *testing.T) {
	// SA-PATH-001: servicio expuesto + vulnerable (un solo hallazgo cumple ambas).
	ps := pathIDs(Correlate([]rs.Finding{svc("a1", true, true)}))
	if p, ok := ps["SA-PATH-001"]; !ok {
		t.Fatal("SA-PATH-001 debería emitirse con servicio expuesto y vulnerable")
	} else if !p.ConditionsMet || len(p.FindingFingerprints) != 1 || p.FindingFingerprints[0] != "a1" {
		t.Errorf("SA-PATH-001 mal formado: %+v", p)
	}

	// Falta una condición (expuesto pero NO vulnerable) → no se emite.
	if _, ok := pathIDs(Correlate([]rs.Finding{svc("a1", true, false)}))["SA-PATH-001"]; ok {
		t.Error("sin versión vulnerable no debe emitirse SA-PATH-001 (cero especulación)")
	}

	// SA-PATH-002: servicio expuesto + credencial débil (dos hallazgos distintos).
	ps = pathIDs(Correlate([]rs.Finding{svc("s1", true, false), cred("c1", "default_password")}))
	if p, ok := ps["SA-PATH-002"]; !ok {
		t.Fatal("SA-PATH-002 debería emitirse")
	} else if len(p.FindingFingerprints) != 2 {
		t.Errorf("SA-PATH-002 debería referenciar ambos hallazgos: %+v", p)
	} else if p.Severity != rs.SeverityCritical {
		t.Errorf("severidad del camino = %s, esperaba critical (máx de miembros)", p.Severity)
	}

	// Solo el servicio, sin credencial → SA-PATH-002 no se emite.
	if _, ok := pathIDs(Correlate([]rs.Finding{svc("s1", true, false)}))["SA-PATH-002"]; ok {
		t.Error("sin credencial débil no debe emitirse SA-PATH-002")
	}

	// Determinismo: dos corridas con las mismas entradas dan los mismos caminos (mismo orden).
	in := []rs.Finding{svc("s1", true, true), cred("c1", "empty_password")}
	a, b := Correlate(in), Correlate(in)
	if len(a) != len(b) {
		t.Fatalf("la correlación debe ser determinista: %d vs %d caminos", len(a), len(b))
	}
	for i := range a {
		if a[i].ID != b[i].ID {
			t.Errorf("camino %d difiere entre corridas: %s vs %s", i, a[i].ID, b[i].ID)
		}
	}
}
