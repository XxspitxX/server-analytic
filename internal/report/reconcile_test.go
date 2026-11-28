package report

import (
	"testing"
	"time"

	rs "server-analytic/pkg/reportschema"
)

func fnd(fp, domain, status string) rs.Finding {
	f := rs.Finding{Fingerprint: fp, Domain: domain, DetectedAt: "2026-11-20T10:00:00Z", Severity: rs.SeverityHigh}
	if status != "" {
		f.Status = status
	}
	return f
}

func rep(domains []string, fs ...rs.Finding) *rs.Report {
	return &rs.Report{Options: rs.Options{DomainsEnabled: domains}, Findings: fs}
}

func statusByFP(fs []rs.Finding) map[string]string {
	m := map[string]string{}
	for _, f := range fs {
		m[f.Fingerprint] = f.Status
	}
	return m
}

func findByFP(fs []rs.Finding, fp string) *rs.Finding {
	for i := range fs {
		if fs[i].Fingerprint == fp {
			return &fs[i]
		}
	}
	return nil
}

var allDomains = []string{rs.DomainOSPackages}

// TestReconcileStateMatrix cubre la matriz de transiciones (spec 009, US1 T008):
// absent->new, still_open, resolved (+resolved_at), regressed (resolved_at limpio), unverified.
func TestReconcileStateMatrix(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

	prev := rep(allDomains,
		fnd("a1", rs.DomainOSPackages, rs.StatusStillOpen), // seguirá detectado -> still_open
		fnd("b2", rs.DomainOSPackages, rs.StatusStillOpen), // dejará de detectarse -> resolved
		fnd("c3", rs.DomainOSPackages, rs.StatusResolved),  // reaparece -> regressed
	)
	// c3 tenía resolved_at en el anterior.
	ra := "2026-11-22T00:00:00Z"
	findByFP(prev.Findings, "c3").ResolvedAt = &ra

	curr := rep(allDomains,
		fnd("a1", rs.DomainOSPackages, ""), // detectado de nuevo
		fnd("c3", rs.DomainOSPackages, ""), // reaparece
		fnd("d4", rs.DomainOSPackages, ""), // nuevo
	)

	merged, pp := Reconcile(prev, curr, now)
	st := statusByFP(merged)

	if st["a1"] != rs.StatusStillOpen {
		t.Errorf("a1: esperaba still_open, got %q", st["a1"])
	}
	if st["d4"] != rs.StatusNew {
		t.Errorf("d4: esperaba new, got %q", st["d4"])
	}
	if st["c3"] != rs.StatusRegressed {
		t.Errorf("c3: esperaba regressed, got %q", st["c3"])
	}
	if f := findByFP(merged, "c3"); f.ResolvedAt != nil {
		t.Errorf("c3 regressed: resolved_at debería limpiarse, got %v", *f.ResolvedAt)
	}
	if st["b2"] != rs.StatusResolved {
		t.Errorf("b2: esperaba resolved, got %q", st["b2"])
	}
	if f := findByFP(merged, "b2"); f.ResolvedAt == nil || *f.ResolvedAt != now.Format(time.RFC3339) {
		t.Errorf("b2 resolved: resolved_at debería ser now, got %v", f.ResolvedAt)
	}

	// Punto de progreso: abiertos = a1(still_open)+c3(regressed)+d4(new) = 3; resueltos acum = 1 (b2);
	// nuevos = 1 (d4); regresados = 1 (c3).
	if pp.Open != 3 {
		t.Errorf("open: esperaba 3, got %d", pp.Open)
	}
	if pp.Resolved != 1 {
		t.Errorf("resolved: esperaba 1, got %d", pp.Resolved)
	}
	if pp.New != 1 {
		t.Errorf("new: esperaba 1, got %d", pp.New)
	}
	if pp.Regressed != 1 {
		t.Errorf("regressed: esperaba 1, got %d", pp.Regressed)
	}
}

// TestReconcileUnverified: un hallazgo abierto cuyo dominio no se re-escaneó queda unverified,
// nunca resuelto en silencio (FR-008).
func TestReconcileUnverified(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	prev := rep([]string{rs.DomainOSPackages, rs.DomainNetworkPorts},
		fnd("p1", rs.DomainNetworkPorts, rs.StatusStillOpen),
	)
	// Esta corrida solo escaneó os_packages: p1 no se puede re-verificar.
	curr := rep([]string{rs.DomainOSPackages})
	merged, pp := Reconcile(prev, curr, now)
	st := statusByFP(merged)
	if st["p1"] != rs.StatusUnverified {
		t.Fatalf("p1: esperaba unverified, got %q", st["p1"])
	}
	if pp.Resolved != 0 {
		t.Errorf("unverified no debe contar como resuelto, got resolved=%d", pp.Resolved)
	}
}

// TestReconcileFirstRun: sin proyecto anterior, todo es new (FR-007).
func TestReconcileFirstRun(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	curr := rep(allDomains, fnd("a1", rs.DomainOSPackages, ""), fnd("b2", rs.DomainOSPackages, ""))
	merged, pp := Reconcile(nil, curr, now)
	for _, f := range merged {
		if f.Status != rs.StatusNew {
			t.Errorf("%s: esperaba new, got %q", f.Fingerprint, f.Status)
		}
		if f.FirstSeen == "" {
			t.Errorf("%s: first_seen no debería estar vacío", f.Fingerprint)
		}
	}
	if pp.New != 2 || pp.Open != 2 || pp.Resolved != 0 {
		t.Errorf("primer run: esperaba new=2 open=2 resolved=0, got new=%d open=%d resolved=%d", pp.New, pp.Open, pp.Resolved)
	}
}

// TestReconcileFirstSeenNeverRegresses: first_seen se arrastra y no retrocede.
func TestReconcileFirstSeenCarried(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	prev := rep(allDomains, func() rs.Finding {
		f := fnd("a1", rs.DomainOSPackages, rs.StatusStillOpen)
		f.FirstSeen = "2026-11-01T00:00:00Z"
		return f
	}())
	curr := rep(allDomains, fnd("a1", rs.DomainOSPackages, ""))
	merged, _ := Reconcile(prev, curr, now)
	if f := findByFP(merged, "a1"); f.FirstSeen != "2026-11-01T00:00:00Z" {
		t.Fatalf("first_seen debería arrastrarse del anterior, got %q", f.FirstSeen)
	}
}

// runOnce simula una corrida de re-análisis: reconcilia los hallazgos detectados (detected)
// contra el proyecto anterior (prev) y devuelve el nuevo proyecto y el punto de progreso.
func runOnce(prev *rs.Report, detectedFPs []string, now time.Time) (*rs.Report, rs.ProgressPoint) {
	var fs []rs.Finding
	for _, fp := range detectedFPs {
		fs = append(fs, fnd(fp, rs.DomainOSPackages, ""))
	}
	curr := rep(allDomains, fs...)
	merged, pp := Reconcile(prev, curr, now)
	return &rs.Report{Options: rs.Options{DomainsEnabled: allDomains}, Findings: merged}, pp
}

// TestReconcileProgressNoDrift: a lo largo de ≥5 corridas arreglando un hallazgo entre cada una,
// el acumulado de resueltos sube y el de abiertos baja sin deriva (SC-004, T017).
func TestReconcileProgressNoDrift(t *testing.T) {
	base := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	// Empezamos con 5 hallazgos abiertos; arreglamos uno por corrida.
	detected := []string{"f1", "f2", "f3", "f4", "f5"}
	proj, pp := runOnce(nil, detected, base) // corrida 0: 5 nuevos
	if pp.Open != 5 || pp.New != 5 || pp.Resolved != 0 {
		t.Fatalf("corrida 0: open=%d new=%d resolved=%d", pp.Open, pp.New, pp.Resolved)
	}
	for i := 1; i <= 5; i++ {
		detected = detected[:len(detected)-1] // arreglamos el último (deja de detectarse)
		proj, pp = runOnce(proj, detected, base.Add(time.Duration(i)*time.Hour))
		wantOpen := 5 - i
		wantResolved := i
		if pp.Open != wantOpen {
			t.Errorf("corrida %d: open=%d, esperaba %d", i, pp.Open, wantOpen)
		}
		if pp.Resolved != wantResolved {
			t.Errorf("corrida %d: resolved acumulado=%d, esperaba %d", i, pp.Resolved, wantResolved)
		}
	}
}

// TestReconcileRegressionCounted: un hallazgo resuelto que reaparece cuenta como regressed, no new
// (SC-005, T018).
func TestReconcileRegressionCounted(t *testing.T) {
	base := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	proj, _ := runOnce(nil, []string{"x1"}, base)                    // x1 nuevo, abierto
	proj, _ = runOnce(proj, []string{}, base.Add(time.Hour))         // x1 resuelto
	proj, pp := runOnce(proj, []string{"x1"}, base.Add(2*time.Hour)) // x1 reaparece
	if pp.Regressed != 1 {
		t.Fatalf("esperaba regressed=1, got %d", pp.Regressed)
	}
	if pp.New != 0 {
		t.Errorf("una regresión no debe contar como nueva: new=%d", pp.New)
	}
	if findByFP(proj.Findings, "x1").Status != rs.StatusRegressed {
		t.Errorf("x1 debería quedar en estado regressed")
	}
}

// TestReconcileMarksPersist: una marca vigente mantiene al hallazgo excluido en varias corridas,
// nunca como abierto ni como resuelto-por-corrección (FR-003, SC-006, T019).
func TestReconcileMarksPersist(t *testing.T) {
	base := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	marked := fnd("m1", rs.DomainOSPackages, "")
	marked.Evidence = map[string]interface{}{"operator_mark": map[string]any{"kind": "accepted"}}
	open1 := fnd("o1", rs.DomainOSPackages, "")

	var proj *rs.Report
	for i := 0; i < 3; i++ {
		curr := rep(allDomains, marked, open1)
		merged, pp := Reconcile(proj, curr, base.Add(time.Duration(i)*time.Hour))
		proj = &rs.Report{Options: rs.Options{DomainsEnabled: allDomains}, Findings: merged}
		if pp.Open != 1 {
			t.Fatalf("corrida %d: el marcado no debe contar como abierto (open=%d, esperaba 1)", i, pp.Open)
		}
		if pp.Resolved != 0 {
			t.Fatalf("corrida %d: el marcado nunca es resuelto-por-corrección (resolved=%d)", i, pp.Resolved)
		}
	}
}

// TestReconcileMarkedExcluded: un hallazgo con marca vigente no cuenta como abierto (FR-003).
func TestReconcileMarkedExcluded(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	marked := fnd("m1", rs.DomainOSPackages, "")
	marked.Evidence = map[string]interface{}{"operator_mark": map[string]any{"kind": "accepted"}}
	curr := rep(allDomains, marked, fnd("o1", rs.DomainOSPackages, ""))
	_, pp := Reconcile(nil, curr, now)
	if pp.Open != 1 {
		t.Fatalf("marcado no debe contar como abierto: esperaba open=1, got %d", pp.Open)
	}
	if pp.New != 1 {
		t.Errorf("marcado no debe contar como nuevo: esperaba new=1, got %d", pp.New)
	}
}
