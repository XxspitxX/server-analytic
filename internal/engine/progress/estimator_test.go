package progress

import (
	"testing"
	"time"

	"server-analytic/internal/engine/events"
	rs "server-analytic/pkg/reportschema"
)

func ip(n int) *int { return &n }

func ev(elapsed time.Duration, d map[string]events.DomainProgress) *events.Event {
	return &events.Event{Type: events.Progress, ElapsedMS: elapsed.Milliseconds(), Domains: d}
}

func TestDefaultWeightsWithoutHistory(t *testing.T) {
	e := New([]string{rs.DomainMalware, rs.DomainAccounts}, nil)
	// accounts terminado (peso 4) y malware sin empezar (peso 40): 4/44 ≈ 9 %.
	x := ev(time.Second, map[string]events.DomainProgress{
		rs.DomainAccounts: {Status: rs.DomainDone},
		rs.DomainMalware:  {Status: rs.DomainPending},
	})
	e.Decorate(x)
	if x.Percent != 9 {
		t.Fatalf("percent = %d, want 9", x.Percent)
	}
}

func prevReport(durs map[string]time.Duration, items map[string]int) *rs.Report {
	base := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	r := &rs.Report{}
	for d, dur := range durs {
		s := base.Format(time.RFC3339Nano)
		f := base.Add(dur).Format(time.RFC3339Nano)
		r.Domains = append(r.Domains, rs.DomainResult{Domain: d, StartedAt: &s, FinishedAt: &f, ItemsInspected: items[d]})
	}
	return r
}

func TestWeightsFromHistory(t *testing.T) {
	prev := prevReport(map[string]time.Duration{rs.DomainMalware: 90 * time.Second, rs.DomainAccounts: 10 * time.Second}, nil)
	e := New([]string{rs.DomainMalware, rs.DomainAccounts}, prev)
	x := ev(10*time.Second, map[string]events.DomainProgress{
		rs.DomainAccounts: {Status: rs.DomainDone},
		rs.DomainMalware:  {Status: rs.DomainPending},
	})
	e.Decorate(x)
	if x.Percent != 10 {
		t.Fatalf("percent = %d, want 10 (10s de 100s)", x.Percent)
	}
}

func TestUnknownTotalUsesPreviousItems(t *testing.T) {
	prev := prevReport(map[string]time.Duration{rs.DomainMalware: 60 * time.Second}, map[string]int{rs.DomainMalware: 1000})
	e := New([]string{rs.DomainMalware}, prev)
	x := ev(5*time.Second, map[string]events.DomainProgress{rs.DomainMalware: {Status: rs.DomainRunning, ItemsDone: 500}})
	e.Decorate(x)
	if x.Percent != 50 {
		t.Fatalf("percent = %d, want 50 (500 de ~1000)", x.Percent)
	}
	// Sin historial, un dominio sin total cuenta como 0,5 mientras corre.
	e2 := New([]string{rs.DomainMalware}, nil)
	y := ev(5*time.Second, map[string]events.DomainProgress{rs.DomainMalware: {Status: rs.DomainRunning, ItemsDone: 123}})
	e2.Decorate(y)
	if y.Percent != 50 {
		t.Fatalf("percent = %d, want 50", y.Percent)
	}
}

func TestMonotonicAndCappedUntilFinish(t *testing.T) {
	e := New([]string{rs.DomainOSPackages}, nil)
	a := ev(time.Second, map[string]events.DomainProgress{rs.DomainOSPackages: {Status: rs.DomainRunning, ItemsDone: 80, ItemsTotal: ip(100)}})
	e.Decorate(a)
	b := ev(2*time.Second, map[string]events.DomainProgress{rs.DomainOSPackages: {Status: rs.DomainRunning, ItemsDone: 10, ItemsTotal: ip(1000)}})
	e.Decorate(b)
	if b.Percent < a.Percent {
		t.Fatalf("el porcentaje bajó: %d → %d", a.Percent, b.Percent)
	}
	c := ev(3*time.Second, map[string]events.DomainProgress{rs.DomainOSPackages: {Status: rs.DomainDone}})
	e.Decorate(c)
	if c.Percent != 99 {
		t.Fatalf("sin Finish debe quedar en 99, got %d", c.Percent)
	}
	e.Finish()
	d := ev(3*time.Second, map[string]events.DomainProgress{rs.DomainOSPackages: {Status: rs.DomainDone}})
	e.Decorate(d)
	if d.Percent != 100 || d.EtaMS == nil || *d.EtaMS != 0 {
		t.Fatalf("tras Finish: percent=%d eta=%v, want 100 y 0", d.Percent, d.EtaMS)
	}
}

func TestETAThresholdsAndSmoothing(t *testing.T) {
	e := New([]string{rs.DomainOSPackages}, nil)
	// 20 %: todavía no hay ETA.
	a := ev(10*time.Second, map[string]events.DomainProgress{rs.DomainOSPackages: {Status: rs.DomainRunning, ItemsDone: 20, ItemsTotal: ip(100)}})
	e.Decorate(a)
	if a.EtaMS != nil {
		t.Fatal("no debe haber ETA antes del 25 %")
	}
	// 50 % pero a los 2 s: todavía no (mínimo 3 s).
	e2 := New([]string{rs.DomainOSPackages}, nil)
	b := ev(2*time.Second, map[string]events.DomainProgress{rs.DomainOSPackages: {Status: rs.DomainRunning, ItemsDone: 50, ItemsTotal: ip(100)}})
	e2.Decorate(b)
	if b.EtaMS != nil {
		t.Fatal("no debe haber ETA antes de 3 s")
	}
	// 50 % a los 20 s → ETA bruta 20 s (primera muestra, sin suavizar).
	c := ev(20*time.Second, map[string]events.DomainProgress{rs.DomainOSPackages: {Status: rs.DomainRunning, ItemsDone: 50, ItemsTotal: ip(100)}})
	e.Decorate(c)
	if c.EtaMS == nil || *c.EtaMS != 20000 {
		t.Fatalf("eta = %v, want 20000", c.EtaMS)
	}
	// 80 % a los 40 s → bruta 10 s; EMA α=0,3: 0,3·10 + 0,7·20 = 17 s.
	d := ev(40*time.Second, map[string]events.DomainProgress{rs.DomainOSPackages: {Status: rs.DomainRunning, ItemsDone: 80, ItemsTotal: ip(100)}})
	e.Decorate(d)
	if d.EtaMS == nil || *d.EtaMS != 17000 {
		t.Fatalf("eta = %v, want 17000", d.EtaMS)
	}
}

func TestCurrentDomainIsRunningWithMostPendingWork(t *testing.T) {
	e := New([]string{rs.DomainMalware, rs.DomainAccounts, rs.DomainOSPackages}, nil)
	x := ev(time.Second, map[string]events.DomainProgress{
		rs.DomainAccounts:   {Status: rs.DomainRunning, ItemsDone: 1, ItemsTotal: ip(10)},
		rs.DomainMalware:    {Status: rs.DomainRunning, ItemsDone: 10},
		rs.DomainOSPackages: {Status: rs.DomainPending},
	})
	e.Decorate(x)
	if x.CurrentDomain != rs.DomainMalware {
		t.Fatalf("current = %q, want malware", x.CurrentDomain)
	}
}

func TestSkippedDomainsDoNotCount(t *testing.T) {
	e := New([]string{rs.DomainMalware, rs.DomainAccounts}, nil)
	x := ev(time.Second, map[string]events.DomainProgress{
		rs.DomainAccounts: {Status: rs.DomainRunning, ItemsDone: 5, ItemsTotal: ip(10)},
		rs.DomainMalware:  {Status: rs.DomainNotApplicable},
	})
	e.Decorate(x)
	if x.Percent != 50 {
		t.Fatalf("percent = %d, want 50 (malware no aplica)", x.Percent)
	}
}
