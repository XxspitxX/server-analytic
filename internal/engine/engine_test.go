package engine

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"server-analytic/internal/detectors"
	"server-analytic/internal/engine/events"
	"server-analytic/internal/findings"
	rs "server-analytic/pkg/reportschema"
)

type fake struct {
	domain     string
	applicable bool
	run        func(ctx context.Context, emit detectors.Emitter) error
}

func (f *fake) Domain() string { return f.domain }
func (f *fake) Applicable(*detectors.Env) (bool, string) {
	if f.applicable {
		return true, ""
	}
	return false, "no aplica"
}
func (f *fake) Run(ctx context.Context, _ *detectors.Env, emit detectors.Emitter) error {
	return f.run(ctx, emit)
}

func finding(sev string) rs.Finding {
	return findings.New(findings.Spec{RuleID: "SA-T-T-001", HostID: "h", Domain: rs.DomainAccounts, Severity: sev, Title: "t", Risk: "r", EvidenceKey: sev})
}

func opts() Options {
	return Options{SkipLowerPriority: true, DefaultTimeout: time.Second, Grace: 50 * time.Millisecond}
}

func TestStatuses(t *testing.T) {
	dets := []detectors.Detector{
		&fake{domain: rs.DomainAccounts, applicable: true, run: func(ctx context.Context, e detectors.Emitter) error {
			e.Finding(finding(rs.SeverityHigh))
			return nil
		}},
		&fake{domain: rs.DomainNetworkPorts, applicable: true, run: func(ctx context.Context, e detectors.Emitter) error {
			return errors.New("boom")
		}},
		&fake{domain: rs.DomainProcesses, applicable: true, run: func(ctx context.Context, e detectors.Emitter) error {
			panic("explota")
		}},
		&fake{domain: rs.DomainPersistence, applicable: false},
		&fake{domain: rs.DomainMalware, applicable: true, run: func(ctx context.Context, e detectors.Emitter) error { return nil }},
		&fake{domain: rs.DomainOSPackages, applicable: true, run: func(ctx context.Context, e detectors.Emitter) error {
			e.Limit(rs.LimitedNoVulnDB, "sin base")
			return nil
		}},
	}
	o := opts()
	o.Enabled = map[string]bool{rs.DomainAccounts: true, rs.DomainNetworkPorts: true, rs.DomainProcesses: true,
		rs.DomainPersistence: true, rs.DomainOSPackages: true}
	bus := events.NewBus()
	var warnings int
	bus.SubscribeSync(func(e events.Event) {
		if e.Type == events.Warning {
			warnings++
		}
	})
	res := Run(context.Background(), &detectors.Env{}, dets, bus, o)
	want := map[string]string{
		rs.DomainAccounts: rs.DomainDone, rs.DomainNetworkPorts: rs.DomainFailed, rs.DomainProcesses: rs.DomainFailed,
		rs.DomainPersistence: rs.DomainNotApplicable, rs.DomainMalware: rs.DomainSkipped, rs.DomainOSPackages: rs.DomainPartial,
	}
	for _, d := range res.Domains {
		if d.Status != want[d.Domain] {
			t.Errorf("%s: %s want %s", d.Domain, d.Status, want[d.Domain])
		}
		if d.Status != rs.DomainDone && (d.Reason == nil || *d.Reason == "") {
			t.Errorf("%s: reason obligatorio en %s", d.Domain, d.Status)
		}
	}
	if res.Domains[0].FindingsCount != 1 {
		t.Error("findings_count")
	}
	if res.Status != rs.ScanPartial {
		t.Errorf("status=%s", res.Status)
	}
	if warnings < 2 {
		t.Errorf("se esperaban warnings por fallos, hubo %d", warnings)
	}
}

func TestNotApplicableDoesNotMakePartial(t *testing.T) {
	dets := []detectors.Detector{
		&fake{domain: rs.DomainAccounts, applicable: true, run: func(context.Context, detectors.Emitter) error { return nil }},
		&fake{domain: rs.DomainPersistence, applicable: false},
	}
	res := Run(context.Background(), &detectors.Env{}, dets, events.NewBus(), opts())
	if res.Status != rs.ScanComplete {
		t.Fatalf("status=%s", res.Status)
	}
}

func TestTimeout(t *testing.T) {
	dets := []detectors.Detector{
		&fake{domain: rs.DomainMalware, applicable: true, run: func(ctx context.Context, e detectors.Emitter) error {
			<-ctx.Done()
			return ctx.Err()
		}},
		&fake{domain: rs.DomainFilesystem, applicable: true, run: func(ctx context.Context, e detectors.Emitter) error {
			time.Sleep(10 * time.Second) // ignora ctx: se abandona tras el grace
			return nil
		}},
	}
	o := opts()
	o.DefaultTimeout = 50 * time.Millisecond
	start := time.Now()
	res := Run(context.Background(), &detectors.Env{}, dets, events.NewBus(), o)
	if time.Since(start) > 2*time.Second {
		t.Fatal("el motor no respetó el timeout")
	}
	for _, d := range res.Domains {
		if d.Status != rs.DomainPartial || len(d.LimitedBy) == 0 || d.LimitedBy[0] != rs.LimitedTimeout {
			t.Errorf("%s: %+v", d.Domain, d)
		}
	}
}

func TestInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dets := []detectors.Detector{
		&fake{domain: rs.DomainAccounts, applicable: true, run: func(ctx context.Context, e detectors.Emitter) error {
			e.Finding(finding(rs.SeverityCritical))
			cancel()
			<-ctx.Done()
			return ctx.Err()
		}},
	}
	res := Run(ctx, &detectors.Env{}, dets, events.NewBus(), opts())
	if res.Status != rs.ScanInterrupted || res.Domains[0].Status != rs.DomainPartial {
		t.Fatalf("%+v", res)
	}
}

func TestConcurrencyLimit(t *testing.T) {
	var cur, max int32
	run := func(ctx context.Context, e detectors.Emitter) error {
		n := atomic.AddInt32(&cur, 1)
		for {
			m := atomic.LoadInt32(&max)
			if n <= m || atomic.CompareAndSwapInt32(&max, m, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		atomic.AddInt32(&cur, -1)
		return nil
	}
	var dets []detectors.Detector
	for _, d := range rs.AllDomains {
		dets = append(dets, &fake{domain: d, applicable: true, run: run})
	}
	Run(context.Background(), &detectors.Env{}, dets, events.NewBus(), opts())
	if max > 2 {
		t.Fatalf("concurrencia máxima %d > 2", max)
	}
}

func TestLiveVisible(t *testing.T) {
	dets := []detectors.Detector{&fake{domain: rs.DomainAccounts, applicable: true, run: func(ctx context.Context, e detectors.Emitter) error {
		e.Finding(finding(rs.SeverityLow))
		e.Finding(finding(rs.SeverityMedium))
		return nil
	}}}
	bus := events.NewBus()
	var vis []bool
	bus.SubscribeSync(func(e events.Event) {
		if e.Type == events.FindingType {
			vis = append(vis, e.LiveVisible)
		}
	})
	Run(context.Background(), &detectors.Env{}, dets, bus, opts())
	if len(vis) != 2 || vis[0] || !vis[1] {
		t.Fatalf("live_visible: %v", vis)
	}
}
