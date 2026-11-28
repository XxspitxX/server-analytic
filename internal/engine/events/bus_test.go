package events

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"server-analytic/internal/schemacheck"
	rs "server-analytic/pkg/reportschema"
)

func TestBusSeqAndFanout(t *testing.T) {
	b := NewBus()
	var mu sync.Mutex
	var syncSeen, asyncSeen []int64
	b.SubscribeSync(func(e Event) { syncSeen = append(syncSeen, e.Seq) })
	b.SubscribeAsync(func(e Event) { mu.Lock(); asyncSeen = append(asyncSeen, e.Seq); mu.Unlock() }, 16)
	b.RegisterDomains([]string{rs.DomainAccounts})
	for i := 0; i < 5; i++ {
		b.Publish(Event{Type: Warning, Code: "x", Message: "m"})
	}
	b.Close()
	if len(syncSeen) != 5 || len(asyncSeen) != 5 {
		t.Fatalf("sync=%d async=%d, want 5/5", len(syncSeen), len(asyncSeen))
	}
	for i, s := range syncSeen {
		if s != int64(i) {
			t.Fatalf("seq no consecutivo: %v", syncSeen)
		}
	}
}

func TestProgressTracksDomainsAndCounts(t *testing.T) {
	b := NewBus()
	var last Event
	b.SubscribeSync(func(e Event) {
		if e.Type == Progress {
			last = e
		}
	})
	b.RegisterDomains([]string{rs.DomainAccounts, rs.DomainNetworkPorts})
	b.Publish(Event{Type: DomainStarted, Domain: rs.DomainAccounts})
	f := rs.Finding{Severity: rs.SeverityHigh}
	b.Publish(Event{Type: FindingType, Finding: &f})
	b.Publish(Event{Type: DomainFinished, Domain: rs.DomainAccounts, Status: rs.DomainDone})
	b.Publish(Event{Type: Progress})
	if last.Domains[rs.DomainAccounts].Status != rs.DomainDone {
		t.Fatalf("estado esperado done: %+v", last.Domains)
	}
	if last.Domains[rs.DomainNetworkPorts].Status != rs.DomainPending {
		t.Fatalf("estado esperado pending: %+v", last.Domains)
	}
	if last.Counts.High != 1 {
		t.Fatalf("contador high esperado 1: %+v", last.Counts)
	}
}

func TestHeartbeat(t *testing.T) {
	b := NewBus()
	n := 0
	var mu sync.Mutex
	b.SubscribeSync(func(e Event) {
		if e.Type == Progress {
			mu.Lock()
			n++
			mu.Unlock()
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	b.Heartbeat(ctx, 10*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if n < 3 {
		t.Fatalf("se esperaban >=3 heartbeats, hubo %d", n)
	}
}

func TestHeartbeatImmediate(t *testing.T) {
	b := NewBus()
	got := make(chan struct{}, 1)
	b.SubscribeSync(func(e Event) {
		if e.Type == Progress {
			select {
			case got <- struct{}{}:
			default:
			}
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Heartbeat(ctx, time.Hour)
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("Heartbeat no publicó un progress inmediato")
	}
}

func TestEventsMatchSchema(t *testing.T) {
	b := NewBus()
	var lines [][]byte
	b.SubscribeSync(func(e Event) {
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, raw)
	})
	b.RegisterDomains([]string{rs.DomainNetworkPorts})
	b.Publish(Event{Type: ScanStarted, ScanID: "s", HostID: "h", ToolVersion: "1", DomainList: []string{rs.DomainNetworkPorts}, Privilege: rs.PrivilegeAdmin})
	b.Publish(Event{Type: DomainStarted, Domain: rs.DomainNetworkPorts})
	f := rs.Finding{
		Fingerprint: "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0", RuleID: "SA-NET-LOC-001",
		Domain: rs.DomainNetworkPorts, Title: "t", Severity: rs.SeverityInfo, Exposure: rs.ExposureLocalOnly,
		PriorityBand: "P4", Evidence: map[string]any{}, Risk: "r", References: []rs.Reference{},
		DetectedAt: time.Now().UTC().Format(time.RFC3339),
	}
	b.Publish(Event{Type: FindingType, Finding: &f, LiveVisible: false})
	b.Publish(Event{Type: Progress})
	b.Publish(Event{Type: Warning, Code: "w", Message: "m", Domain: rs.DomainNetworkPorts})
	b.Publish(Event{Type: DomainFinished, Domain: rs.DomainNetworkPorts, Status: rs.DomainDone, Count: 1})
	b.Publish(Event{Type: ScanFinished, Status: rs.ScanComplete, ExitCode: 0})
	for _, l := range lines {
		if err := schemacheck.ValidateEvent(l); err != nil {
			t.Fatalf("evento inválido %s: %v", l, err)
		}
	}
}
