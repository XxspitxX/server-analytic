package report

import (
	"testing"

	"server-analytic/internal/engine/events"
	"server-analytic/internal/findings"
	rs "server-analytic/pkg/reportschema"
)

func mk(sev, key string) rs.Finding {
	return findings.New(findings.Spec{RuleID: "SA-T-T-001", HostID: "h", Domain: rs.DomainAccounts, Severity: sev, Title: "t", Risk: "r", EvidenceKey: key})
}

func TestExitCodes(t *testing.T) {
	cases := map[string]int{"": 0, rs.SeverityInfo: 0, rs.SeverityLow: 1, rs.SeverityMedium: 2, rs.SeverityHigh: 3, rs.SeverityCritical: 4}
	for sev, want := range cases {
		var fs []rs.Finding
		if sev != "" {
			fs = []rs.Finding{mk(rs.SeverityInfo, "a"), mk(sev, "b")}
		}
		if got := Summarize(fs).ExitCode; got != want {
			t.Errorf("%q: exit=%d want %d", sev, got, want)
		}
	}
}

func TestAggregateMergesDuplicates(t *testing.T) {
	a := NewAggregator()
	f1, f2 := mk(rs.SeverityLow, "k"), mk(rs.SeverityHigh, "k")
	a.Handle(events.Event{Type: events.FindingType, Finding: &f1})
	a.Handle(events.Event{Type: events.FindingType, Finding: &f2})
	a.Handle(events.Event{Type: events.Warning, Code: "w", Message: "m"})
	r := a.Build(Meta{Domains: []rs.DomainResult{{Domain: rs.DomainAccounts, Status: rs.DomainDone}}})
	if len(r.Findings) != 1 || r.Findings[0].Severity != rs.SeverityHigh {
		t.Fatalf("fusión: %+v", r.Findings)
	}
	if r.Summary.BySeverity.High != 1 || r.Domains[0].FindingsCount != 1 || len(r.Warnings) != 1 {
		t.Fatalf("resumen: %+v", r.Summary)
	}
}
