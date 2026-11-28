package findings

import (
	"testing"

	rs "server-analytic/pkg/reportschema"
)

func vuln(pkg, id, sev string, kev bool) rs.Finding {
	return New(Spec{RuleID: "SA-VULN-OS-001", HostID: "h", Domain: rs.DomainOSPackages, Severity: sev, KnownExploited: kev, Title: pkg + " " + id, Risk: "r",
		EvidenceKey: pkg + "|" + id, Evidence: map[string]any{"component": map[string]any{"name": pkg, "version": "1", "ecosystem": "Debian:12", "location": "/var/lib/dpkg/status"}}})
}

func TestPlanGroupsAndOrders(t *testing.T) {
	fs := []rs.Finding{
		vuln("openssl", "CVE-1", rs.SeverityMedium, false),
		vuln("openssl", "CVE-2", rs.SeverityHigh, false),
		vuln("openssl", "CVE-3", rs.SeverityCritical, true),
		vuln("openssl", "CVE-4", rs.SeverityLow, false),
		vuln("openssl", "CVE-5", rs.SeverityMedium, false),
		New(Spec{RuleID: "SA-HARD-LNX-001", HostID: "h", Domain: rs.DomainHardening, Severity: rs.SeverityHigh, Title: "ssh", Risk: "r", EvidenceKey: "x"}),
		New(Spec{RuleID: "SA-ACCT-LNX-005", HostID: "h", Domain: rs.DomainAccounts, Severity: rs.SeverityLow, Title: "shell", Risk: "r", EvidenceKey: "y"}),
	}
	plan := BuildActionPlan(fs)
	if len(plan) != 3 {
		t.Fatalf("acciones=%d", len(plan))
	}
	if len(plan[0].Findings) != 5 || plan[0].Band != "P2" || plan[0].Severity != rs.SeverityCritical || len(plan[0].Fingerprints()) != 5 {
		t.Fatalf("grupo openssl: %+v", plan[0])
	}
	if plan[0].Findings[0].Severity != rs.SeverityCritical {
		t.Fatal("dentro del grupo, la más grave primero")
	}
	for i := 1; i < len(plan); i++ {
		if plan[i-1].Band > plan[i].Band || (plan[i-1].Band == plan[i].Band && plan[i-1].Score < plan[i].Score) {
			t.Fatalf("orden incorrecto: %v", plan)
		}
	}
}
