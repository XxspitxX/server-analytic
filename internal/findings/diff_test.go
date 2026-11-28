package findings

import (
	"testing"

	rs "server-analytic/pkg/reportschema"
)

func TestDiff(t *testing.T) {
	a, b, c := vuln("openssl", "CVE-1", "high", false), vuln("sudo", "CVE-2", "high", false), vuln("curl", "CVE-3", "low", false)
	prev := &rs.Report{ScanID: "p", Findings: []rs.Finding{a, b}}
	// openssl actualizado pero aún vulnerable: misma huella (no incluye la versión).
	a2 := vuln("openssl", "CVE-1", "high", false)
	a2.Evidence["component"].(map[string]any)["version"] = "2"
	curr := &rs.Report{ScanID: "c", Findings: []rs.Finding{a2, c}}
	d := Diff(prev, curr)
	if d.New != 1 || d.Pending != 1 || d.Resolved != 1 || d.PreviousScanID != "p" || d.ResolvedFingerprints[0] != b.Fingerprint {
		t.Fatalf("%+v", d)
	}
	if *curr.Findings[0].DiffStatus != DiffPending || *curr.Findings[1].DiffStatus != DiffNew {
		t.Fatal("diff_status")
	}
}

func TestDiffOnlyCommonDomains(t *testing.T) {
	a := vuln("openssl", "CVE-1", "high", false)
	h := New(Spec{RuleID: "SA-HARD-LNX-001", HostID: "h", Domain: rs.DomainHardening, Severity: "high", Title: "t", Risk: "r", EvidenceKey: "x"})
	prev := &rs.Report{ScanID: "p", Findings: []rs.Finding{a}, Options: rs.Options{DomainsEnabled: []string{rs.DomainOSPackages}}}
	curr := &rs.Report{ScanID: "c", Findings: []rs.Finding{h}, Options: rs.Options{DomainsEnabled: []string{rs.DomainHardening}}}
	d := Diff(prev, curr)
	if d.Resolved != 0 || d.New != 0 || d.Pending != 0 {
		t.Fatalf("dominios distintos no deben compararse: %+v", d)
	}
	if curr.Findings[0].DiffStatus != nil {
		t.Fatal("sin estado de diff para dominios no comparables")
	}
}
