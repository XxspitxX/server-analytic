package fleet

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"server-analytic/internal/findings"
	"server-analytic/internal/report"
	rs "server-analytic/pkg/reportschema"
)

func mkReport(host, hostname, osName string, started time.Time, vulns map[string]string) *rs.Report {
	a := report.NewAggregator()
	_ = a
	var fs []rs.Finding
	for id, sev := range vulns {
		cmd := "x"
		f := findings.New(findings.Spec{RuleID: "SA-VULN-OS-001", HostID: host, Domain: rs.DomainOSPackages, Severity: sev, Title: "pkg " + id, Risk: "r",
			EvidenceKey: id, VulnIDs: []string{id}, KnownExploited: id == "CVE-KEV",
			Remediation: &rs.Remediation{Steps: []rs.RemediationStep{{Order: 1, Description: "d", Command: &cmd}}}, Verification: &rs.Verification{Description: "v"}})
		fs = append(fs, f)
	}
	report.SortFindings(fs)
	fin := started.Add(time.Minute).UTC().Format(time.RFC3339)
	return &rs.Report{
		SchemaVersion: "1.0.0", ScanID: fmt.Sprintf("%s-%d", host[:6], started.Unix()),
		Tool:      rs.Tool{Name: "server-analytic", Version: "1.0.0", Flavor: "main"},
		Host:      rs.Host{HostID: host, Hostname: hostname, OSFamily: "linux", OSName: osName, OSVersion: "1", Arch: "amd64", Environment: "vm"},
		StartedAt: started.UTC().Format(time.RFC3339), FinishedAt: &fin, Status: rs.ScanComplete, Privilege: rs.PrivilegeAdmin,
		SkippedForPrivilege: []rs.SkippedCheck{}, Options: rs.Options{DomainsEnabled: []string{}, LiveMinSeverity: "medium", CPUs: 1}, Domains: []rs.DomainResult{},
		Findings: fs, ComponentsWithVulns: []rs.Component{}, Summary: report.Summarize(fs), Warnings: []rs.Warning{},
	}
}

func save(t testing.TB, dir string, r *rs.Report) {
	b, err := report.MarshalReport(r)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, r.Host.Hostname+"-"+r.ScanID, "report.json")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFleet(t *testing.T) {
	dir := t.TempDir()
	h1, h2, h3 := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	t1 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.AddDate(0, 0, 14)
	r1 := filepath.Join(dir, "round1")
	r2 := filepath.Join(dir, "round2")
	save(t, r1, mkReport(h1, "web-01", "Ubuntu", t1, map[string]string{"CVE-KEV": "critical", "CVE-A": "high", "CVE-B": "medium"}))
	save(t, r1, mkReport(h2, "db-01", "Rocky Linux", t1, map[string]string{"CVE-A": "high"}))
	save(t, r1, mkReport(h3, "win-01", "Windows Server", t1, map[string]string{"CVE-A": "high", "CVE-C": "low"}))
	save(t, r2, mkReport(h1, "web-01", "Ubuntu", t2, map[string]string{"CVE-A": "high", "CVE-D": "medium"}))
	save(t, r2, mkReport(h2, "db-01", "Rocky Linux", t2, map[string]string{}))
	save(t, r2, mkReport(h3, "win-01", "Windows Server", t2, map[string]string{"CVE-A": "high", "CVE-C": "low"}))
	// Truncado e incompatible.
	_ = os.MkdirAll(filepath.Join(r2, "bad1"), 0o755)
	_ = os.WriteFile(filepath.Join(r2, "bad1", "report.json"), []byte(`{"schema_version":"1.0.0","scan_id":`), 0o644)
	_ = os.MkdirAll(filepath.Join(r2, "bad2"), 0o755)
	_ = os.WriteFile(filepath.Join(r2, "bad2", "report.json"), []byte(`{"schema_version":"2.0.0"}`), 0o644)

	items, rej := Load(dir, "subdir")
	v := Aggregate(items, rej)
	if v.Inputs.Processed != 6 || len(v.Inputs.Rejected) != 2 {
		t.Fatalf("processed=%d rejected=%+v", v.Inputs.Processed, v.Inputs.Rejected)
	}
	for _, r := range v.Inputs.Rejected {
		if r.Reason == "" {
			t.Fatal("rechazo sin motivo")
		}
	}
	if len(v.Hosts) != 3 || v.Hosts[0].Hostname != "web-01" {
		t.Fatalf("ranking: %+v", v.Hosts)
	}
	for i := 1; i < len(v.Hosts); i++ {
		if v.Hosts[i-1].RiskScore < v.Hosts[i].RiskScore {
			t.Fatal("ranking no ordenado")
		}
	}
	web := v.Hosts[0]
	if web.Rounds != 2 || web.Trend.New != 1 || web.Trend.Pending != 1 || web.Trend.Resolved != 2 {
		t.Fatalf("avance web-01: %+v", web.Trend)
	}
	if v.TopVulns[0].VulnID != "CVE-A" || v.TopVulns[0].HostsAffected != 2 {
		t.Fatalf("top vulns: %+v", v.TopVulns[0])
	}
	if len(v.Rounds) != 2 || v.Rounds[0].Label != "round1" || v.Rounds[0].Scans != 3 {
		t.Fatalf("rondas: %+v", v.Rounds)
	}
	if v.OSDistribution["Ubuntu 1"] != 1 {
		t.Fatalf("distribución: %+v", v.OSDistribution)
	}
	h, err := HTML(v)
	if err != nil || !strings.Contains(string(h), "web-01") {
		t.Fatal(err)
	}
	j, _ := JSON(v)
	var back map[string]any
	if json.Unmarshal(j, &back) != nil {
		t.Fatal("fleet.json")
	}
}

func TestFleet200Reports(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	dir := t.TempDir()
	base := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	vulns := map[string]string{}
	for i := 0; i < 400; i++ {
		vulns[fmt.Sprintf("CVE-2026-%05d", i)] = []string{"critical", "high", "medium", "low"}[i%4]
	}
	for i := 0; i < 200; i++ {
		h := fmt.Sprintf("%064x", i+1)
		save(t, dir, mkReport(h, fmt.Sprintf("srv-%03d", i), "Ubuntu", base, vulns))
	}
	start := time.Now()
	items, rej := Load(dir, "subdir")
	v := Aggregate(items, rej)
	el := time.Since(start)
	if v.Inputs.Processed != 200 || len(v.Hosts) != 200 {
		t.Fatalf("procesados %d", v.Inputs.Processed)
	}
	if el > 2*time.Minute {
		t.Fatalf("consolidación de 200 reportes tardó %v (> 2 min, SC-008)", el)
	}
	t.Logf("200 reportes consolidados en %v", el)
}

// TestFleetDBStaleness (spec 014, T014/FR-006/SC-004-005): la vista de flota expone la versión y
// antigüedad de la base de cada equipo y marca los desactualizados.
func TestFleetDBStaleness(t *testing.T) {
	dir := t.TempDir()
	h := strings.Repeat("a", 64)
	rr := mkReport(h, "srv-01", "Ubuntu", time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC), map[string]string{"CVE-A": "high"})
	rr.VulnDB = &rs.VulnDBInfo{Version: "20261101.1", GeneratedAt: "2026-11-01T00:00:00Z", AgeDays: 20, Stale: true}
	save(t, filepath.Join(dir, "round1"), rr)
	items, rej := Load(dir, "subdir")
	v := Aggregate(items, rej)
	if len(v.Hosts) != 1 {
		t.Fatalf("hosts=%d", len(v.Hosts))
	}
	hr := v.Hosts[0]
	if hr.DBVersion != "20261101.1" || hr.DBAgeDays != 20 || !hr.DBStale {
		t.Fatalf("FR-006: la fila de host debe traer versión/edad/stale de la base: %+v", hr)
	}
}

// TestFleetSkipsResolved (code-review #1): un hallazgo resuelto no cuenta como abierto en la flota.
func TestFleetSkipsResolved(t *testing.T) {
	dir := t.TempDir()
	h := strings.Repeat("b", 64)
	r := mkReport(h, "srv-x", "Ubuntu", time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC), map[string]string{"CVE-A": "high", "CVE-B": "critical"})
	// Marcar CVE-B como resuelto.
	for i := range r.Findings {
		if len(r.Findings[i].VulnIDs) > 0 && r.Findings[i].VulnIDs[0] == "CVE-B" {
			r.Findings[i].Status = rs.StatusResolved
		}
	}
	save(t, filepath.Join(dir, "round1"), r)
	v := Aggregate(Load(dir, "subdir"))
	if len(v.Hosts) != 1 {
		t.Fatalf("hosts=%d", len(v.Hosts))
	}
	if v.Hosts[0].OpenBySeverity.Critical != 0 {
		t.Errorf("un resuelto no debe contar como crítico abierto: %+v", v.Hosts[0].OpenBySeverity)
	}
	if v.Hosts[0].OpenBySeverity.High != 1 {
		t.Errorf("el abierto (high) sí debe contar: %+v", v.Hosts[0].OpenBySeverity)
	}
}
