package report

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"server-analytic/internal/findings"
	"server-analytic/internal/outfs"
	"server-analytic/internal/schemacheck"
	rs "server-analytic/pkg/reportschema"
)

const secretVal = "AKIAIOSFODNN7EXAMPLQ"

func scenario() *rs.Report {
	a := NewAggregator()
	cmd := "sudo apt-get install --only-upgrade openssl"
	for i, d := range rs.AllDomains {
		f := findings.New(findings.Spec{RuleID: "SA-TEST-X-001", HostID: "h", Domain: d, Severity: []string{"critical", "high", "medium", "low", "info"}[i%5],
			Title: "Hallazgo de " + d + " <script>", Risk: "riesgo", EvidenceKey: d,
			Evidence:     map[string]any{"path": "/srv/app/.env", "secret": map[string]any{"type": "aws_access_key", "prefix": "AKIA", "length": 20}},
			Remediation:  &rs.Remediation{Steps: []rs.RemediationStep{{Order: 1, Description: "paso", Command: &cmd}}},
			Verification: &rs.Verification{Description: "verificar"}})
		ff := f
		a.Handle(eventFinding(&ff))
	}
	now := time.Now()
	fin := now.Add(time.Minute)
	var doms []rs.DomainResult
	for _, d := range rs.AllDomains {
		doms = append(doms, rs.DomainResult{Domain: d, Status: rs.DomainDone})
	}
	fam := "debian"
	return a.Build(Meta{
		ScanID: "s1", Tool: rs.Tool{Name: "server-analytic", Version: "1.0.0", Flavor: "main"},
		Host:      rs.Host{HostID: strings.Repeat("a", 64), Hostname: "srv", OSFamily: "linux", OSName: "Debian", OSVersion: "12", Arch: "amd64", Environment: "vm", DistroFamily: &fam},
		StartedAt: now, FinishedAt: &fin, Status: rs.ScanComplete, Privilege: rs.PrivilegeAdmin,
		Options: rs.Options{DomainsEnabled: rs.AllDomains, LiveMinSeverity: "medium", CPUs: 1}, Domains: doms,
	})
}

func TestReportFormats(t *testing.T) {
	r := scenario()
	b, err := MarshalReport(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemacheck.ValidateReport(b); err != nil {
		t.Fatalf("report.json inválido: %v", err)
	}
	if r.Summary.ExitCode != 4 {
		t.Fatalf("exit code %d", r.Summary.ExitCode)
	}
	v := BuildView(r, nil)
	h, err := HTML(v)
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`(?i)(src|href)\s*=\s*["']https?://`).Match(h) {
		t.Fatal("el HTML no debe cargar recursos externos")
	}
	if strings.Contains(string(h), "<script>Hallazgo") || strings.Contains(string(h), "Hallazgo de os_packages <script>") {
		t.Fatal("el título debe escaparse en HTML")
	}
	md, err := Markdown(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range [][]byte{b, h, md} {
		if strings.Contains(string(out), secretVal) {
			t.Fatal("secreto filtrado")
		}
	}
	if !strings.Contains(string(md), "## Plan de acción") || !strings.Contains(string(h), "Plan de acción") {
		t.Fatal("falta el plan de acción")
	}
	// Permisos 0600.
	dir := t.TempDir()
	w, _ := outfs.New(dir)
	p := filepath.Join(dir, "report.json")
	if err := WriteJSON(w, p, r); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("modo %v", st.Mode().Perm())
		}
	}
	back, err := ReadReport(b)
	if err != nil || len(back.Findings) != len(r.Findings) {
		t.Fatal("ida y vuelta")
	}
}
