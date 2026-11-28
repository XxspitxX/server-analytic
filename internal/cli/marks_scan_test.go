package cli

import (
	"strings"
	"testing"

	"server-analytic/internal/marks"
	"server-analytic/internal/outfs"
	rs "server-analytic/pkg/reportschema"
)

// Spec 008 (FR-019, SC-012): el análisis aplica las marcas del equipo y recalcula el resumen.
func TestApplyOperatorMarks(t *testing.T) {
	data := t.TempDir()
	w, _ := outfs.New(data)
	host := strings.Repeat("a", 64)
	fp := strings.Repeat("1", 64)
	sha := strings.Repeat("c", 64)
	st := marks.Store{Path: marks.Path(data), W: w}
	if _, err := st.Set(marks.Mark{HostID: host, Fingerprint: fp, SHA256: sha, Kind: rs.MarkFalsePositive, Reason: "binario propio", By: "ana"}); err != nil {
		t.Fatal(err)
	}
	mk := func(s string) *rs.Report {
		return &rs.Report{Findings: []rs.Finding{{Fingerprint: fp, Domain: rs.DomainMalware, Severity: rs.SeverityHigh, Title: "Malware",
			Evidence: map[string]any{"path": "/tmp/x", "sha256": s}}}}
	}
	r := mk(sha)
	applyOperatorMarks(r, data, host)
	if r.Findings[0].Severity != rs.SeverityInfo || r.Summary.BySeverity.Info != 1 || r.Summary.BySeverity.High != 0 || r.Summary.ExitCode != rs.ExitCodeFor(rs.SeverityInfo) {
		t.Fatalf("marca aplicada y resumen recalculado: %+v", r.Summary)
	}
	r = mk(strings.Repeat("d", 64))
	applyOperatorMarks(r, data, host)
	if r.Findings[0].Severity != rs.SeverityHigh || len(r.Warnings) != 1 {
		t.Fatalf("archivo cambiado: la marca caduca con un aviso: %+v", r)
	}
	r = mk(sha)
	applyOperatorMarks(r, data, strings.Repeat("b", 64))
	if r.Findings[0].Severity != rs.SeverityHigh {
		t.Fatal("las marcas de otro equipo no se aplican")
	}
}
