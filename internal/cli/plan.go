package cli

import (
	"server-analytic/internal/findings"
	"server-analytic/internal/outfs"
	"server-analytic/internal/report"
	rs "server-analytic/pkg/reportschema"
)

// planner adapta el plan de acción de findings a la vista del reporte.
func planner(fs []rs.Finding) []report.ActionGroup {
	var out []report.ActionGroup
	for _, a := range findings.BuildActionPlan(fs) {
		out = append(out, report.ActionGroup{Band: a.Band, Title: a.Title, Severity: a.Severity, Score: a.Score, Findings: a.Findings})
	}
	return out
}

// applyDiff compara con el análisis anterior del mismo host y guarda el actual en el historial.
func applyDiff(w *outfs.Writer, g *Global, r *rs.Report, noDiff bool) {
	dataDir := g.ResolvedDataDir()
	if !noDiff {
		if prev := report.Previous(dataDir, r.Host.HostID); prev != nil {
			d := findings.Diff(prev, r)
			r.Diff = &d
		}
	}
	if r.Status != rs.ScanInterrupted {
		_ = report.SaveHistory(w, dataDir, r)
	}
}
