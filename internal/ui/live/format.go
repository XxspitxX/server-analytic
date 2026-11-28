// Package live muestra el análisis en tiempo real: TUI interactiva (Bubble Tea), texto
// simple línea a línea (sin TTY) o NDJSON por stdout (FR-018a, FR-018b, FR-018d).
package live

import (
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"server-analytic/internal/engine/events"
	"server-analytic/internal/i18n"
	rs "server-analytic/pkg/reportschema"
)

// FindingLine formatea una incidencia: "[ALTA]    puertos      título".
func FindingLine(f *rs.Finding) string {
	sev := "[" + i18n.SeverityLabel(f.Severity) + "]"
	return pad(sev, 10) + pad(i18n.DomainLabel(f.Domain), 13) + f.Title
}

func pad(s string, n int) string {
	if c := utf8.RuneCountInString(s); c < n {
		return s + strings.Repeat(" ", n-c)
	}
	return s + " "
}

// Clock formatea una duración como hh:mm:ss.
func Clock(d time.Duration) string {
	d = d.Round(time.Second)
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	return fmt.Sprintf("%02d:%02d:%02d", h, m, d/time.Second)
}

// doneCount cuenta dominios terminados (cualquier estado final) y totales.
func doneCount(domains map[string]events.DomainProgress) (done, total int) {
	for _, d := range domains {
		total++
		switch d.Status {
		case rs.DomainDone, rs.DomainPartial, rs.DomainFailed, rs.DomainSkipped, rs.DomainNotApplicable:
			done++
		}
	}
	return
}

// ProgressLine formatea la línea de progreso del modo texto.
func ProgressLine(e events.Event) string {
	done, total := doneCount(e.Domains)
	s := i18n.T("live.progress", e.Percent, done, total, e.Counts.Total(), Clock(time.Duration(e.ElapsedMS)*time.Millisecond))
	if e.EtaMS != nil && e.Percent < 100 {
		s += i18n.T("live.progress_eta", ShortDuration(time.Duration(*e.EtaMS)*time.Millisecond))
	}
	return s
}

// ShortDuration formatea una duración corta para estimaciones: 45s, 1m20s, 1h05m.
func ShortDuration(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm%02ds", int(d/time.Minute), int(d%time.Minute/time.Second))
	default:
		return fmt.Sprintf("%dh%02dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
	}
}

// PrintSummary imprime el resumen final.
func PrintSummary(w io.Writer, r *rs.Report, reportDir string) {
	c := r.Summary.BySeverity
	fmt.Fprintln(w)
	fmt.Fprintln(w, "== "+i18n.T("live.summary_title")+" ==")
	fmt.Fprintln(w, i18n.T("live.summary_counts", c.Critical, c.High, c.Medium, c.Low, c.Info))
	fmt.Fprintln(w, i18n.T("live.summary_status", i18n.T("live.status."+r.Status), Clock(time.Duration(r.DurationMS)*time.Millisecond), r.Summary.ExitCode))
	if r.VulnDB != nil {
		fmt.Fprintln(w, i18n.T("live.vulndb_line", r.VulnDB.Version, r.VulnDB.AgeDays))
		if r.VulnDB.Stale {
			fmt.Fprintln(w, "  ⚠ "+i18n.T("warn.vulndb_stale", r.VulnDB.AgeDays))
		}
	} else {
		fmt.Fprintln(w, i18n.T("live.no_vulndb_line"))
	}
	if r.Diff != nil {
		fmt.Fprintln(w, i18n.T("live.summary_diff", r.Diff.Resolved, r.Diff.Pending, r.Diff.New))
	}
	for _, d := range r.Domains {
		if d.Status == rs.DomainPartial || d.Status == rs.DomainFailed {
			reason := ""
			if d.Reason != nil {
				reason = *d.Reason
			}
			fmt.Fprintf(w, "  · %s: %s (%s)\n", i18n.DomainLabel(d.Domain), i18n.T("status."+d.Status), reason)
		}
	}
	if len(r.SkippedForPrivilege) > 0 {
		fmt.Fprintf(w, "  · %d verificaciones omitidas por falta de privilegios (ejecute como administrador para cobertura completa)\n", len(r.SkippedForPrivilege))
	}
	if reportDir != "" {
		fmt.Fprintln(w, i18n.T("live.summary_reports", reportDir))
	}
}
