package cli

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"server-analytic/internal/findings"
	"server-analytic/internal/i18n"
	"server-analytic/internal/report"
	rs "server-analytic/pkg/reportschema"
)

func newDiffCmd(g *Global) *cobra.Command {
	var format string
	c := &cobra.Command{
		Use:     "diff [<report-anterior.json> <report-nuevo.json>]",
		Short:   i18n.T("cli.diff.short"),
		Example: "  server-analytic diff\n  server-analytic diff viejo/report.json nuevo/report.json --format json",
		Args:    cobra.RangeArgs(0, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			var prev, curr *rs.Report
			switch len(args) {
			case 2:
				var err error
				if prev, err = loadReport(args[0]); err != nil {
					return &ExitError{Code: ExitRuntime, Err: err}
				}
				if curr, err = loadReport(args[1]); err != nil {
					return &ExitError{Code: ExitRuntime, Err: err}
				}
			case 0:
				dataDir, _ := filepath.Abs(g.ResolvedDataDir())
				h := report.History(dataDir)
				if len(h) < 2 {
					return usageErr("se necesitan al menos dos análisis en el historial (%s) o dos rutas", report.HistoryDir(dataDir))
				}
				prev, curr = h[len(h)-2], h[len(h)-1]
			default:
				return usageErr("indique dos reportes o ninguno")
			}
			d := findings.Diff(prev, curr)
			if format == "json" {
				type item struct {
					Status   string `json:"status"`
					Severity string `json:"severity"`
					Title    string `json:"title"`
					FP       string `json:"fingerprint"`
				}
				var items []item
				for _, f := range curr.Findings {
					items = append(items, item{Status: *f.DiffStatus, Severity: f.Severity, Title: f.Title, FP: f.Fingerprint})
				}
				for _, f := range prev.Findings {
					for _, fp := range d.ResolvedFingerprints {
						if fp == f.Fingerprint {
							items = append(items, item{Status: findings.DiffResolved, Severity: f.Severity, Title: f.Title, FP: f.Fingerprint})
						}
					}
				}
				b, _ := json.MarshalIndent(map[string]any{"summary": d, "items": items}, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Comparación: %s (%s) → %s (%s)\n", prev.ScanID, prev.StartedAt, curr.ScanID, curr.StartedAt)
			fmt.Fprintln(out, i18n.T("live.summary_diff", d.Resolved, d.Pending, d.New))
			resolved := map[string]bool{}
			for _, fp := range d.ResolvedFingerprints {
				resolved[fp] = true
			}
			fmt.Fprintln(out, "\nResueltos:")
			for _, f := range prev.Findings {
				if resolved[f.Fingerprint] {
					fmt.Fprintf(out, "  ✓ [%s] %s\n", i18n.SeverityLabel(f.Severity), f.Title)
				}
			}
			fmt.Fprintln(out, "\nNuevos:")
			for _, f := range curr.Findings {
				if f.DiffStatus != nil && *f.DiffStatus == findings.DiffNew {
					fmt.Fprintf(out, "  + [%s] %s\n", i18n.SeverityLabel(f.Severity), f.Title)
				}
			}
			fmt.Fprintf(out, "\nPendientes: %d (vea el plan con: server-analytic guide)\n", d.Pending)
			return nil
		},
	}
	c.Flags().StringVar(&format, "format", "text", "formato de salida: text o json")
	return c
}
