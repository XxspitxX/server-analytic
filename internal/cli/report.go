package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"server-analytic/internal/i18n"
	"server-analytic/internal/outfs"
	"server-analytic/internal/report"
	"server-analytic/internal/schemacheck"
	rs "server-analytic/pkg/reportschema"
)

func newReportCmd(g *Global) *cobra.Command {
	var input, formats string
	c := &cobra.Command{
		Use:     "report",
		Short:   i18n.T("cli.report.short"),
		Example: "  server-analytic report --input server-analytic-out/srv-20261119-101500/report.json --formats html,md",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if input == "" {
				input = latestReport(g.OutputDir)
				if input == "" {
					return usageErr("no hay reportes en %s: indique --input <report.json>", g.OutputDir)
				}
			}
			r, err := loadReport(input)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			dir := filepath.Dir(input)
			w, err := outfs.New(dir)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			v := report.BuildView(r, planner)
			for _, f := range strings.Split(formats, ",") {
				var b []byte
				var name string
				switch strings.TrimSpace(f) {
				case "html":
					b, err = report.HTML(v)
					name = "report.html"
				case "md":
					b, err = report.Markdown(v)
					name = "report.md"
				default:
					return usageErr("formato desconocido: %s (use html, md)", f)
				}
				if err != nil {
					return &ExitError{Code: ExitRuntime, Err: err}
				}
				if err := w.WriteFileAtomic(filepath.Join(dir, name), b); err != nil {
					return &ExitError{Code: ExitRuntime, Err: err}
				}
				fmt.Fprintln(cmd.OutOrStdout(), "generado:", filepath.Join(dir, name))
			}
			return nil
		},
	}
	c.Flags().StringVar(&input, "input", "", "report.json de origen (por defecto, el más reciente del directorio de salida)")
	c.Flags().StringVar(&formats, "formats", "html,md", "formatos a generar: html, md")
	return c
}

// loadReport lee y valida un report.json.
func loadReport(path string) (*rs.Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := schemacheck.ValidateReport(b); err != nil {
		return nil, errors.New("el reporte no cumple el esquema: " + err.Error())
	}
	return report.ReadReport(b)
}

// latestReport devuelve el report.json más reciente bajo dir (o "").
func latestReport(dir string) string {
	m, _ := filepath.Glob(filepath.Join(dir, "*", "report.json"))
	if len(m) == 0 {
		return ""
	}
	sort.Slice(m, func(i, j int) bool {
		a, _ := os.Stat(m[i])
		b, _ := os.Stat(m[j])
		return a.ModTime().Before(b.ModTime())
	})
	return m[len(m)-1]
}
