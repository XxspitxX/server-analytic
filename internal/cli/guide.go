package cli

import (
	"encoding/json"
	"os"
	"path/filepath"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"

	"server-analytic/internal/findings"
	"server-analytic/internal/i18n"
	"server-analytic/internal/outfs"
	"server-analytic/internal/ui/guide"
	rs "server-analytic/pkg/reportschema"
)

func newGuideCmd(g *Global) *cobra.Command {
	var input, minSev string
	c := &cobra.Command{
		Use:     "guide",
		Short:   i18n.T("cli.guide.short"),
		Long:    "Recorre el plan de acción priorizado un elemento a la vez: riesgo, pasos con comandos y verificación.\nLa herramienta nunca ejecuta los comandos: usted decide y los aplica.",
		Example: "  server-analytic guide\n  server-analytic guide --min-severity high",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if rs.SeverityRank(minSev) < 0 {
				return usageErr("%s", i18n.T("cli.err.invalid_severity", minSev))
			}
			if input == "" {
				if input = latestReport(g.OutputDir); input == "" {
					return usageErr("no hay reportes en %s: ejecute primero 'scan' o indique --report", g.OutputDir)
				}
			}
			r, err := loadReport(input)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			plan := findings.BuildActionPlan(r.Findings)
			dataDir, _ := filepath.Abs(g.ResolvedDataDir())
			statePath := filepath.Join(dataDir, "guide-state.json")
			st := guide.LoadState(statePath)
			if g.Plain || !isTTY(os.Stdout) || !isTTY(os.Stdin) {
				guide.PrintPlain(cmd.OutOrStdout(), guide.Filter(plan, minSev), st)
				return nil
			}
			w, err := outfs.New(dataDir)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			save := func(s guide.State) error {
				b, _ := json.MarshalIndent(s, "", "  ")
				return w.WriteFileAtomic(statePath, b)
			}
			_, err = tea.NewProgram(guide.New(plan, minSev, st, save, os.Stdout), tea.WithAltScreen()).Run()
			return err
		},
	}
	c.Flags().StringVar(&input, "report", "", "report.json a recorrer (por defecto, el más reciente)")
	c.Flags().StringVar(&minSev, "min-severity", rs.SeverityMedium, "severidad mínima: info, low, medium, high, critical")
	return c
}
