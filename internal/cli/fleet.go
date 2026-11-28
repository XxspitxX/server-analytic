package cli

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"server-analytic/internal/fleet"
	"server-analytic/internal/i18n"
	"server-analytic/internal/outfs"
)

func newFleetCmd(g *Global) *cobra.Command {
	var output, roundsBy string
	c := &cobra.Command{
		Use:     "fleet <carpeta>",
		Short:   i18n.T("cli.fleet.short"),
		Long:    "Lee recursivamente los report.json recogidos de varios servidores y genera fleet.json y fleet.html\ncon el ranking de riesgo, las vulnerabilidades más extendidas y el avance entre rondas. No usa red.",
		Example: "  server-analytic fleet ./reportes --output ./flota\n  server-analytic fleet ./reportes --rounds-by date",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if roundsBy != "subdir" && roundsBy != "date" {
				return usageErr("--rounds-by debe ser subdir o date")
			}
			items, rej := fleet.Load(args[0], roundsBy)
			v := fleet.Aggregate(items, rej)
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Reportes procesados: %d · rechazados: %d · servidores: %d\n", v.Inputs.Processed, len(v.Inputs.Rejected), len(v.Hosts))
			for _, r := range v.Inputs.Rejected {
				fmt.Fprintf(out, "  ✗ %s: %s\n", r.File, r.Reason)
			}
			if v.Inputs.Processed == 0 {
				return &ExitError{Code: ExitRuntime, Err: errors.New("no se pudo procesar ningún reporte")}
			}
			fmt.Fprintln(out, "\nTop 10 por riesgo:")
			for i, h := range v.Hosts {
				if i >= 10 {
					break
				}
				fmt.Fprintf(out, "  %2d. %-30s riesgo %5d · críticas %d · altas %d\n", i+1, h.Hostname, h.RiskScore, h.OpenBySeverity.Critical, h.OpenBySeverity.High)
			}
			if output == "" {
				output = filepath.Join(g.OutputDir, "fleet")
			}
			w, err := outfs.New(output)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			j, _ := fleet.JSON(v)
			h, err := fleet.HTML(v)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			if err := w.WriteFileAtomic(filepath.Join(output, "fleet.json"), j); err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			if err := w.WriteFileAtomic(filepath.Join(output, "fleet.html"), h); err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			fmt.Fprintf(out, "\nVista de flota en: %s\n", output)
			return nil
		},
	}
	c.Flags().StringVar(&output, "output", "", "carpeta de salida (por defecto <output-dir>/fleet)")
	c.Flags().StringVar(&roundsBy, "rounds-by", "subdir", "cómo agrupar rondas: subdir (primer nivel de carpeta) o date")
	return c
}
