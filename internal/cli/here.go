package cli

// Comando oculto `here`: corre dentro de la terminal que abre la consola ("Abrir terminal
// aquí"). Imprime el comando sugerido y abre la shell del usuario en la carpeta; nunca escribe
// ni ejecuta nada en ella (constitución I, "Consola de análisis local", salvaguarda 7).

import (
	"github.com/spf13/cobra"

	"server-analytic/internal/desktop"
)

func newHereCmd() *cobra.Command {
	var dir, b64 string
	c := &cobra.Command{
		Use:    "here",
		Short:  "Abre la shell del usuario en una carpeta con un comando a la vista (uso interno de la consola)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			text, err := desktop.HereText(b64)
			if err != nil {
				return &ExitError{Code: ExitUsage, Err: err}
			}
			if err := desktop.RunHere(dir, text, cmd.OutOrStdout()); err != nil {
				return &ExitError{Code: ExitUsage, Err: err}
			}
			return nil
		},
	}
	c.Flags().StringVar(&dir, "dir", "", "carpeta absoluta")
	c.Flags().StringVar(&b64, "text-b64", "", "comando sugerido en base64")
	return c
}
