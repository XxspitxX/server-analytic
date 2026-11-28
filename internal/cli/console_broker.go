package cli

// Comando oculto `console-broker`: el lado sin red de la consola de análisis (spec 008,
// research R1). Lo lanza server-analytic-console (con sudo si el operador acepta) y atiende
// el protocolo cerrado de contracts/broker-protocol.md por stdin/stdout. No ejecuta comandos,
// no aplica soluciones y solo escribe marcas y su registro en el directorio de datos.

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"server-analytic/internal/broker/serve"
	"server-analytic/internal/console/policy"
	"server-analytic/internal/outfs"
	"server-analytic/internal/platform"
	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

func newConsoleBrokerCmd(g *Global) *cobra.Command {
	return &cobra.Command{
		Use:    "console-broker",
		Short:  "Lado sin red de la consola de análisis (uso interno)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if term.IsTerminal(int(os.Stdin.Fd())) {
				return &ExitError{Code: ExitUsage, Err: errors.New("console-broker es de uso interno: inicie la consola con `server-analytic console`")}
			}
			// Ctrl+C en la terminal llega a todo el grupo de procesos: el broker lo ignora y termina
			// cuando la consola cierra el pipe (así la consola alcanza a registrar su cierre).
			signal.Ignore(os.Interrupt, syscall.SIGTERM)
			outDir, _ := filepath.Abs(g.OutputDir)
			dataDir, _ := filepath.Abs(g.ResolvedDataDir())
			w, err := outfs.New(dataDir)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			fs := sysfs.Host()
			host := platform.Detect(fs)
			exe, _ := os.Executable()
			_, aiBlocked := policy.Default(exe).AIBlocked()
			cfg := serve.Config{OutDir: outDir, DataDir: dataDir, HostID: host.HostID, Hostname: host.Hostname,
				User: realUser(), ToolVersion: version, Elevated: host.Privilege == rs.PrivilegeAdmin,
				AIAllowed: !aiBlocked, Writer: w, Inspect: newInspector(fs, host)}
			if err := serve.Serve(context.Background(), os.Stdin, os.Stdout, cfg); err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			return nil
		},
	}
}

// realUser es el usuario detrás de sudo, o el actual.
func realUser() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return u
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}
