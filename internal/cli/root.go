// Package cli implementa la línea de comandos de server-analytic (contracts/cli.md).
package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/spf13/cobra"

	"server-analytic/internal/i18n"
)

// Inyectadas por ldflags.
var (
	version = "dev"
	commit  = "none"
)

// Flavor de este binario.
const Flavor = "main"

// Version devuelve la versión del binario.
func Version() string { return version }

// Códigos de salida (contracts/cli.md).
const (
	ExitUsage   = 10
	ExitRuntime = 11
	ExitLocked  = 12
	ExitNoDB    = 13
	// ExitHostMismatch: `scan --update` se negó a sobrescribir el proyecto de otro equipo
	// (spec 009, FR-006). No es una sobrescritura silenciosa.
	ExitHostMismatch = 14
)

// ExitError transporta un código de salida.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("código de salida %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

// usageErr crea un error de uso (código 10).
func usageErr(format string, a ...any) error {
	return &ExitError{Code: ExitUsage, Err: errors.New(i18n.T("cli.err.usage", fmt.Sprintf(format, a...)))}
}

// Global son las opciones globales.
type Global struct {
	OutputDir string
	DataDir   string
	Plain     bool
	NoColor   bool
	Quiet     bool
}

// ResolvedDataDir devuelve el data-dir efectivo.
func (g *Global) ResolvedDataDir() string {
	if g.DataDir != "" {
		return g.DataDir
	}
	if exe, err := os.Executable(); err == nil {
		d := filepath.Join(filepath.Dir(exe), "server-analytic-data")
		if writableDir(filepath.Dir(exe)) {
			return d
		}
	}
	var sys string
	switch runtime.GOOS {
	case "windows":
		sys = filepath.Join(os.Getenv("ProgramData"), "server-analytic")
	case "darwin":
		sys = "/Library/Application Support/server-analytic"
	default:
		sys = "/var/lib/server-analytic"
	}
	if writableDir(filepath.Dir(sys)) {
		return sys
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".server-analytic")
}

// NewRoot construye el comando raíz.
func NewRoot() *cobra.Command {
	g := &Global{}
	root := &cobra.Command{
		Use:           "server-analytic",
		Short:         i18n.T("cli.short"),
		Long:          i18n.T("cli.long"),
		Version:       fmt.Sprintf("%s (flavor %s, commit %s)", version, Flavor, commit),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	pf := root.PersistentFlags()
	pf.StringVar(&g.OutputDir, "output-dir", "./server-analytic-out", "única ruta donde se escriben los reportes")
	pf.StringVar(&g.DataDir, "data-dir", "", "ubicación de la base de vulnerabilidades, historial y estado del modo guiado")
	pf.BoolVar(&g.Plain, "plain", false, "fuerza salida de texto simple (sin TUI)")
	pf.BoolVar(&g.NoColor, "no-color", os.Getenv("NO_COLOR") != "", "desactiva colores ANSI (también respeta NO_COLOR)")
	pf.BoolVarP(&g.Quiet, "quiet", "q", false, "muestra solo el resumen final")
	root.SetVersionTemplate("server-analytic {{.Version}}\n")

	root.AddCommand(newScanCmd(g), newReportCmd(g), newDoctorCmd(g), newDBCmd(g), newGuideCmd(g), newDiffCmd(g), newFleetCmd(g), newFixCmd(g))
	// Consola de análisis (spec 008).
	root.AddCommand(newConsoleCmd(g), newConsoleBrokerCmd(g), newHereCmd(), newInspectCmd(g))
	localize(root)
	return root
}

// Execute ejecuta la CLI y devuelve el código de salida.
func Execute() int {
	root := NewRoot()
	err := root.Execute()
	if err == nil {
		return 0
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		if ee.Err != nil {
			fmt.Fprintln(os.Stderr, ee.Err)
		}
		return ee.Code
	}
	fmt.Fprintln(os.Stderr, err)
	// Errores de parseo de cobra/pflag = error de uso.
	if isUsage(err) {
		return ExitUsage
	}
	return ExitRuntime
}

func isUsage(err error) bool {
	s := err.Error()
	for _, p := range []string{"unknown flag", "unknown command", "invalid argument", "accepts ", "requires at least", "flag needs an argument", "unknown shorthand"} {
		if len(s) >= len(p) && contains(s, p) {
			return true
		}
	}
	return false
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
