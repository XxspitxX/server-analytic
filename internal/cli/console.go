package cli

// Comando `console`: abre la consola de análisis local (spec 008). Este archivo y here.go son,
// junto con fix_link.go, los únicos de internal/cli que importan internal/desktop
// (tests/nonet/apply_imports_test.go): la consola corre en un binario aparte con red
// (server-analytic-console), de modo que este binario sigue sin código de red.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"server-analytic/internal/console/ai/configtmpl"
	"server-analytic/internal/console/policy"
	"server-analytic/internal/desktop"
)

type consoleOpts struct {
	port      int
	idle      int
	noBrowser bool
	noSudo    bool
	config    string
	template  bool
}

// consoleEnv son las comprobaciones del entorno (inyectables en las pruebas).
type consoleEnv struct {
	geteuid  func() int
	isTTY    func() bool
	exe      func() (string, error)
	policy   func(exe string) (string, bool)
	run      func(consoleExe string, args []string) (int, error)
	findBin  func(exe string) (string, error)
}

func realConsoleEnv() consoleEnv {
	return consoleEnv{
		geteuid: os.Geteuid,
		isTTY:   func() bool { return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) },
		exe:     os.Executable,
		policy:  func(exe string) (string, bool) { return policy.Default(exe).Blocked() },
		run:     desktop.ExecConsole,
		findBin: desktop.ConsoleBinary,
	}
}

func newConsoleCmd(g *Global) *cobra.Command {
	var o consoleOpts
	c := &cobra.Command{
		Use:   "console",
		Short: "Abre la consola de análisis local (filtros, gráficas, comprobación en vivo, IA opcional)",
		Long: "Abre la consola de análisis en el navegador de este equipo. Escucha solo en 127.0.0.1, " +
			"pide un código de emparejamiento que aparece en esta terminal y se cierra con Ctrl+C o tras " +
			"un tiempo sin uso. Ejecútela sin sudo: pide sudo solo para leer los reportes.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runConsole(cmd, g, o, realConsoleEnv())
		},
	}
	f := c.Flags()
	f.IntVar(&o.port, "port", 0, "puerto de 127.0.0.1 (0 = uno libre)")
	f.IntVar(&o.idle, "idle", 0, "minutos sin uso antes de cerrarse (5–480; por defecto 30)")
	f.BoolVar(&o.noBrowser, "no-browser", false, "solo imprime la dirección")
	f.BoolVar(&o.noSudo, "no-sudo", false, "no pide sudo para leer los reportes (cobertura reducida)")
	f.StringVar(&o.config, "config", "", "archivo console.yaml (también SA_CONSOLE_CONFIG)")
	f.BoolVar(&o.template, "config-template", false, "imprime la plantilla de console.yaml y sale (no escribe nada)")
	return c
}

func runConsole(cmd *cobra.Command, g *Global, o consoleOpts, env consoleEnv) error {
	out := cmd.OutOrStdout()
	if o.template {
		_, err := out.Write(configtmpl.Template)
		return err
	}
	if Flavor != "main" {
		return &ExitError{Code: ExitUsage, Err: errors.New("la consola no está disponible en el flavor legacy")}
	}
	if runtime.GOOS != "windows" && env.geteuid() == 0 {
		return &ExitError{Code: ExitUsage, Err: errors.New("ejecute la consola sin sudo: corre como su usuario de escritorio y pedirá sudo solo para leer los reportes")}
	}
	if !env.isTTY() {
		return &ExitError{Code: ExitUsage, Err: errors.New("la consola solo se inicia desde una terminal interactiva")}
	}
	exe, err := env.exe()
	if err != nil {
		return &ExitError{Code: ExitRuntime, Err: err}
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	if f, blocked := env.policy(exe); blocked {
		return &ExitError{Code: ExitUsage, Err: fmt.Errorf("la consola está deshabilitada por %s", f)}
	}
	bin, err := env.findBin(exe)
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: fmt.Errorf("no se encontró server-analytic-console junto a %s", exe)}
	}
	outDir, _ := filepath.Abs(g.OutputDir)
	dataDir, _ := filepath.Abs(g.ResolvedDataDir())
	args := []string{"--exe", exe, "--output-dir", outDir, "--data-dir", dataDir}
	if o.port != 0 {
		args = append(args, "--port", strconv.Itoa(o.port))
	}
	if o.idle != 0 {
		args = append(args, "--idle", strconv.Itoa(o.idle))
	}
	if o.noBrowser {
		args = append(args, "--no-browser")
	}
	if o.noSudo {
		args = append(args, "--no-sudo")
	}
	if o.config != "" {
		args = append(args, "--config", o.config)
	}
	code, err := env.run(bin, args)
	if err != nil {
		return &ExitError{Code: ExitRuntime, Err: err}
	}
	if code != 0 {
		return &ExitError{Code: code}
	}
	return nil
}
