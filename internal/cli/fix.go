package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"

	"server-analytic/internal/i18n"
	"server-analytic/internal/outfs"
	"server-analytic/internal/termio"
	"server-analytic/internal/ui/fixui"
	rs "server-analytic/pkg/reportschema"
	"server-analytic/pkg/reportschema/fixplan"
)

var reFixID = regexp.MustCompile(`^FIX-[0-9A-F]{6}$`)

// newApplier crea el modo Apply y la sesión paso a paso (internal/apply). nil = no disponible.
// lines es el ÚNICO lector de la terminal: lo comparten la sesión paso a paso y la pausa de
// --wait (internal/termio).
var newApplier func(g *Global, r *rs.Report, noApply bool, lines *termio.Lines) (fixui.Applier, func(req *fixui.ApplyRequest) int)

// fixStdin es la entrada de la terminal (las pruebas la reemplazan).
var fixStdin io.Reader = os.Stdin

func newFixCmd(g *Global) *cobra.Command {
	var list, noApply, wait, steps bool
	var lo linkOpts
	c := &cobra.Command{
		Use:   "fix [FIX-ID]",
		Short: i18n.T("cli.fix.short"),
		Long: "Muestra el plan de soluciones del último análisis: cada solución agrupa todos los hallazgos que se\n" +
			"corrigen con la misma acción. Desde el detalle puede aplicar una solución (modo Apply): verá los\n" +
			"comandos exactos y deberá escribir el ID para confirmar. Nada se ejecuta sin esa confirmación.",
		Example: "  server-analytic fix\n  server-analytic fix FIX-3A9C1E\n  server-analytic fix FIX-3A9C1E --steps\n  server-analytic fix --list",
		Args:    cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) (rerr error) {
			if handled, err := handleLinkFlags(g, cmd.OutOrStdout(), os.Stdin, lo, args); handled {
				return err
			}
			lines := termio.New(fixStdin)
			if wait { // abierto desde el enlace "Resolver": deja leer el resultado
				defer func() {
					// El mensaje se muestra aquí, antes de esperar (Execute lo imprimiría después de
					// Enter, con la terminal ya cerrándose), y se devuelve solo el código para no
					// repetirlo. Un código sin mensaje (la sesión ya mostró su resultado) no se imprime.
					if rerr != nil {
						code := ExitRuntime
						var ee *ExitError
						if errors.As(rerr, &ee) {
							code = ee.Code
						}
						if ee == nil || ee.Err != nil {
							fmt.Fprintln(cmd.OutOrStdout(), rerr)
						}
						rerr = &ExitError{Code: code}
					}
					fmt.Fprint(cmd.OutOrStdout(), "\nPress Enter to close")
					// Mismo lector que la sesión: si una interrupción dejó una lectura pendiente,
					// esta la recibe y un solo Enter alcanza.
					_, _ = lines.ReadLine(context.Background())
				}()
			}
			startID := ""
			if len(args) > 1 {
				return &ExitError{Code: ExitUsage, Err: userMessage("Too many arguments: use fix [FIX-ID].")}
			}
			if len(args) == 1 {
				startID = args[0]
				if !reFixID.MatchString(startID) {
					return &ExitError{Code: ExitUsage, Err: fmt.Errorf("invalid fix id %q (expected FIX-XXXXXX)", startID)}
				}
			}
			if steps && startID == "" {
				return &ExitError{Code: ExitUsage, Err: userMessage("Use: fix FIX-XXXXXX --steps (the step-by-step session needs a fix id).")}
			}
			outDir, _ := filepath.Abs(g.OutputDir)
			path := latestReport(outDir)
			if path == "" {
				return &ExitError{Code: ExitUsage, Err: userMessage("No scan found. Run a scan first (make analyze / ./run.sh).")}
			}
			r, err := loadReport(path)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			if r.FixPlan == nil { // reporte 1.0.0: se arma el plan a partir de los hallazgos
				fixes := fixplan.Build(r.Findings, nil, r.Host.OSFamily, deref(r.Host.DistroFamily))
				dataDir, _ := filepath.Abs(g.ResolvedDataDir())
				for i := range fixes {
					fixes[i].FixCommand = fixCommand(fixes[i].ID, r.Host.OSFamily, outDir, dataDir)
				}
				r.FixPlan = fixplan.NewPlan(fixes)
			}
			if startID != "" && !hasFix(r, startID) {
				return &ExitError{Code: ExitUsage, Err: userMessage(startID + " is not in the latest scan (it may be resolved). Run a new scan or open the list with: fix")}
			}

			if steps { // sesión paso a paso directa, sin la vista (contracts/cli-steps.md)
				if newApplier == nil {
					return &ExitError{Code: ExitUsage, Err: userMessage("Step by step is not available in this build.")}
				}
				_, run := newApplier(g, r, noApply, lines)
				if run == nil {
					return &ExitError{Code: ExitRuntime, Err: userMessage("Cannot start the step-by-step session.")}
				}
				if code := run(&fixui.ApplyRequest{Fix: findFix(r, startID), Mode: fixui.ModeSteps}); code != 0 {
					return &ExitError{Code: code}
				}
				return nil
			}

			dataDir, _ := filepath.Abs(g.ResolvedDataDir())
			statePath := filepath.Join(dataDir, "fixes", "state.json")
			st := fixui.LoadState(statePath)
			if list || g.Plain || !isTTY(os.Stdout) || !isTTY(os.Stdin) {
				fixui.PrintPlain(cmd.OutOrStdout(), r, st)
				return nil
			}
			w, err := outfs.New(dataDir)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			save := func(s fixui.State) error {
				if err := w.MkdirAll(filepath.Dir(statePath)); err != nil {
					return err
				}
				b, _ := json.MarshalIndent(s, "", "  ")
				return w.WriteFileAtomic(statePath, b)
			}
			var applier fixui.Applier
			var run func(req *fixui.ApplyRequest) int
			if newApplier != nil {
				applier, run = newApplier(g, r, noApply, lines)
			}
			final, err := tea.NewProgram(fixui.New(fixui.Options{
				Report: r, State: st, Save: save, Out: os.Stdout, Apply: applier, StartID: startID,
			}), tea.WithAltScreen()).Run()
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			if req := fixui.Result(final); req != nil && run != nil {
				if code := run(req); code != 0 {
					return &ExitError{Code: code}
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&list, "list", false, "imprime el plan en texto (nunca aplica nada)")
	c.Flags().BoolVar(&noApply, "no-apply", false, "deshabilita el modo Apply en esta sesión (solo guía)")
	c.Flags().BoolVar(&steps, "steps", false, "resolver la solución indicada paso a paso, en la terminal")
	c.Flags().BoolVar(&wait, "wait", false, "al terminar, espera Enter (lo usa el enlace \"Resolver\")")
	c.Flags().BoolVar(&lo.register, "register-link", false, "registra el enlace \"Resolver\" del reporte HTML para este usuario (Linux, sin sudo)")
	c.Flags().BoolVar(&lo.unregister, "unregister-link", false, "quita el enlace \"Resolver\" registrado")
	c.Flags().BoolVar(&lo.status, "link-status", false, "diagnostica si el enlace \"Resolver\" está registrado en este equipo")
	c.Flags().StringVar(&lo.fromLink, "from-link", "", "entrada del escritorio para un enlace server-analytic:// (no se usa a mano)")
	c.Flags().BoolVar(&lo.session, "link-session", false, "interno: sesión abierta por el enlace (FIX-ID HOST)")
	_ = c.Flags().MarkHidden("link-session")
	return c
}

// userMessage es un mensaje para el operador (contracts/cli-fix.md): se muestra tal cual,
// con mayúscula inicial y punto final, a diferencia de los errores internos.
type userMessage string

func (m userMessage) Error() string { return string(m) }

func findFix(r *rs.Report, id string) rs.Fix {
	for _, f := range r.FixPlan.Fixes {
		if f.ID == id {
			return f
		}
	}
	return rs.Fix{}
}

func hasFix(r *rs.Report, id string) bool {
	for _, f := range r.FixPlan.Fixes {
		if f.ID == id {
			return true
		}
	}
	return false
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
