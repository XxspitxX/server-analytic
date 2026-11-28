package cli

// Modo Apply y sesión paso a paso del subcomando fix (constitución v2.2.1, Principios III y
// IV). Es el ÚNICO archivo del paquete cli que importa internal/apply
// (tests/nonet/apply_imports_test.go): el análisis (scan.go) no lo usa.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	"server-analytic/internal/apply"
	"server-analytic/internal/detectors"
	"server-analytic/internal/detectors/registry"
	"server-analytic/internal/detectors/sysinfo"
	"server-analytic/internal/engine"
	"server-analytic/internal/engine/events"
	"server-analytic/internal/inventory"
	"server-analytic/internal/outfs"
	"server-analytic/internal/platform"
	"server-analytic/internal/report"
	"server-analytic/internal/rules"
	"server-analytic/internal/sysexec"
	"server-analytic/internal/sysfs"
	"server-analytic/internal/termio"
	"server-analytic/internal/ui/fixui"
	rs "server-analytic/pkg/reportschema"
	"server-analytic/pkg/reportschema/fixplan"
)

func init() { newApplier = buildApplier }

// applier adapta apply.Session a fixui.Applier: la vista pide la lista de pasos por solución y
// aquí se busca el hallazgo representativo.
type applier struct {
	*apply.Session
	byFP map[string]*rs.Finding
}

func (a applier) rep(fx rs.Fix) *rs.Finding {
	return fixplan.Representative(fx, fixplan.Covered(fx, a.byFP))
}

// StepsPreview implementa fixui.Applier.
func (a applier) StepsPreview(fx rs.Fix) []string { return a.Session.StepsPreview(fx, a.rep(fx)) }

// buildApplier arma Apply y la sesión paso a paso para el reporte abierto en fix. Devuelve un
// applier y run aunque Apply esté deshabilitado (--no-apply, política, sin privilegios, familia
// no verificada): la sesión paso a paso sigue funcionando con todos los pasos manuales
// (FR-010); solo Apply se niega.
func buildApplier(g *Global, r *rs.Report, noApply bool, lines *termio.Lines) (fixui.Applier, func(req *fixui.ApplyRequest) int) {
	fs := sysfs.Host()
	host := platform.Detect(fs)
	outDir, _ := filepath.Abs(g.OutputDir)
	dataDir, _ := filepath.Abs(g.ResolvedDataDir())
	w, err := outfs.New(dataDir)
	if err != nil {
		return nil, nil
	}
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	// Inventario de paquetes del SO (sin recorrer el disco): valida los nombres (S5).
	osInv := func(ctx context.Context) (*inventory.Result, error) {
		return inventory.Collect(ctx, fs, inventory.Options{Host: host, SkipApps: true})
	}
	inv, _ := osInv(context.Background())
	userName := ""
	if u, err := user.Current(); err == nil {
		userName = u.Username
	}
	s := apply.New(apply.Config{
		Family: host.Family(), OSFamily: host.OSFamily, Inventory: inv, DataDir: dataDir,
		ToolDirs: selfDirs(outDir, dataDir), Writer: w, NoApply: noApply, ExeDir: exeDir,
		PolicyFiles: apply.PolicyFiles(),
		IsTTY:       func() bool { return isTTY(os.Stdin) && isTTY(os.Stdout) },
		IsAdmin:     apply.IsAdmin, Exec: apply.RealExecutor{}, LookPath: lookPathSystem,
		Reinventory: osInv,
		Rescan: func(ctx context.Context, domains []string) (map[string]bool, error) {
			return rescanDomains(ctx, fs, host, outDir, dataDir, domains)
		},
		Where: func(fp string) string { return findingWhere(r, fp) },
		User:  userName, HostID: r.Host.HostID, ScanID: r.ScanID,
		// "Do it myself": la shell del operador, sin argumentos ni entrada inyectada.
		Shell: apply.RealShell{Path: apply.ResolveShell(os.Getenv, "/etc/shells", runtime.GOOS)},
		Copy:  fixui.OSC52(os.Stdout),
	})
	a := applier{Session: s, byFP: map[string]*rs.Finding{}}
	for i := range r.Findings {
		a.byFP[r.Findings[i].Fingerprint] = &r.Findings[i]
	}
	run := func(req *fixui.ApplyRequest) int {
		if req.Mode == fixui.ModeSteps {
			// Ctrl+C interrumpe la sesión, salvo mientras la shell del operador está abierta:
			// ahí es del operador (en Windows la consola lo envía a todos los procesos).
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var inShell atomic.Bool
			sigc := make(chan os.Signal, 1)
			signal.Notify(sigc, os.Interrupt, syscall.SIGTERM)
			defer signal.Stop(sigc)
			go func() {
				for sig := range sigc {
					if sig == os.Interrupt && inShell.Load() {
						continue
					}
					cancel()
				}
			}()
			s.SetShellActive(func(active bool) { inShell.Store(active) })
			res := s.RunSteps(ctx, req.Fix, a.rep(req.Fix), req.PreConfirmed, apply.StepIO{Lines: lines, Out: os.Stdout})
			return res.Code
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		res := s.Apply(ctx, req.Fix, req.Confirm, os.Stdout)
		return res.Code
	}
	return a, run
}

// lookPathSystem resuelve binarios del gestor de paquetes solo en rutas del sistema (no en
// el PATH del usuario, que podría tener binarios plantados).
func lookPathSystem(name string) (string, error) {
	dirs := []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/opt/homebrew/bin"}
	if pd := os.Getenv("LOCALAPPDATA"); pd != "" { // winget (Windows)
		dirs = append(dirs, filepath.Join(pd, "Microsoft", "WindowsApps"))
	}
	for _, d := range dirs {
		for _, n := range []string{name, name + ".exe"} {
			p := filepath.Join(d, n)
			if st, err := os.Stat(p); err == nil && !st.IsDir() { // #nosec G703 -- solo lectura de rutas fijas del sistema (winget en LOCALAPPDATA)
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("%s not found in system paths", name)
}

// rescanDomains vuelve a analizar solo los dominios indicados, en memoria (no escribe
// reportes ni historial: research R7), y devuelve los fingerprints presentes.
func rescanDomains(ctx context.Context, fs *sysfs.FS, host platform.Host, outDir, dataDir string, domains []string) (map[string]bool, error) {
	db, _, warn := openDB(dataDir)
	if db != nil {
		defer func() { _ = db.Close() }()
	}
	// Sin base, los dominios de vulnerabilidades no encuentran nada: eso no es "resuelto".
	for _, d := range domains {
		if db == nil && (d == rs.DomainOSPackages || d == rs.DomainAppDependencies) {
			msg := "the vulnerability database could not be opened"
			if warn != nil {
				msg += ": " + warn.Message
			}
			return nil, errors.New(msg)
		}
	}
	rem, err := rules.RemediationEngine()
	if err != nil {
		return nil, err
	}
	exclude := selfDirs(outDir, dataDir)
	env := &detectors.Env{
		Host: host, FS: fs, Exec: sysexec.New(), DB: db, Remediation: rem, System: sysinfo.Source{}, ExcludeDirs: exclude,
		Inventory: inventory.NewCollector(fs, inventory.Options{Host: host, ExcludeDirs: exclude}),
		Options:   detectors.Options{CPUs: 1},
	}
	enabled := map[string]bool{}
	for _, d := range domains {
		enabled[d] = true
	}
	bus := events.NewBus()
	agg := report.NewAggregator()
	bus.SubscribeSync(agg.Handle)
	res := engine.Run(ctx, env, registry.All(), bus, engine.Options{
		Enabled: enabled, Concurrency: 2, CPUs: 1, DefaultTimeout: 6 * time.Minute, LiveMinSeverity: rs.SeverityCritical,
	})
	bus.Close()
	if err := incompleteRescan(ctx, res, enabled); err != nil {
		return nil, err
	}
	present := map[string]bool{}
	for _, f := range agg.Findings() {
		present[f.Fingerprint] = true
	}
	return present, nil
}

// findingWhere devuelve la ubicación de un hallazgo del reporte (spec 007): la de la dependencia
// o la ruta del archivo.
func findingWhere(r *rs.Report, fp string) string {
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Fingerprint != fp {
			continue
		}
		if c, ok := f.Evidence["component"].(map[string]any); ok {
			if loc, _ := c["location"].(string); loc != "" {
				return loc
			}
		}
		if p, _ := f.Evidence["path"].(string); p != "" {
			return p
		}
		return f.Title
	}
	return ""
}

// incompleteRescan devuelve un error si el nuevo análisis no revisó todo lo que debía
// (interrumpido, dominio fallido, tiempo agotado o sin base): un hallazgo ausente en un análisis
// incompleto no prueba que se haya resuelto.
func incompleteRescan(ctx context.Context, res engine.Result, enabled map[string]bool) error {
	if ctx.Err() != nil {
		return fmt.Errorf("re-scan interrupted: %w", ctx.Err())
	}
	for _, d := range res.Domains {
		if !enabled[d.Domain] {
			continue
		}
		if d.Status == rs.DomainFailed || d.Status == rs.DomainSkipped {
			return fmt.Errorf("re-scan of %s did not complete (%s)", d.Domain, d.Status)
		}
		for _, l := range d.LimitedBy {
			if l == rs.LimitedTimeout || l == rs.LimitedNoVulnDB {
				return fmt.Errorf("re-scan of %s did not complete (%s)", d.Domain, l)
			}
		}
	}
	return nil
}
