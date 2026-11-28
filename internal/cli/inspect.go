package cli

// Comando `inspect <huella>` y armado de la comprobación en vivo que usa el broker de la
// consola (spec 008 US2). Solo lee: no escribe nada ni usa la red.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"server-analytic/internal/broker/serve"
	"server-analytic/internal/detectors"
	"server-analytic/internal/detectors/persistence"
	"server-analytic/internal/detectors/sysinfo"
	"server-analytic/internal/inspect"
	"server-analytic/internal/inventory"
	"server-analytic/internal/platform"
	"server-analytic/internal/provenance"
	"server-analytic/internal/sysexec"
	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

// inspectDeps arma las fuentes reales de la comprobación en vivo. El inventario de paquetes
// del sistema (para saber el dueño de un archivo) se lee una sola vez, la primera vez que hace
// falta.
func inspectDeps(fs *sysfs.FS, host platform.Host) inspect.Deps {
	// El inventario se empieza a leer de inmediato, en segundo plano: la primera comprobación no
	// espera más que su propio plazo (si no está listo, lo dice y se vuelve a comprobar).
	var res *provenance.Resolver
	ready := make(chan struct{})
	go func() {
		defer close(ready)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		inv, _ := inventory.NewCollector(fs, inventory.Options{Host: host, SkipApps: true}).Get(ctx)
		r := &provenance.Resolver{FS: fs, OSOwners: map[string]string{}, OSVersions: map[string]string{}}
		if inv != nil {
			r.OSOwners = inv.FileOwner
			for _, c := range inv.OS {
				r.OSVersions[c.Name] = c.Version
			}
		}
		res = r
	}()
	owner := func(ctx context.Context, p string) (*rs.FileOwner, error) {
		select {
		case <-ready:
		case <-ctx.Done():
			return nil, errors.New("el inventario de paquetes todavía se está leyendo: vuelva a comprobar en unos segundos")
		}
		o := res.Resolve(p)
		return &o, nil
	}
	env := &detectors.Env{Host: host, FS: fs, Exec: sysexec.New(), System: sysinfo.Source{}}
	pers := func(ctx context.Context) ([]inspect.PersistItem, error) {
		var out []inspect.PersistItem
		for _, it := range persistence.Items(ctx, env) {
			out = append(out, inspect.PersistItem{Mechanism: it.Mechanism, Location: it.Location, Target: it.Target, Owner: it.Owner})
		}
		return out, nil
	}
	return inspect.Deps{GOOS: runtime.GOOS, Elevated: host.Privilege == rs.PrivilegeAdmin, System: sysinfo.Source{},
		Owner: owner, Persistence: pers, Signature: inspect.SystemSignature, OpenFDs: openFDs}
}

// newInspector adapta inspect.Check al broker.
func newInspector(fs *sysfs.FS, host platform.Host) serve.Inspector {
	d := inspectDeps(fs, host)
	return func(ctx context.Context, r *rs.Report, f rs.Finding) (any, error) {
		res := inspect.Check(ctx, d, f)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return res, nil
	}
}

// openFDs lee /proc/<pid>/fd (solo Linux); en otros sistemas no se revisan archivos abiertos.
func openFDs(pid int32) ([]string, error) {
	if runtime.GOOS != "linux" {
		return nil, nil
	}
	dir := filepath.Join("/proc", strconv.Itoa(int(pid)), "fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if l, err := os.Readlink(filepath.Join(dir, e.Name())); err == nil && strings.HasPrefix(l, "/") {
			out = append(out, strings.TrimSuffix(l, " (deleted)"))
		}
	}
	return out, nil
}

func newInspectCmd(g *Global) *cobra.Command {
	var reportArg string
	var asJSON bool
	c := &cobra.Command{
		Use:   "inspect <huella>",
		Short: "Comprueba en vivo un hallazgo: archivo, dueño, firma, procesos, conexiones y persistencia (solo lectura)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := latestReport(g.OutputDir)
			if reportArg != "" {
				path = reportArg
				if st, err := os.Stat(reportArg); err == nil && st.IsDir() {
					path = filepath.Join(reportArg, "report.json")
				} else if err != nil {
					path = filepath.Join(g.OutputDir, reportArg, "report.json")
				}
			}
			if path == "" {
				return &ExitError{Code: ExitUsage, Err: errors.New("no hay reportes: ejecute primero un análisis")}
			}
			r, err := loadReport(path)
			if err != nil {
				return &ExitError{Code: ExitUsage, Err: err}
			}
			fs := sysfs.Host()
			host := platform.Detect(fs)
			if r.Host.HostID != host.HostID {
				return &ExitError{Code: ExitUsage, Err: fmt.Errorf("el reporte es de otro equipo (%s): la comprobación en vivo solo se hace en ese equipo", r.Host.Hostname)}
			}
			var f *rs.Finding
			for i := range r.Findings {
				if r.Findings[i].Fingerprint == args[0] {
					f = &r.Findings[i]
				}
			}
			if f == nil {
				return &ExitError{Code: ExitUsage, Err: errors.New("la huella no existe en el reporte")}
			}
			// En la terminal se espera al inventario de paquetes (para saber el dueño del archivo).
			ctx, cancel := context.WithTimeout(cmd.Context(), 90*time.Second)
			defer cancel()
			res := inspect.Check(ctx, inspectDeps(fs, host), *f)
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}
			printInspect(cmd.OutOrStdout(), *f, res)
			return nil
		},
	}
	c.Flags().StringVar(&reportArg, "report", "", "reporte a usar (carpeta, ID o report.json; por defecto el último)")
	c.Flags().BoolVar(&asJSON, "json", false, "imprime el resultado en JSON")
	return c
}

var verdictText = map[string]string{
	inspect.Confirmed:           "Confirmado",
	inspect.LikelyFalsePositive: "Probable falso positivo",
	inspect.Undecided:           "Sin decidir",
}

func printInspect(w io.Writer, f rs.Finding, r inspect.Result) {
	fmt.Fprintf(w, "%s\n\n", f.Title)
	fmt.Fprintln(w, "Archivo")
	if r.File == nil {
		fmt.Fprintln(w, "  (el hallazgo no tiene una ruta)")
	} else if !r.File.Exists {
		fmt.Fprintf(w, "  %s: ya no existe\n", r.File.Path)
	} else {
		fmt.Fprintf(w, "  %s  %d bytes  %s  modificado %s\n  sha256 %s\n", r.File.Path, r.File.Size, r.File.Mode, r.File.MTime, r.File.SHA256)
	}
	fmt.Fprintln(w, "Dueño")
	if r.Owner == nil {
		fmt.Fprintln(w, "  ninguno conocido")
	} else {
		fmt.Fprintf(w, "  %s %s (%s) integridad: %s\n", r.Owner.Name, r.Owner.Version, r.Owner.Kind, r.Owner.Integrity)
	}
	fmt.Fprintf(w, "Firma\n  %s %s\n", r.Signature.Status, r.Signature.Signer)
	fmt.Fprintln(w, "Procesos")
	if len(r.Processes) == 0 {
		fmt.Fprintln(w, "  ninguno")
	}
	for _, p := range r.Processes {
		chain := []string{}
		for i := len(p.Parents) - 1; i >= 0; i-- {
			chain = append(chain, fmt.Sprintf("%s(%d)", p.Parents[i].Name, p.Parents[i].PID))
		}
		chain = append(chain, fmt.Sprintf("%s(%d)", p.Name, p.PID))
		fmt.Fprintf(w, "  PID %d  usuario %s  inicio %s  CPU %.1f%%  RSS %d\n    %s\n    %s\n", p.PID, p.User, p.StartedAt, p.CPUPct, p.RSSBytes, strings.Join(chain, " → "), p.Cmdline)
	}
	fmt.Fprintln(w, "Red")
	if len(r.Network) == 0 {
		fmt.Fprintln(w, "  sin conexiones")
	}
	for _, c := range r.Network {
		fmt.Fprintf(w, "  PID %d %s %s → %s %s\n", c.PID, c.Proto, c.Local, c.Remote, c.State)
	}
	fmt.Fprintln(w, "Persistencia")
	if len(r.Persistence) == 0 {
		fmt.Fprintln(w, "  nada lo arranca")
	}
	for _, p := range r.Persistence {
		fmt.Fprintf(w, "  %s %s\n    %s\n", p.Mechanism, p.Location, p.Line)
	}
	if len(r.Diff) > 0 {
		fmt.Fprintln(w, "Cambios desde el análisis")
		for _, d := range r.Diff {
			fmt.Fprintln(w, "  "+d.Text)
		}
	}
	if len(r.Incomplete) > 0 {
		fmt.Fprintln(w, "No se pudo ver")
		for _, g := range r.Incomplete {
			fmt.Fprintf(w, "  %s: %s\n", g.Area, g.Reason)
		}
	}
	fmt.Fprintln(w, "Señales")
	for _, s := range r.Signals {
		fmt.Fprintf(w, "  %s%d %s\n", s.Direction, s.Weight, s.Text)
	}
	fmt.Fprintf(w, "Sugerencia: %s\n", verdictText[r.Suggestion.Verdict])
}
