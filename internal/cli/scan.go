package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"server-analytic/internal/detectors"
	"server-analytic/internal/detectors/malware"
	"server-analytic/internal/detectors/patchlevel"
	"server-analytic/internal/detectors/registry"
	"server-analytic/internal/detectors/sysinfo"
	"server-analytic/internal/engine"
	"server-analytic/internal/engine/events"
	"server-analytic/internal/engine/progress"
	"server-analytic/internal/findings"
	"server-analytic/internal/i18n"
	"server-analytic/internal/inventory"
	"server-analytic/internal/marks"
	"server-analytic/internal/outfs"
	"server-analytic/internal/platform"
	"server-analytic/internal/report"
	"server-analytic/internal/rules"
	"server-analytic/internal/sysexec"
	"server-analytic/internal/sysfs"
	"server-analytic/internal/ui/live"
	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
)

type scanOpts struct {
	domains         string
	skip            string
	liveMinSeverity string
	liveFormat      string
	fullDisk        bool
	yes             bool
	cpus            int
	timeout         time.Duration
	requireDB       bool
	formats         string
	noDiff          bool
	update          bool
	fresh           bool
}

func newScanCmd(g *Global) *cobra.Command {
	o := &scanOpts{}
	c := &cobra.Command{
		Use:   "scan",
		Short: i18n.T("cli.scan.short"),
		Long: "Analiza este equipo en local, en solo lectura y sin red. Muestra cada incidencia en vivo y genera\n" +
			"report.json, report.html, report.md, sbom.cdx.json y findings.ndjson en el directorio de salida.",
		Example: "  sudo server-analytic scan\n  server-analytic scan --skip malware --live-min-severity high\n  server-analytic scan --plain --formats json,html",
		Args:    cobra.NoArgs,
		RunE:    func(cmd *cobra.Command, _ []string) error { return runScan(cmd, g, o) },
	}
	f := c.Flags()
	f.StringVar(&o.domains, "domains", "all", "dominios a ejecutar (lista separada por comas o 'all'): "+strings.Join(rs.AllDomains, ","))
	f.StringVar(&o.skip, "skip", "", "dominios a excluir (lista separada por comas)")
	f.StringVar(&o.liveMinSeverity, "live-min-severity", rs.SeverityMedium, "severidad mínima listada en vivo: info, low, medium, high, critical")
	f.StringVar(&o.liveFormat, "live-format", "auto", "salida en vivo: auto (TUI o texto), text o ndjson")
	f.BoolVar(&o.fullDisk, "full-disk", false, "escaneo de malware en todo el disco local (puede tardar mucho)")
	f.BoolVar(&o.yes, "yes", false, "acepta confirmaciones (uso no interactivo)")
	f.IntVar(&o.cpus, "cpus", 1, "núcleos máximos a usar")
	f.DurationVar(&o.timeout, "timeout", 3*time.Minute, "tiempo máximo por dominio (malware: el doble)")
	f.BoolVar(&o.requireDB, "require-db", false, "aborta (código 13) si no hay una base de vulnerabilidades válida")
	f.StringVar(&o.formats, "formats", "json,html,md,sbom", "reportes a generar")
	f.BoolVar(&o.noDiff, "no-diff", false, "no compara con el análisis anterior")
	f.BoolVar(&o.update, "update", false, "re-analiza y actualiza el proyecto de este equipo en su carpeta estable (sin crear una carpeta nueva por corrida); spec 009. Es el comportamiento por defecto (spec 013 FR-016); use --fresh para un análisis desde cero")
	f.BoolVar(&o.fresh, "fresh", false, "fuerza un análisis desde cero en una carpeta por corrida, sin reconciliar con el anterior (desactiva el incremental por defecto); spec 013 FR-016")
	return c
}

func parseDomains(spec, skip string) (map[string]bool, error) {
	valid := map[string]bool{}
	for _, d := range rs.AllDomains {
		valid[d] = true
	}
	enabled := map[string]bool{}
	if spec == "" || spec == "all" {
		for _, d := range rs.AllDomains {
			enabled[d] = true
		}
	} else {
		for _, d := range strings.Split(spec, ",") {
			d = strings.TrimSpace(d)
			if !valid[d] {
				return nil, usageErr("%s", i18n.T("cli.err.invalid_domain", d))
			}
			enabled[d] = true
		}
	}
	for _, d := range strings.Split(skip, ",") {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if !valid[d] {
			return nil, usageErr("%s", i18n.T("cli.err.invalid_domain", d))
		}
		delete(enabled, d)
	}
	return enabled, nil
}

func isTTY(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

func newScanID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	ms := uint64(time.Now().UnixMilli())
	for i := 0; i < 6; i++ {
		b[i] = byte(ms >> (40 - 8*i)) // #nosec G115 -- truncamiento intencional: bytes del timestamp UUIDv7
	}
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func nonNeg(n int64) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

// openDB abre la base activa; devuelve la base (o nil), la info para el reporte y una
// advertencia si corresponde.
func openDB(dataDir string) (*vulndb.DB, *rs.VulnDBInfo, *rs.Warning) {
	db, err := vulndb.OpenActive(dataDir)
	if err != nil {
		if errors.Is(err, vulndb.ErrNoDB) {
			return nil, nil, &rs.Warning{Code: "vulndb_missing", Message: i18n.T("warn.vulndb_missing")}
		}
		return nil, nil, &rs.Warning{Code: "vulndb_invalid", Message: i18n.T("warn.vulndb_invalid", err.Error())}
	}
	m := db.Manifest()
	info := &rs.VulnDBInfo{Version: m.DBVersion, GeneratedAt: m.GeneratedAt, AgeDays: db.AgeDays(), Stale: db.Stale(), Sources: m.SourceNames()}
	if info.Stale {
		return db, info, &rs.Warning{Code: "vulndb_stale", Message: i18n.T("warn.vulndb_stale", info.AgeDays)}
	}
	return db, info, nil
}

func runScan(cmd *cobra.Command, g *Global, o *scanOpts) error {
	stdout, stderr := cmd.OutOrStdout(), cmd.ErrOrStderr()
	if rs.SeverityRank(o.liveMinSeverity) < 0 {
		return usageErr("%s", i18n.T("cli.err.invalid_severity", o.liveMinSeverity))
	}
	if o.liveFormat != "auto" && o.liveFormat != "text" && o.liveFormat != "ndjson" {
		return usageErr("--live-format debe ser auto, text o ndjson")
	}
	enabled, err := parseDomains(o.domains, o.skip)
	if err != nil {
		return err
	}
	if o.cpus < 1 {
		o.cpus = 1
	}
	formats := map[string]bool{}
	for _, f := range strings.Split(o.formats, ",") {
		formats[strings.TrimSpace(f)] = true
	}

	fs := sysfs.Host()
	host := platform.Detect(fs)
	var preWarnings []rs.Warning
	if below, why := platform.BelowMainMinimums(host); below {
		preWarnings = append(preWarnings, rs.Warning{Code: "below_minimums", Message: i18n.T("warn.below_minimums", why)})
	}
	if host.Environment == "container" {
		preWarnings = append(preWarnings, rs.Warning{Code: "env_container", Message: i18n.T("warn.env_container")})
	}

	// Directorio de salida: verificar antes de empezar el análisis largo.
	outDir, _ := filepath.Abs(g.OutputDir)
	dataDir, _ := filepath.Abs(g.ResolvedDataDir())
	w, err := outfs.New(outDir, dataDir)
	if err != nil {
		return &ExitError{Code: ExitRuntime, Err: errors.New(i18n.T("cli.err.output_not_writable", outDir, err.Error()))}
	}
	if free, ok := freeBytes(outDir); ok && free < 50<<20 {
		return &ExitError{Code: ExitRuntime, Err: errors.New(i18n.T("cli.err.low_space", outDir, humanBytes(free)))}
	}
	lock, err := w.Lock(outDir)
	if err != nil {
		if errors.Is(err, outfs.ErrLocked) {
			return &ExitError{Code: ExitLocked, Err: errors.New(i18n.T("cli.err.locked", outDir, err.Error()))}
		}
		return &ExitError{Code: ExitRuntime, Err: errors.New(i18n.T("cli.err.output_not_writable", outDir, err.Error()))}
	}
	defer lock.Release()

	autoImport(w, dataDir, stderr)
	db, dbInfo, dbWarn := openDB(dataDir)
	if db != nil {
		defer func() { _ = db.Close() }()
	}
	if db == nil && o.requireDB {
		msg := i18n.T("cli.err.require_db")
		if dbWarn != nil {
			msg += " " + dbWarn.Message
		}
		return &ExitError{Code: ExitNoDB, Err: errors.New(msg)}
	}

	rem, err := rules.RemediationEngine()
	if err != nil {
		return &ExitError{Code: ExitRuntime, Err: err}
	}
	exclude := selfDirs(outDir, dataDir)
	env := &detectors.Env{
		Host: host, FS: fs, Exec: sysexec.New(), DB: db, Remediation: rem, System: sysinfo.Source{}, ExcludeDirs: exclude,
		Inventory: inventory.NewCollector(fs, inventory.Options{Host: host, ExcludeDirs: exclude}),
		Options:   detectors.Options{FullDisk: o.fullDisk, Yes: o.yes, CPUs: o.cpus},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if o.fullDisk && enabled[rs.DomainMalware] && !o.yes {
		if !isTTY(os.Stdin) {
			fmt.Fprintln(stderr, i18n.T("cli.full_disk_cancelled"))
			env.Options.FullDisk = false
		} else {
			files, size := malware.Estimate(ctx, env)
			fmt.Fprint(stderr, i18n.T("cli.full_disk_estimate", files, humanBytes(nonNeg(size))))
			ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if a := strings.ToLower(strings.TrimSpace(ans)); a != "s" && a != "si" && a != "sí" && a != "y" && a != "yes" {
				fmt.Fprintln(stderr, i18n.T("cli.full_disk_cancelled"))
				env.Options.FullDisk = false
			}
		}
	}

	// spec 013 FR-016: --fresh fuerza un análisis desde cero por corrida, anulando el incremental
	// (que el menú/make analyze activan con --update por defecto).
	if o.fresh {
		o.update = false
	}
	start := time.Now()
	// spec 009: en modo --update el proyecto vive en una carpeta estable por equipo
	// (outDir/<hostname>) y se actualiza en su lugar, sin crear una carpeta nueva por corrida.
	var prevProject *rs.Report
	var scanDir, projectFinalDir string
	if o.update {
		projectFinalDir = filepath.Join(outDir, sanitize(host.Hostname))
		if pp, err := loadReport(filepath.Join(projectFinalDir, "report.json")); err == nil && pp != nil {
			// FR-006: no sobrescribir el proyecto de otro equipo.
			if pp.Host.HostID != host.HostID {
				return &ExitError{Code: ExitHostMismatch, Err: fmt.Errorf(
					"la carpeta %s pertenece a otro equipo (host_id %s…); use otra carpeta de salida o --output",
					projectFinalDir, shortID(pp.Host.HostID))}
			}
			prevProject = pp // FR-007: si no existe, se crea como primer análisis.
		}
		// FR-009/SC-007: el análisis escribe en una carpeta de staging; el proyecto anterior
		// queda intacto hasta que el intercambio final tiene éxito. Se limpian restos de una
		// corrida interrumpida.
		scanDir = filepath.Join(outDir, ".sa-staging-"+sanitize(host.Hostname))
		_ = w.RemoveAll(scanDir)
	} else {
		scanDir = filepath.Join(outDir, sanitize(host.Hostname)+"-"+start.Format("20060102-150405"))
	}
	if err := w.MkdirAll(scanDir); err != nil {
		return &ExitError{Code: ExitRuntime, Err: err}
	}
	nd, err := report.NewNDJSONWriter(w, filepath.Join(scanDir, "findings.ndjson"))
	if err != nil {
		return &ExitError{Code: ExitRuntime, Err: err}
	}
	bus := events.NewBus()
	agg := report.NewAggregator()
	bus.SubscribeSync(nd.Handle)
	bus.SubscribeSync(agg.Handle)

	dets := registry.All()
	order := make([]string, len(dets))
	for i, d := range dets {
		order[i] = d.Domain()
	}
	var tui *live.TUI
	summaryOut := stdout
	switch {
	case g.Quiet:
	case o.liveFormat == "ndjson":
		bus.SubscribeSync(live.NewNDJSON(stdout).Handle)
		summaryOut = stderr
	case o.liveFormat == "text" || g.Plain || !isTTY(os.Stdout):
		bus.SubscribeSync(live.NewPlain(stdout, false).Handle)
	default:
		tui = live.NewTUI(stdout, order, g.NoColor)
		tui.Start()
		bus.SubscribeAsync(tui.Handle, 4096)
	}

	scanID := newScanID()
	var dbVer *string
	if dbInfo != nil {
		v := dbInfo.Version
		dbVer = &v
	}
	enabledList := []string{}
	for _, d := range rs.AllDomains {
		if enabled[d] {
			enabledList = append(enabledList, d)
		}
	}
	bus.Publish(events.Event{Type: events.ScanStarted, ScanID: scanID, HostID: host.HostID, ToolVersion: version, DomainList: enabledList, Privilege: host.Privilege, VulnDBVersion: dbVer})
	for _, pw := range preWarnings {
		bus.Publish(events.Event{Type: events.Warning, Code: pw.Code, Message: pw.Message})
	}
	if dbWarn != nil {
		bus.Publish(events.Event{Type: events.Warning, Code: dbWarn.Code, Message: dbWarn.Message})
	}

	// Progreso global (specs/003, US1): pesos aprendidos del análisis anterior de este host.
	est := progress.New(enabledList, report.Previous(dataDir, host.HostID))
	bus.SetProgressDecorator(est.Decorate)

	hbCtx, hbCancel := context.WithCancel(ctx)
	hbDone := make(chan struct{})
	go func() { bus.Heartbeat(hbCtx, time.Second); close(hbDone) }()
	timeouts := map[string]time.Duration{rs.DomainMalware: 2 * o.timeout}
	res := engine.Run(ctx, env, dets, bus, engine.Options{
		Enabled: enabled, Concurrency: 2, CPUs: o.cpus, DefaultTimeout: o.timeout, Timeouts: timeouts,
		NoTimeout: map[string]bool{rs.DomainMalware: env.Options.FullDisk}, LiveMinSeverity: o.liveMinSeverity,
	})
	hbCancel()
	<-hbDone // join: tras cancelar, ningún Publish del heartbeat sigue en vuelo cuando se llama a
	// bus.Close() más abajo (evita el race "send on closed channel" al final del análisis).
	est.Finish()
	bus.Publish(events.Event{Type: events.Progress}) // último progress: 100 %
	fin := time.Now()

	domains, skipped := engine.ApplyPrivilege(res.Domains, env.Skipped(), host.Privilege)
	rh := host.Report()
	rh.EOL = patchlevel.HostEOL(env)
	r := agg.Build(report.Meta{
		ScanID: scanID, Tool: rs.Tool{Name: "server-analytic", Version: version, Flavor: Flavor, Commit: commit},
		Host: rh, StartedAt: start, FinishedAt: &fin, Status: res.Status, Privilege: host.Privilege,
		Skipped: skipped, VulnDB: dbInfo, Domains: domains, Components: componentsWithVulns(agg.Findings()),
		Options: rs.Options{DomainsEnabled: enabledList, FullDisk: env.Options.FullDisk, LiveMinSeverity: o.liveMinSeverity, CPUs: o.cpus},
	})
	if res.Status == rs.ScanInterrupted {
		r.FinishedAt = nil
	}
	// Marcas del operador (spec 008, FR-019): los hallazgos marcados pasan a Info y salen del
	// plan; si el archivo cambió desde que se marcó, la marca deja de valer.
	applyOperatorMarks(r, dataDir, host.HostID)
	// spec 009 (US1/US2): en modo --update, reconcilia el proyecto del host contra el reporte
	// anterior, fija el estado incremental de cada hallazgo (new/still_open/resolved/regressed/
	// unverified) y agrega el punto de progreso. Debe ir antes del plan y el resumen para que el
	// plan solo muestre lo abierto + regresado (FR-005) y el resumen no cuente resueltos.
	if o.update {
		merged, pp := report.Reconcile(prevProject, r, fin)
		r.Findings = merged
		report.SortFindings(r.Findings)
		r.Summary = report.Summarize(r.Findings)
		if prevProject != nil {
			r.ProgressHistory = prevProject.ProgressHistory
		}
		r.ProgressHistory = append(r.ProgressHistory, pp)
	}
	// spec 012: confianza + evidencia por incidente (malware; la de vulnerabilidades la fija su
	// detector). Determinista, sin IA.
	findings.Annotate(r.Findings)
	// spec 011 US3: correlación de caminos de ataque por reglas deterministas sobre los hallazgos
	// finales (sin IA, sin red). Pone primero el riesgo encadenado (FR-007/FR-009).
	r.AttackPaths = findings.Correlate(r.Findings)
	// El plan va antes de applyDiff: así la copia del historial lo incluye y el próximo análisis
	// puede recapitular (US4).
	r.FixPlan = buildFixPlan(r, env, host, outDir, dataDir)
	applyDiff(w, g, r, o.noDiff)

	writeErr := writeReports(w, scanDir, r, formats, env, host)
	// spec 009 (FR-009/SC-007): en modo --update, el staging se intercambia por la carpeta final
	// solo si la escritura fue exitosa y el análisis no se interrumpió. Si se interrumpió, el
	// proyecto anterior queda intacto y se descarta el staging.
	finalDir := scanDir
	if o.update {
		switch {
		case r.Status == rs.ScanInterrupted:
			_ = w.RemoveAll(scanDir)
			finalDir = projectFinalDir
		case writeErr == nil:
			if err := swapProject(w, scanDir, projectFinalDir); err != nil {
				writeErr = err
			} else {
				finalDir = projectFinalDir
			}
		}
	}
	reportPath := filepath.Join(finalDir, "report.json")
	bus.Publish(events.Event{Type: events.ScanFinished, Status: r.Status, ExitCode: r.Summary.ExitCode, ReportPath: &reportPath})
	bus.Close()
	_ = nd.Close()
	if tui != nil {
		tui.Stop()
	}
	// El resumen final se muestra siempre: --quiet solo oculta lo de antes ("muestra solo el
	// resumen final", contracts/cli.md).
	live.PrintSummary(summaryOut, r, finalDir)
	if writeErr != nil {
		return &ExitError{Code: ExitRuntime, Err: writeErr}
	}
	if r.Summary.ExitCode > 0 {
		return &ExitError{Code: r.Summary.ExitCode}
	}
	return nil
}

func writeReports(w *outfs.Writer, dir string, r *rs.Report, formats map[string]bool, env *detectors.Env, host platform.Host) error {
	if err := report.WriteJSON(w, filepath.Join(dir, "report.json"), r); err != nil {
		return err
	}
	view := report.BuildView(r, planner)
	if formats["html"] {
		if b, err := report.HTML(view); err == nil {
			if err := w.WriteFileAtomic(filepath.Join(dir, "report.html"), b); err != nil {
				return err
			}
		} else {
			return err
		}
	}
	if formats["md"] {
		if b, err := report.Markdown(view); err == nil {
			if err := w.WriteFileAtomic(filepath.Join(dir, "report.md"), b); err != nil {
				return err
			}
		} else {
			return err
		}
	}
	if formats["sbom"] {
		inv, _ := env.Inventory.Get(context.Background())
		if b, err := report.SBOM(r.Host, version, inv); err == nil {
			if err := w.WriteFileAtomic(filepath.Join(dir, "sbom.cdx.json"), b); err != nil {
				return err
			}
		}
	}
	_ = host
	return nil
}

// componentsWithVulns extrae los componentes con vulnerabilidades de los hallazgos.
func componentsWithVulns(fs []rs.Finding) []rs.Component {
	byKey := map[string]*rs.Component{}
	for _, f := range fs {
		if f.Domain != rs.DomainOSPackages && f.Domain != rs.DomainAppDependencies {
			continue
		}
		c, ok := f.Evidence["component"].(map[string]any)
		if !ok {
			continue
		}
		name, _ := c["name"].(string)
		ver, _ := c["version"].(string)
		eco, _ := c["ecosystem"].(string)
		purl, _ := c["purl"].(string)
		loc, _ := c["location"].(string)
		k := eco + "|" + name + "|" + ver + "|" + loc
		comp, ok := byKey[k]
		if !ok {
			src := "os"
			if f.Domain == rs.DomainAppDependencies {
				src = "app"
			}
			comp = &rs.Component{Name: name, Version: ver, Ecosystem: eco, PURL: purl, Source: src}
			if loc != "" {
				comp.Locations = []string{loc}
			}
			byKey[k] = comp
		}
		comp.VulnIDs = append(comp.VulnIDs, f.VulnIDs...)
	}
	out := make([]rs.Component, 0, len(byKey))
	for _, c := range byKey {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// swapProject intercambia la carpeta de staging por la carpeta final del proyecto. El proyecto
// anterior permanece legible hasta el intercambio: se aparta a un respaldo, se mueve el staging
// a su lugar y recién entonces se borra el respaldo. Si algo falla, se intenta restaurar el
// proyecto anterior (spec 009, FR-009/SC-007).
func swapProject(w *outfs.Writer, staging, final string) error {
	bak := final + ".bak"
	_ = w.RemoveAll(bak)
	hadFinal := false
	if _, err := os.Stat(final); err == nil {
		hadFinal = true
		if err := w.Rename(final, bak); err != nil {
			return err
		}
	}
	if err := w.Rename(staging, final); err != nil {
		if hadFinal {
			_ = w.Rename(bak, final) // restaura el proyecto anterior
		}
		return err
	}
	_ = w.RemoveAll(bak)
	return nil
}

// shortID devuelve un prefijo legible de un host_id para los mensajes.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func sanitize(s string) string {
	if s == "" {
		return "host"
	}
	return strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ':' || r == ' ' {
			return '_'
		}
		return r
	}, s)
}

var _ = io.Discard

// applyOperatorMarks aplica las marcas del operador de este equipo a los hallazgos y recalcula
// el resumen. Un archivo de marcas dañado se ignora con un aviso (nunca detiene el análisis).
func applyOperatorMarks(r *rs.Report, dataDir, hostID string) {
	ms, err := marks.Store{Path: marks.Path(dataDir)}.Load()
	if err != nil {
		r.Warnings = append(r.Warnings, rs.Warning{Code: "operator_marks", Message: "No se pudieron leer las marcas del operador: " + err.Error()})
		return
	}
	applied, expired := marks.Apply(r.Findings, hostID, ms)
	if applied == 0 && expired == 0 {
		return
	}
	r.Summary = report.Summarize(r.Findings)
	if expired > 0 {
		r.Warnings = append(r.Warnings, rs.Warning{Code: "operator_marks_expired",
			Message: fmt.Sprintf("%d marcas del operador dejaron de valer porque el archivo cambió desde que se marcó.", expired)})
	}
}
