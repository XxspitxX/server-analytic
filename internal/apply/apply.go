package apply

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"server-analytic/internal/inventory"
	"server-analytic/internal/outfs"
	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
	"server-analytic/pkg/reportschema/fixplan"
)

// Resultados de un intento.
const (
	OutcomeApplied   = "applied"
	OutcomeFailed    = "failed"
	OutcomeCancelled = "cancelled"
	OutcomeRefused   = "refused"
	// Sesión paso a paso.
	OutcomeCompleted   = "completed"
	OutcomeStopped     = "stopped"
	OutcomeInterrupted = "interrupted"
)

// Executor ejecuta un comando (argv, sin shell) mostrando su salida en vivo.
type Executor interface {
	Run(ctx context.Context, argv []string, out io.Writer) (exitCode int, tail string, err error)
}

// Config es el entorno de una sesión Apply. Todo es inyectable para las pruebas.
type Config struct {
	Family      string // familia de remediación: debian, rhel, ..., darwin, windows
	OSFamily    string
	Inventory   *inventory.Result
	DataDir     string
	ToolDirs    []string
	Writer      *outfs.Writer
	NoApply     bool
	Getenv      func(string) string
	ExeDir      string
	PolicyFiles []string
	IsTTY       func() bool
	IsAdmin     func() bool
	Exec        Executor
	LookPath    func(string) (string, error)
	Reinventory func(context.Context) (*inventory.Result, error)
	Rescan      func(ctx context.Context, domains []string) (map[string]bool, error)
	// Where devuelve la ubicación de un hallazgo por su huella (spec 007: "Not resolved: still
	// vulnerable at …"). nil = no se informa la ubicación.
	Where  func(fingerprint string) string
	User   string
	HostID string
	ScanID string
	Now    func() time.Time
	// Verified sobrescribe VerifiedFamilies (pruebas).
	Verified map[string]bool
	// Shell abre la shell del operador en los pasos "do it myself" (nil = no se abre).
	Shell ShellRunner
	// Copy copia un comando al portapapeles (OSC 52 en la CLI; nil = no se copia).
	Copy func(string)
	// ShellActive avisa cuándo la shell del operador está abierta (true) y cuándo se cerró
	// (false): mientras tanto Ctrl+C es del operador y no interrumpe la sesión.
	ShellActive func(active bool)
}

// Result resume un intento. Code sigue contracts/cli-fix.md: 0 aplicado y todo resuelto,
// 1 aplicado con hallazgos pendientes, 2 fallido, 3 cancelado, 10 rechazado.
type Result struct {
	Outcome  string
	Code     int
	Resolved int
	Total    int
	Message  string
}

// Session aplica soluciones de a una.
type Session struct {
	cfg Config
}

// SetShellActive instala el aviso de shell abierta (Config.ShellActive) después de crear la
// sesión: la CLI lo conecta a su manejo de señales.
func (s *Session) SetShellActive(f func(active bool)) { s.cfg.ShellActive = f }

// New crea una sesión.
func New(cfg Config) *Session {
	if cfg.Getenv == nil {
		cfg.Getenv = os.Getenv
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Verified == nil {
		cfg.Verified = fixplan.VerifiedFamilies
	}
	return &Session{cfg: cfg}
}

func (s *Session) applyable(fx rs.Fix) (bool, string) {
	if fx.Action == rs.FixQuarantine {
		return true, ""
	}
	if !fixplan.Implemented(fx.Action, s.cfg.Family) || !s.cfg.Verified[s.cfg.Family] {
		if fx.GuideOnlyReason != "" {
			return false, "Guide only: " + fx.GuideOnlyReason
		}
		return false, "Guide only: apply is not available for this system yet"
	}
	return true, ""
}

// disabled devuelve el motivo si Apply está deshabilitado (salvaguarda 10).
func (s *Session) disabled() string {
	switch {
	case s.cfg.NoApply:
		return "Apply is disabled for this session (--no-apply). Use the steps above."
	case s.cfg.Getenv("SA_NO_APPLY") == "1":
		return "Apply is disabled on this machine (SA_NO_APPLY=1). Use the steps above."
	}
	if s.cfg.ExeDir != "" {
		for _, d := range []string{s.cfg.ExeDir, filepath.Dir(s.cfg.ExeDir)} {
			if _, err := os.Stat(filepath.Join(d, "no-apply")); err == nil {
				return "Apply is disabled for this package (no-apply file). Use the steps above."
			}
		}
	}
	for _, p := range s.cfg.PolicyFiles {
		if _, err := os.Stat(p); err == nil {
			return "Apply is disabled on this machine by policy (" + p + "). Use the steps above."
		}
	}
	return ""
}

// Enabled indica si la solución se puede aplicar ahora y, si no, por qué.
func (s *Session) Enabled(fx rs.Fix) (bool, string) {
	if why := s.disabled(); why != "" {
		return false, why
	}
	if ok, why := s.applyable(fx); !ok {
		return false, why
	}
	if s.cfg.IsTTY != nil && !s.cfg.IsTTY() {
		return false, "Apply needs an interactive terminal."
	}
	if fx.RequiresAdmin && s.cfg.IsAdmin != nil && !s.cfg.IsAdmin() {
		return false, "Apply needs administrator rights: run with sudo / as Administrator"
	}
	return true, ""
}

// steps arma los comandos de la solución, con la validación de la salvaguarda 5.
func (s *Session) steps(fx rs.Fix) ([]Step, error) {
	switch fx.Action {
	case rs.FixUpgrade, rs.FixReinstall:
		if err := ValidatePackage(fx.Target.Name, s.cfg.Inventory); err != nil {
			return nil, err
		}
		return packageSteps(fx.Action, s.cfg.Family, fx.Target.Name, s.cfg.LookPath)
	case rs.FixQuarantine:
		for _, p := range fx.Target.Paths {
			if err := ValidateQuarantinePath(p, s.cfg.ToolDirs); err != nil {
				return nil, err
			}
		}
		return nil, nil // implementada en Go, sin comandos externos
	}
	return nil, ErrGuideOnly
}

// Preview devuelve los comandos exactos y las advertencias de impacto (salvaguarda 3 y 9).
func (s *Session) Preview(fx rs.Fix) ([]string, []string, error) {
	if ok, why := s.applyable(fx); !ok {
		return nil, nil, errors.New(why)
	}
	st, err := s.steps(fx)
	if err != nil {
		return nil, nil, err
	}
	var cmds, warns []string
	for _, x := range st {
		cmds = append(cmds, strings.Join(x.Argv, " "))
	}
	if fx.Action == rs.FixQuarantine {
		for _, p := range fx.Target.Paths {
			cmds = append(cmds, "move to quarantine: "+p+" -> "+filepath.Join(s.cfg.DataDir, "quarantine", "<sha256>.bin"))
		}
	}
	warns = impactWarnings(fx)
	return cmds, warns, nil
}

// impactWarnings son las advertencias de impacto de la salvaguarda 9. No dependen de que Apply
// esté habilitado: la sesión paso a paso también las muestra en los pasos manuales.
func impactWarnings(fx rs.Fix) []string {
	var warns []string
	if fx.Action == rs.FixQuarantine && len(fx.Target.Paths) > 10 {
		warns = append(warns, fmt.Sprintf("%d files will be moved to quarantine; programs that use them may stop working.", len(fx.Target.Paths)))
	}
	if (fx.Action == rs.FixUpgrade || fx.Action == rs.FixReinstall) && isEssential(fx.Target.Name) {
		warns = append(warns, fx.Target.Name+" is an essential system package: plan a maintenance window; services or remote access may restart.")
	}
	return warns
}

// Apply aplica UNA solución. confirm debe ser exactamente el ID de la solución.
func (s *Session) Apply(ctx context.Context, fx rs.Fix, confirm string, out io.Writer) Result {
	a := Attempt{TS: s.cfg.Now().UTC().Format(time.RFC3339), User: s.cfg.User, HostID: s.cfg.HostID,
		ScanID: s.cfg.ScanID, FixID: fx.ID, Action: fx.Action, Mode: "apply", Steps: []StepResult{}}
	finish := func(r Result) Result {
		a.Outcome = r.Outcome
		if s.cfg.Writer != nil {
			if err := appendLog(s.cfg.Writer, s.cfg.DataDir, a); err != nil {
				fmt.Fprintf(out, "Warning: could not write the action log: %v\n", err)
			}
		}
		if r.Message != "" {
			fmt.Fprintln(out, r.Message)
		}
		return r
	}
	refuse := func(why string) Result {
		a.RefusedReason = why
		return finish(Result{Outcome: OutcomeRefused, Code: 10, Message: why})
	}

	// S10, S1, permisos y aplicabilidad.
	if ok, why := s.Enabled(fx); !ok {
		return refuse(why)
	}
	// S4/S5: comandos solo de acciones embebidas, con parámetros validados.
	steps, err := s.steps(fx)
	if err != nil {
		return refuse("Cannot apply " + fx.ID + ": " + err.Error())
	}
	// S3: confirmación escrita, exactamente el ID.
	if confirm != fx.ID {
		return finish(Result{Outcome: OutcomeCancelled, Code: 3, Message: "Cancelled: nothing was run."})
	}

	var before *inventory.Result
	if s.cfg.Reinventory != nil && (fx.Action == rs.FixUpgrade || fx.Action == rs.FixReinstall) {
		before = s.cfg.Inventory
	}
	// S6: en orden, deteniéndose ante el primer error.
	for i, st := range steps {
		fmt.Fprintf(out, "\n$ %s\n", strings.Join(st.Argv, " "))
		t0 := time.Now()
		code, tail, err := s.cfg.Exec.Run(ctx, st.Argv, out)
		a.Steps = append(a.Steps, StepResult{Argv: st.Argv, ExitCode: code, OutputTail: tail, DurationMS: time.Since(t0).Milliseconds()})
		if err != nil || code != 0 {
			msg := fmt.Sprintf("Step %d failed (exit %d). Stopped; nothing else was run.", i+1, code)
			if err != nil {
				msg = fmt.Sprintf("Step %d failed: %v. Stopped; nothing else was run.", i+1, err)
			}
			return finish(Result{Outcome: OutcomeFailed, Code: 2, Message: msg})
		}
	}
	if fx.Action == rs.FixQuarantine {
		if p, err := s.runQuarantine(fx, &a, out); err != nil {
			return finish(Result{Outcome: OutcomeFailed, Code: 2, Message: quarantineFailed(p, err) + " Stopped."})
		}
	}

	// S7: verificación y re-análisis de los dominios afectados (en memoria).
	return finish(s.finishFix(ctx, fx, before, &a, out))
}

// runQuarantine mueve los archivos de la solución a <data-dir>/quarantine (salvaguarda 9: no
// se borran) y los agrega al intento. Ante un error devuelve la ruta que falló.
func (s *Session) runQuarantine(fx rs.Fix, a *Attempt, out io.Writer) (string, error) {
	dir := filepath.Join(s.cfg.DataDir, "quarantine")
	done := map[string]bool{}
	for _, q := range a.Quarantine {
		done[q.OriginalPath] = true
	}
	for _, p := range fx.Target.Paths {
		if done[p] { // ya movido en un intento anterior de este mismo paso (reintento)
			if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		e, err := quarantineFile(p, dir, s.cfg.ToolDirs)
		if e.OriginalPath != "" {
			a.Quarantine = append(a.Quarantine, e)
		}
		if err != nil {
			return p, err
		}
		fmt.Fprintf(out, "Quarantined %s -> %s\n", p, e.StoredAs)
	}
	return "", nil
}

// quarantineFailed es el mensaje para el operador cuando falla la cuarentena de path.
func quarantineFailed(path string, err error) string {
	return "Quarantine failed for " + path + ": " + err.Error() + "."
}

// finishFix verifica la solución y re-analiza los dominios afectados (salvaguarda 7). Devuelve
// un Result con Outcome applied; la sesión paso a paso lo cambia por completed.
func (s *Session) finishFix(ctx context.Context, fx rs.Fix, before *inventory.Result, a *Attempt, out io.Writer) Result {
	v := s.verify(ctx, fx, before)
	a.Verification = &v
	state := "passed"
	if !v.Passed {
		state = "not passed"
	}
	fmt.Fprintf(out, "\nVerification: %s (%s)\n", state, v.Detail)
	r := Result{Outcome: OutcomeApplied, Total: len(fx.Fingerprints)}
	if s.cfg.Rescan != nil && len(fx.Domains) > 0 {
		fmt.Fprintf(out, "Re-scanning %s…\n", strings.Join(fx.Domains, ", "))
		present, err := s.cfg.Rescan(ctx, fx.Domains)
		if err != nil {
			fmt.Fprintf(out, "Re-scan failed: %v\n", err)
		} else {
			var still []string
			for _, fp := range fx.Fingerprints {
				if !present[fp] {
					r.Resolved++
				} else if s.cfg.Where != nil {
					if w := s.cfg.Where(fp); w != "" && !contains(still, w) {
						still = append(still, w)
					}
				}
			}
			a.Rescan = &Rescan{Resolved: r.Resolved, Total: r.Total, Domains: fx.Domains, StillAt: still}
			printStillAt(out, still)
		}
	}
	if r.Resolved == r.Total && v.Passed {
		r.Code = 0
	} else {
		r.Code = 1
	}
	r.Message = fmt.Sprintf("Resolved %d of %d findings. Logged to %s", r.Resolved, r.Total, logPath(s.cfg.DataDir))
	return r
}

// maxStillAt es cuántas ubicaciones "no resueltas" se listan antes de resumir.
const maxStillAt = 5

// printStillAt lista las ubicaciones que siguen vulnerables después del nuevo análisis
// (spec 007, FR-016). Mensajes del flujo de corrección en inglés (constitución 2.2.1).
func printStillAt(out io.Writer, still []string) {
	if len(still) == 0 {
		return
	}
	fmt.Fprintln(out, "Not resolved: still vulnerable at")
	for i, w := range still {
		if i == maxStillAt {
			fmt.Fprintf(out, "  and %d more\n", len(still)-maxStillAt)
			break
		}
		fmt.Fprintln(out, "  "+w)
	}
}

func contains(s []string, x string) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}

func (s *Session) verify(ctx context.Context, fx rs.Fix, before *inventory.Result) Verification {
	switch fx.Action {
	case rs.FixQuarantine:
		for _, p := range fx.Target.Paths {
			if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
				return Verification{Passed: false, Detail: p + " is still present"}
			}
		}
		return Verification{Passed: true, Detail: fmt.Sprintf("%d file(s) moved to quarantine", len(fx.Target.Paths))}
	case rs.FixUpgrade, rs.FixReinstall:
		if s.cfg.Reinventory == nil {
			return Verification{Passed: true, Detail: "commands finished without errors"}
		}
		after, err := s.cfg.Reinventory(ctx)
		if err != nil {
			return Verification{Passed: false, Detail: "cannot read the installed version: " + err.Error()}
		}
		oldV, newV := pkgVersion(before, fx.Target.Name), pkgVersion(after, fx.Target.Name)
		if newV == "" {
			return Verification{Passed: false, Detail: fx.Target.Name + " is no longer installed"}
		}
		if fx.Action == rs.FixReinstall {
			return Verification{Passed: true, Detail: fx.Target.Name + " " + newV + " reinstalled"}
		}
		if fx.ToVersion != nil {
			if c, ok := compareVersions(fx.Target.Ecosystem, newV, *fx.ToVersion); ok && c >= 0 {
				return Verification{Passed: true, Detail: fx.Target.Name + " " + newV + " installed"}
			}
			return Verification{Passed: false, Detail: fmt.Sprintf("%s %s installed; %s or later is needed (the repositories may not have it yet)", fx.Target.Name, newV, *fx.ToVersion)}
		}
		if newV != oldV {
			return Verification{Passed: true, Detail: fx.Target.Name + " " + oldV + " -> " + newV}
		}
		return Verification{Passed: false, Detail: fx.Target.Name + " is still " + newV}
	}
	return Verification{Passed: true, Detail: "done"}
}

// compareVersions compara con las reglas del ecosistema del paquete (dpkg, rpm, apk…); si el
// ecosistema no se conoce o no las entiende, por segmentos.
func compareVersions(eco, a, b string) (int, bool) {
	if c, ok := vulndb.CompareVersions(eco, a, b); ok {
		return c, true
	}
	return fixplan.CompareVersions(a, b)
}

// pkgVersion devuelve la versión instalada del paquete. Si hay varias instaladas (por ejemplo
// varios kernels en RHEL), la mayor.
func pkgVersion(inv *inventory.Result, name string) string {
	if inv == nil {
		return ""
	}
	best, eco := "", ""
	for _, c := range inv.OS {
		if c.Name != name {
			continue
		}
		if best == "" {
			best, eco = c.Version, c.Ecosystem
			continue
		}
		if cmp, ok := compareVersions(eco, c.Version, best); ok && cmp > 0 {
			best = c.Version
		}
	}
	return best
}
