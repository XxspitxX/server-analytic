package apply

// Sesión "resolve step by step" (constitución v2.2.1: IV "Resolución guiada paso a paso" y III
// "Modo paso a paso"; specs/005-step-by-step-resolve).
//
// Reglas que este archivo garantiza:
//   - solo los pasos run (acciones tipadas de Apply: argv validado o la cuarentena en Go) los
//     ejecuta la herramienta, y cada uno exige su propia confirmación ("y", nunca Enter);
//   - los comandos de texto de las guías son líneas de shell con datos del sistema analizado:
//     NUNCA se ejecutan; para esos pasos se abre la shell del propio operador (shell.go) sin
//     escribir nada en ella;
//   - antes de la confirmación escrita del ID se muestra la lista exacta de pasos (S3);
//   - cada paso decidido queda en el registro de acciones (S8) y un fallo detiene la sesión
//     hasta que el operador decide (S6).

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"server-analytic/internal/inventory"
	rs "server-analytic/pkg/reportschema"
)

// StepKind es el tipo de un paso.
type StepKind string

// Tipos de paso (data-model StepItem.kind).
const (
	KindRun    StepKind = "run"    // acción tipada de Apply: la herramienta puede ejecutarla
	KindManual StepKind = "manual" // comando de texto: lo ejecuta el operador, nunca la herramienta
	KindInfo   StepKind = "info"   // paso de guía sin comando: se lee y se continúa
)

// StepStatus es el estado de un paso.
type StepStatus string

// Estados de un paso: pending → done | done_manually | skipped | failed.
const (
	StatusPending      StepStatus = "pending"
	StatusDone         StepStatus = "done"
	StatusDoneManually StepStatus = "done_manually"
	StatusSkipped      StepStatus = "skipped"
	StatusFailed       StepStatus = "failed"
)

// StepItem es un paso de la sesión (data-model.md).
type StepItem struct {
	// Index va de 1 a N.
	Index int
	Kind  StepKind
	// Description es qué hace el paso (en español: de la acción o de la plantilla).
	Description string
	// Why es la nota del paso en la plantilla (opcional).
	Why string
	// Command es el texto a mostrar: el argv unido para run, el comando de la plantilla para
	// manual, vacío para info. En el paso run de cuarentena: "move to quarantine: <ruta> …"
	// (no es un comando de shell).
	Command string
	// Argv solo existe en run de paquetes: el argv exacto, con el binario en ruta absoluta.
	// Vacío en la cuarentena.
	Argv []string
	// Internal es true solo en la cuarentena: el paso se ejecuta en Go (runQuarantine) y su
	// comando se muestra sin "$".
	Internal bool
	// Warning es la advertencia de impacto (salvaguarda 9), si corresponde.
	Warning string
	// Status: pending → done | done_manually | skipped | failed.
	Status StepStatus
	// Previous es el estado del mismo paso en la sesión anterior, si existe.
	Previous string
}

// stepResultOf convierte un paso decidido en su línea del registro.
func stepResultOf(it StepItem) StepResult {
	return StepResult{Argv: it.Argv, Kind: string(it.Kind), Status: string(it.Status),
		Description: it.Description, Command: it.Command}
}

// BuildSteps arma los pasos de una solución (research R2):
//
//  1. los pasos run, de las acciones tipadas de Apply, si la solución se puede aplicar aquí;
//  2. los pasos de la guía del hallazgo representativo: manual si tienen comando, info si no;
//  3. la fusión: se oculta un paso de guía equivalente a un paso de la acción, y los pasos de
//     la acción ocupan el lugar del primero que se ocultó (o van primero si no hubo ninguno).
//
// La fusión solo OCULTA pasos de guía: nunca convierte un texto de guía en un paso ejecutable.
// Sin Apply (deshabilitado, sin privilegios o familia no verificada) los pasos de paquete se
// muestran como manual con su comando real; la cuarentena (en Go, sin comando) no genera paso
// de acción y se conserva el paso mv/Move-Item de la guía (R6).
//
// Devuelve también el motivo por el que la herramienta no puede ejecutar pasos ("" si puede).
func (s *Session) BuildSteps(fx rs.Fix, rep *rs.Finding) ([]StepItem, string) {
	enabled, reason := s.Enabled(fx)
	var action []StepItem
	switch fx.Action {
	case rs.FixUpgrade, rs.FixReinstall:
		st, err := s.steps(fx)
		if err != nil {
			if reason == "" || enabled {
				reason = "Cannot use the tool's own action for " + fx.ID + ": " + err.Error()
			}
			enabled = false
			break
		}
		kind := KindRun
		if !enabled {
			kind = KindManual
		}
		for _, x := range st {
			it := StepItem{Kind: kind, Description: s.actionDescription(fx, x.Argv), Command: strings.Join(x.Argv, " ")}
			if kind == KindRun {
				it.Argv = append([]string(nil), x.Argv...)
			} else if s.needsSudo() {
				it.Command = "sudo " + it.Command
			}
			action = append(action, it)
		}
	case rs.FixQuarantine:
		if _, err := s.steps(fx); err != nil {
			if reason == "" || enabled {
				reason = "Cannot use the tool's own action for " + fx.ID + ": " + err.Error()
			}
			enabled = false
			break
		}
		if enabled {
			action = append(action, StepItem{Kind: KindRun, Internal: true,
				Description: fmt.Sprintf("Mover %d archivo(s) a cuarentena (no se borran).", len(fx.Target.Paths)),
				Command:     "move to quarantine: " + strings.Join(fx.Target.Paths, ", ")})
		}
	}
	if enabled {
		reason = ""
	}

	// Los pasos de la acción ocupan el lugar del primer paso de guía equivalente (así la
	// cuarentena queda después de "quitar permisos", como en la guía); si no hay ninguno, van
	// primero.
	var guide []StepItem
	at := -1
	if rep != nil && rep.Remediation != nil {
		for _, g := range rep.Remediation.Steps {
			it := StepItem{Kind: KindInfo, Description: g.Description}
			if g.Command != nil && strings.TrimSpace(*g.Command) != "" {
				it.Kind, it.Command = KindManual, *g.Command
			}
			if g.Notes != nil {
				it.Why = *g.Notes
			}
			if len(action) > 0 && it.Kind == KindManual && equivalentToAction(fx, it.Command, action) {
				if at < 0 {
					at = len(guide)
				}
				continue // fusión: la acción ya hace lo mismo (solo se oculta)
			}
			guide = append(guide, it)
		}
	}
	if at < 0 {
		at = 0
	}

	items := make([]StepItem, 0, len(action)+len(guide))
	items = append(items, guide[:at]...)
	items = append(items, action...)
	items = append(items, guide[at:]...)
	if w := strings.Join(impactWarnings(fx), " "); w != "" && len(items) > 0 {
		target := 0
		switch {
		case len(action) > 0:
			target = at + len(action) - 1 // el paso del paquete o el de cuarentena
		case fx.Action == rs.FixQuarantine:
			for i, it := range items {
				if it.Kind == KindManual && movesFile(it.Command) {
					target = i
					break
				}
			}
		default: // paquete sin pasos de la acción: el paso de la guía que lo instala
			for i, it := range items {
				if it.Kind == KindManual && equivalentToAction(fx, it.Command, nil) {
					target = i
					break
				}
			}
		}
		items[target].Warning = w
	}
	for i := range items {
		items[i].Index = i + 1
		items[i].Status = StatusPending
	}
	return items, strings.TrimSuffix(reason, " Use the steps above.")
}

// StepsPreview devuelve una línea por paso, para mostrar la lista exacta antes de la
// confirmación escrita (S3).
func (s *Session) StepsPreview(fx rs.Fix, rep *rs.Finding) []string {
	items, _ := s.BuildSteps(fx, rep)
	return previewLines(items)
}

func previewLines(items []StepItem) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		var l string
		switch {
		case it.Kind == KindInfo:
			l = fmt.Sprintf("%d. %-7s %s", it.Index, it.Kind, it.Description)
		case it.Internal:
			l = fmt.Sprintf("%d. %-7s %s", it.Index, it.Kind, it.Command)
		default:
			l = fmt.Sprintf("%d. %-7s $ %s", it.Index, it.Kind, it.Command)
		}
		if it.Previous != "" {
			l += "  (previous session: " + strings.ReplaceAll(it.Previous, "_", " ") + ")"
		}
		out = append(out, l)
	}
	return out
}

func (s *Session) actionDescription(fx rs.Fix, argv []string) string {
	if len(argv) == 2 && argv[1] == "update" {
		return "Actualizar el índice de paquetes."
	}
	if fx.Action == rs.FixReinstall {
		return "Reinstalar " + fx.Target.Name + " desde los repositorios."
	}
	if fx.ToVersion != nil && *fx.ToVersion != "" {
		return "Actualizar " + fx.Target.Name + " a la versión corregida (" + *fx.ToVersion + ")."
	}
	return "Actualizar " + fx.Target.Name + " a la versión corregida."
}

// needsSudo indica si un comando de paquete mostrado como manual necesita "sudo": el operador
// lo ejecuta en su shell, con los privilegios de esta sesión.
func (s *Session) needsSudo() bool {
	if s.cfg.OSFamily == "windows" || s.cfg.OSFamily == "darwin" || s.cfg.Family == "darwin" {
		return false // winget no usa sudo; Homebrew se niega a correr como root
	}
	return s.cfg.IsAdmin != nil && !s.cfg.IsAdmin()
}

// tokens separa un comando de guía en palabras (espacios y metacaracteres de shell).
func tokens(cmd string) []string {
	return strings.FieldsFunc(cmd, func(r rune) bool {
		return r == ' ' || r == '\t' || strings.ContainsRune(";&|()'\"<>`", r)
	})
}

var pkgManagers = map[string]bool{"apt-get": true, "apt": true, "dnf": true, "yum": true, "zypper": true,
	"apk": true, "pacman": true, "brew": true, "winget": true}
var pkgVerbs = map[string]bool{"install": true, "upgrade": true, "reinstall": true, "update": true,
	"fix": true, "add": true, "full-upgrade": true, "dist-upgrade": true, "in": true, "up": true}

// equivalentToAction indica si un comando de guía hace lo mismo que los pasos de la acción
// (research R2). Solo decide qué paso de guía se OCULTA.
func equivalentToAction(fx rs.Fix, cmd string, action []StepItem) bool {
	t := tokens(cmd)
	if fx.Action == rs.FixQuarantine {
		return movesFile(cmd)
	}
	// El paquete cuenta solo después del verbo del gestor: así funciona también cuando el
	// paquete es el propio gestor ("apt-get install --only-upgrade apt").
	mgr, verb, pkg := false, false, false
	for _, w := range t {
		base := w
		if j := strings.LastIndexAny(w, "/\\"); j >= 0 {
			base = w[j+1:]
		}
		switch {
		case verb && w == fx.Target.Name:
			pkg = true
		case mgr && (pkgVerbs[w] || strings.HasPrefix(w, "-S")):
			verb = true
		case pkgManagers[base]:
			mgr = true
		}
	}
	if mgr && verb && pkg {
		return true
	}
	// Solo la actualización del índice ("sudo apt-get update"), si la acción también la hace.
	hasIndex := false
	for _, a := range action {
		if len(a.Argv) == 2 && a.Argv[1] == "update" || strings.HasSuffix(a.Command, " update") {
			hasIndex = true
		}
	}
	if !hasIndex || !mgr {
		return false
	}
	for _, w := range t {
		switch w {
		case "sudo", "apt-get", "apt", "apk", "update", "-y", "-q", "-qq":
		default:
			return false
		}
	}
	return true
}

func movesFile(cmd string) bool {
	for _, w := range tokens(cmd) {
		if w == "mv" || strings.EqualFold(w, "Move-Item") {
			return true
		}
	}
	return false
}

// LineReader lee una respuesta del operador (internal/termio.Lines en producción): sin leer de
// más y con a lo sumo una lectura en curso.
type LineReader interface {
	ReadLine(ctx context.Context) (string, error)
}

// StepIO es la terminal de la sesión.
type StepIO struct {
	Lines LineReader
	Out   io.Writer
}

type stepEnd int

const (
	endNext stepEnd = iota
	endStop
	endStopFailed
	endInterrupted
)

type stepRunner struct {
	s     *Session
	ctx   context.Context
	fx    rs.Fix
	io    StepIO
	a     *Attempt
	n     int
	items []StepItem
	res   []*StepResult
}

// RunSteps recorre la solución paso a paso. preConfirmed indica que el ID ya se escribió en la
// vista fix (después de ver la misma lista de pasos); la lista se vuelve a mostrar igual.
//
// Códigos (contracts/cli-steps.md): 0 completada y todo resuelto, 1 completada con hallazgos
// pendientes, 2 un paso falló y el operador detuvo la sesión, 3 cancelada o detenida,
// 10 rechazada, 130 interrumpida.
func (s *Session) RunSteps(ctx context.Context, fx rs.Fix, rep *rs.Finding, preConfirmed bool, sio StepIO) Result {
	out := sio.Out
	a := Attempt{TS: s.cfg.Now().UTC().Format(time.RFC3339), User: s.cfg.User, HostID: s.cfg.HostID,
		ScanID: s.cfg.ScanID, FixID: fx.ID, Action: fx.Action, Mode: "steps", Steps: []StepResult{}}
	r := &stepRunner{s: s, ctx: ctx, fx: fx, io: sio, a: &a}
	finish := func(res Result) Result {
		a.Outcome = res.Outcome
		for _, x := range r.res {
			if x != nil {
				a.Steps = append(a.Steps, *x)
			}
		}
		if s.cfg.Writer != nil {
			if err := appendLog(s.cfg.Writer, s.cfg.DataDir, a); err != nil {
				fmt.Fprintf(out, "Warning: could not write the action log: %v\n", err)
			}
		}
		if res.Message != "" {
			fmt.Fprintln(out, res.Message)
		}
		return res
	}

	// S1: operador presente, en una terminal interactiva.
	if s.cfg.IsTTY != nil && !s.cfg.IsTTY() {
		a.RefusedReason = "Step by step needs an interactive terminal."
		return finish(Result{Outcome: OutcomeRefused, Code: 10, Message: a.RefusedReason})
	}
	items, reason := s.BuildSteps(fx, rep)
	if len(items) == 0 {
		a.RefusedReason = "There are no steps for " + fx.ID + "."
		return finish(Result{Outcome: OutcomeRefused, Code: 10, Message: a.RefusedReason})
	}
	if prev := lastStepsAttempt(s.cfg.DataDir, fx.ID); prev != nil {
		seen := map[string]string{}
		for _, st := range prev.Steps {
			seen[st.Kind+"\x00"+st.Description] = st.Status
		}
		for i := range items {
			if st, ok := seen[string(items[i].Kind)+"\x00"+items[i].Description]; ok {
				items[i].Previous = st
			}
		}
	}
	r.items, r.n = items, len(items)
	r.res = make([]*StepResult, len(items))

	fmt.Fprintf(out, "Resolve %s · %s · %d findings\n", fx.ID, fx.Title, len(fx.Fingerprints))
	if rep != nil && rep.Risk != "" {
		fmt.Fprintln(out, "Risk: "+rep.Risk)
	}
	if reason == "" {
		as := s.cfg.User
		if as == "" {
			as = "the current user"
		}
		fmt.Fprintf(out, "Running steps from the tool: enabled (as %s)\n", as)
	} else {
		fmt.Fprintf(out, "Running steps from the tool is disabled: %s You can still do every step yourself.\n", withPeriod(reason))
	}
	// S3: la lista exacta de pasos, antes de la confirmación escrita.
	fmt.Fprintf(out, "\nSteps (%d):\n", len(items))
	for _, l := range previewLines(items) {
		fmt.Fprintln(out, "  "+l)
	}
	if !preConfirmed {
		line, err := r.ask(fmt.Sprintf("\nType %s to start (anything else cancels): ", fx.ID))
		if err != nil {
			return finish(r.interrupted())
		}
		if line != fx.ID {
			return finish(Result{Outcome: OutcomeCancelled, Code: 3, Message: "Cancelled: nothing was run."})
		}
	}

	var before *inventory.Result
	if fx.Action == rs.FixUpgrade || fx.Action == rs.FixReinstall {
		before = s.cfg.Inventory // también si el paso se hizo a mano o se saltó
	}
	for i := range r.items {
		switch r.step(i) {
		case endStop:
			return finish(r.closing(OutcomeStopped, 3, fmt.Sprintf("Stopped at step %d. Nothing else was run.", i+1)))
		case endStopFailed:
			return finish(r.closing(OutcomeStopped, 2, fmt.Sprintf("Stopped at step %d after a failure. Nothing else was run.", i+1)))
		case endInterrupted:
			return finish(r.interrupted())
		}
	}

	// S7: verificación y re-análisis de lo afectado.
	res := s.finishFix(ctx, fx, before, &a, out)
	res.Outcome = OutcomeCompleted
	res.Message = fmt.Sprintf("Resolved %d of %d findings.\n%s\nLogged to %s", res.Resolved, res.Total, r.summary(), logPath(s.cfg.DataDir))
	return finish(res)
}

func (r *stepRunner) interrupted() Result {
	return r.closing(OutcomeInterrupted, 130, "Interrupted. Nothing else was run.")
}

func (r *stepRunner) closing(outcome string, code int, msg string) Result {
	return Result{Outcome: outcome, Code: code, Total: len(r.fx.Fingerprints),
		Message: "\n" + msg + "\n" + r.summary() + "\nLogged to " + logPath(r.s.cfg.DataDir)}
}

// summary cuenta los pasos decididos (contracts/cli-steps.md).
func (r *stepRunner) summary() string {
	var run, manual, skipped, info, failed int
	for _, it := range r.items {
		switch {
		case it.Status == StatusDone && it.Kind == KindInfo:
			info++
		case it.Status == StatusDone:
			run++
		case it.Status == StatusDoneManually:
			manual++
		case it.Status == StatusSkipped:
			skipped++
		case it.Status == StatusFailed:
			failed++
		}
	}
	s := fmt.Sprintf("Summary: %d run · %d done manually · %d skipped · %d info", run, manual, skipped, info)
	if failed > 0 {
		s += fmt.Sprintf(" · %d failed", failed)
	}
	return s
}

// ask muestra un prompt y lee una línea. Error = interrupción (contexto cancelado o la
// terminal se cerró).
func (r *stepRunner) ask(prompt string) (string, error) {
	fmt.Fprint(r.io.Out, prompt)
	line, err := r.io.Lines.ReadLine(r.ctx)
	if err != nil {
		fmt.Fprintln(r.io.Out)
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (r *stepRunner) decide(i int, st StepStatus) {
	it := &r.items[i]
	it.Status = st
	if r.res[i] == nil {
		x := stepResultOf(*it)
		r.res[i] = &x
	}
	r.res[i].Status = string(st)
}

func (r *stepRunner) step(i int) stepEnd {
	it := &r.items[i]
	out := r.io.Out
	title := fmt.Sprintf("── Step %d of %d · %s ", it.Index, r.n, it.Kind)
	if pad := 52 - utf8.RuneCountInString(title); pad > 0 {
		title += strings.Repeat("─", pad)
	}
	fmt.Fprintln(out, "\n"+title)
	fmt.Fprintln(out, it.Description)
	if it.Command != "" {
		if it.Internal {
			fmt.Fprintln(out, "  "+it.Command)
		} else {
			fmt.Fprintln(out, "  $ "+it.Command)
		}
	}
	if it.Why != "" {
		fmt.Fprintln(out, "Note: "+it.Why)
	}
	if it.Warning != "" {
		fmt.Fprintln(out, "WARNING: "+it.Warning)
	}
	if it.Previous != "" {
		fmt.Fprintf(out, "(previous session: %s)\n", strings.ReplaceAll(it.Previous, "_", " "))
	}

	failed := false
	for {
		var prompt string
		switch {
		case it.Kind == KindInfo:
			prompt = "[c] continue  [q] stop > "
		case failed:
			prompt = "[r] retry  [m] do it myself  [s] skip  [q] stop > "
		case it.Kind == KindRun:
			prompt = "[r] run  [m] do it myself  [s] skip  [q] stop > "
		default:
			prompt = "[m] do it myself  [s] skip  [q] stop > "
		}
		ans, err := r.ask(prompt)
		if err != nil {
			return endInterrupted
		}
		switch {
		case ans == "q":
			if failed {
				return endStopFailed
			}
			return endStop
		case ans == "c" && it.Kind == KindInfo:
			r.decide(i, StatusDone)
			return endNext
		case ans == "s" && it.Kind != KindInfo:
			r.decide(i, StatusSkipped)
			fmt.Fprintf(out, "– Step %d skipped\n", it.Index)
			return endNext
		case ans == "r" && it.Kind == KindRun:
			ran, ok, end := r.runStep(i)
			if end != endNext {
				return end
			}
			if ok {
				return endNext
			}
			if ran {
				failed = true // solo un paso que corrió y falló; rechazar la confirmación no lo es
			}
		case ans == "m" && it.Kind != KindInfo:
			st, end := r.manual(i)
			if end != endNext {
				return end
			}
			if st != "" {
				r.decide(i, st)
				return endNext
			}
		}
		// Cualquier otra respuesta, incluido Enter, repite el prompt.
	}
}

// runStep pide la confirmación propia del paso y lo ejecuta. ran=false si el operador no
// confirmó con "y"; ok=false si no corrió o falló.
func (r *stepRunner) runStep(i int) (ran, ok bool, end stepEnd) {
	it := &r.items[i]
	out := r.io.Out
	ans, err := r.ask("Run this step? type y to confirm: ")
	if err != nil {
		return false, false, endInterrupted
	}
	if ans != "y" {
		return false, false, endNext
	}
	if r.ctx.Err() != nil {
		return false, false, endInterrupted
	}
	t0 := time.Now()
	var code int
	var tail string
	if it.Internal {
		if p, qerr := r.s.runQuarantine(r.fx, r.a, out); qerr != nil {
			code, err, tail = -1, errors.New(quarantineFailed(p, qerr)), ""
		}
	} else {
		code, tail, err = r.s.cfg.Exec.Run(r.ctx, it.Argv, out)
	}
	x := stepResultOf(*it)
	x.ExitCode, x.OutputTail, x.DurationMS = code, tail, time.Since(t0).Milliseconds()
	r.res[i] = &x
	if r.ctx.Err() != nil {
		r.decide(i, StatusFailed)
		return true, false, endInterrupted
	}
	if err != nil || code != 0 {
		r.decide(i, StatusFailed)
		if err != nil {
			fmt.Fprintf(out, "✗ Step %d failed: %v\n", it.Index, err)
		} else {
			fmt.Fprintf(out, "✗ Step %d failed (exit %d)\n", it.Index, code)
		}
		// La salida ya se vio en vivo: esto es un resumen para decidir.
		if t := lastLines(tail, 20); t != "" {
			fmt.Fprintln(out, "Last lines of the output:")
			fmt.Fprintln(out, t)
		}
		return true, false, endNext
	}
	r.decide(i, StatusDone)
	fmt.Fprintf(out, "✓ Step %d done\n", it.Index)
	return true, true, endNext
}

// manual abre la shell del operador (sin escribir nada en ella) y pregunta si el paso quedó
// hecho. Devuelve "" si el operador vuelve al paso.
func (r *stepRunner) manual(i int) (StepStatus, stepEnd) {
	it := &r.items[i]
	out := r.io.Out
	as := r.s.cfg.User
	if as == "" {
		as = "the current user"
	}
	if it.Internal {
		fmt.Fprintf(out, "── Your shell ── move these files out of their location yourself (do not delete them), then type `exit` to come back (runs as %s):\n", as)
		for _, p := range r.fx.Target.Paths {
			fmt.Fprintln(out, "  "+p)
		}
	} else {
		fmt.Fprintf(out, "── Your shell ── run the command below, then type `exit` to come back (runs as %s):\n", as)
		fmt.Fprintln(out, "  $ "+it.Command)
		if r.s.cfg.Copy != nil {
			r.s.cfg.Copy(it.Command)
			fmt.Fprintln(out, "(copied to the clipboard, if your terminal supports it)")
		}
	}
	if r.ctx.Err() != nil {
		return "", endInterrupted
	}
	opened := false
	if r.s.cfg.Shell != nil {
		// Mientras la shell es del operador, Ctrl+C es suyo (en Windows la consola lo envía a
		// todos los procesos): no debe interrumpir la sesión ni matar la shell.
		if r.s.cfg.ShellActive != nil {
			r.s.cfg.ShellActive(true)
		}
		err := r.s.cfg.Shell.Run(r.ctx)
		if r.s.cfg.ShellActive != nil {
			r.s.cfg.ShellActive(false)
		}
		if err == nil || !errors.Is(err, ErrNoShell) {
			opened = true // la shell corrió (su código de salida es del operador)
		} else {
			fmt.Fprintf(out, "Cannot open your shell (%v).\n", err)
		}
	}
	if !opened {
		fmt.Fprintln(out, "Do it in another terminal, then come back here.")
	}
	if r.ctx.Err() != nil {
		return "", endInterrupted
	}
	for {
		ans, err := r.ask("Did you complete this step? [y] yes  [n] no, back to the step  [s] skip > ")
		if err != nil {
			return "", endInterrupted
		}
		switch ans {
		case "y":
			fmt.Fprintf(out, "✓ Step %d done manually\n", it.Index)
			return StatusDoneManually, endNext
		case "n":
			return "", endNext
		case "s":
			fmt.Fprintf(out, "– Step %d skipped\n", it.Index)
			return StatusSkipped, endNext
		}
	}
}

func lastLines(s string, n int) string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return ""
	}
	l := strings.Split(s, "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func withPeriod(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}

// lastStepsAttempt devuelve la última sesión paso a paso de fixID con algún paso decidido (o
// nil): una sesión cancelada o detenida en el primer paso no oculta lo hecho antes. Las líneas
// mal formadas y las de modo "apply" se ignoran.
func lastStepsAttempt(dataDir, fixID string) *Attempt {
	f, err := os.Open(logPath(dataDir)) // #nosec G304 -- registro propio de la herramienta
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var last *Attempt
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var a Attempt
		if json.Unmarshal(sc.Bytes(), &a) != nil || a.Mode != "steps" || a.FixID != fixID || len(a.Steps) == 0 {
			continue
		}
		last = &a
	}
	return last
}
