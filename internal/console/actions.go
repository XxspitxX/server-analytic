package console

import (
	"net/http"
	"path/filepath"
	"strings"
	"unicode"

	"server-analytic/internal/broker"
)

// Acciones locales (US3, FR-021…FR-025). La ruta y el comando SIEMPRE salen del reporte vía el
// broker (local.check), nunca del cuerpo de la petición; el broker además exige que el reporte
// sea de este equipo. La herramienta nunca escribe ni ejecuta nada en la terminal que abre.

type actionArgs struct {
	ID    string `json:"id"`
	FP    string `json:"fp,omitempty"`
	FixID string `json:"fix_id,omitempty"`
	Path  string `json:"path,omitempty"`
}

type actionResult struct {
	Opened  bool   `json:"opened"`
	Path    string `json:"path,omitempty"`
	Command string `json:"command,omitempty"`
	Message string `json:"message"`
}

// localCheck valida la acción con el broker. Si la rechaza (otro equipo, ruta o ID inválidos),
// el rechazo también queda en el registro (salvaguarda 9).
func (c *Console) localCheck(w http.ResponseWriter, r *http.Request, event string, a actionArgs) (broker.LocalCheck, bool) {
	var lc broker.LocalCheck
	err := c.call(r, broker.OpLocalCheck, broker.LocalCheckArgs{ID: a.ID, FP: a.FP, FixID: a.FixID, Path: a.Path}, &lc)
	if err != nil {
		c.audit(broker.AuditEvent{Event: event, Report: auditText(a.ID), Fingerprint: auditText(a.FP), FixID: auditText(a.FixID),
			Path: auditText(a.Path), Result: "refused", Error: auditText(err.Error())})
		c.failForeign(w, r, err, a.ID, a.FP, a.FixID)
		return lc, false
	}
	return lc, true
}

// auditText deja un texto apto para el registro (sin caracteres de control, como máximo 2 KiB).
func auditText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) > 2000 {
		s = s[:2000]
	}
	return s
}

// folderOf devuelve la carpeta a abrir: la propia ruta si es carpeta, su carpeta si es un
// archivo, o la carpeta existente más cercana si ya no existe.
func folderOf(lc broker.LocalCheck) (dir string, selectFile bool) {
	switch {
	case lc.Exists && lc.IsDir:
		return lc.Path, false
	case lc.Exists:
		return lc.Path, true
	default:
		return lc.Nearest, false
	}
}

func (c *Console) noLauncher(w http.ResponseWriter) bool {
	if c.launcher == nil {
		writeErr(w, http.StatusNotImplemented, "unsupported", "Esta acción no está disponible en este equipo.")
		return true
	}
	return false
}

func (c *Console) handleOpenFolder(w http.ResponseWriter, r *http.Request) {
	var a actionArgs
	if !decodeBody(w, r, &a) || c.noLauncher(w) {
		return
	}
	lc, ok := c.localCheck(w, r, broker.EvOpenFolder, a)
	if !ok {
		return
	}
	target, sel := folderOf(lc)
	res := actionResult{Path: target, Command: lc.Command}
	ev := broker.AuditEvent{Event: broker.EvOpenFolder, Report: a.ID, Fingerprint: a.FP, FixID: lc.FixID, Path: target}
	if target == "" {
		res.Message = "La ruta ya no existe y no hay ninguna carpeta cercana."
		ev.Result = "refused"
	} else if err := c.launcher.OpenFolder(target, sel); err != nil {
		res.Message = "No se pudo abrir el explorador de archivos: " + err.Error() + ". Copie la ruta: " + target
		ev.Result, ev.Error = "failed", err.Error()
	} else {
		res.Opened, ev.Result = true, "ok"
		res.Message = "Carpeta abierta."
		if !lc.Exists {
			res.Message = "La ruta ya no existe: se abrió la carpeta existente más cercana."
		}
	}
	c.audit(ev)
	writeJSON(w, res)
}

func (c *Console) handleOpenTerminal(w http.ResponseWriter, r *http.Request) {
	var a actionArgs
	if !decodeBody(w, r, &a) || c.noLauncher(w) {
		return
	}
	lc, ok := c.localCheck(w, r, broker.EvOpenTerminal, a)
	if !ok {
		return
	}
	dir, sel := folderOf(lc)
	if sel {
		dir = filepath.Dir(dir)
	}
	res := actionResult{Path: dir, Command: lc.Command}
	ev := broker.AuditEvent{Event: broker.EvOpenTerminal, Report: a.ID, Fingerprint: a.FP, FixID: lc.FixID, Path: dir}
	if dir == "" {
		res.Message = "La ruta ya no existe y no hay ninguna carpeta cercana."
		ev.Result = "refused"
	} else if err := c.launcher.OpenHere(c.exe, dir, lc.Command); err != nil {
		res.Message = "No se pudo abrir la terminal: " + err.Error() + ". Copie la ruta y el comando."
		ev.Result, ev.Error = "failed", err.Error()
	} else {
		res.Opened, ev.Result = true, "ok"
		res.Message = "Terminal abierta en la carpeta, con el comando a la vista (no se ejecutó nada)."
	}
	c.audit(ev)
	writeJSON(w, res)
}

func (c *Console) handleStartSteps(w http.ResponseWriter, r *http.Request) {
	var a actionArgs
	if !decodeBody(w, r, &a) || c.noLauncher(w) {
		return
	}
	if a.FixID == "" {
		writeErr(w, http.StatusBadRequest, broker.CodeBadRequest, "Falta la solución.")
		return
	}
	a.Path = ""
	lc, ok := c.localCheck(w, r, broker.EvStartSteps, a)
	if !ok {
		return
	}
	res := actionResult{Command: "server-analytic fix " + lc.FixID + " --steps"}
	ev := broker.AuditEvent{Event: broker.EvStartSteps, Report: a.ID, FixID: lc.FixID}
	if err := c.launcher.OpenSteps(c.exe, lc.FixID, lc.HostID, c.outDir, c.hello.DataDirOr(c.dataDir)); err != nil {
		res.Message = "No se pudo abrir la terminal: " + err.Error() + ". Ejecute: sudo " + res.Command
		ev.Result, ev.Error = "failed", err.Error()
	} else {
		res.Opened, ev.Result = true, "ok"
		res.Message = "Terminal abierta con la sesión paso a paso."
	}
	c.audit(ev)
	writeJSON(w, res)
}
