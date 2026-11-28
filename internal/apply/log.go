package apply

import (
	"encoding/json"
	"path/filepath"

	"server-analytic/internal/outfs"
)

// Attempt es una línea del registro de acciones (salvaguarda 8; data-model ApplyAttempt).
type Attempt struct {
	TS     string `json:"ts"`
	User   string `json:"user"`
	HostID string `json:"host_id"`
	ScanID string `json:"scan_id"`
	FixID  string `json:"fix_id"`
	Action string `json:"action"`
	// Mode es "apply" (aplicar entera) o "steps" (sesión paso a paso). Las líneas viejas sin
	// el campo se leen como "apply".
	Mode          string            `json:"mode,omitempty"`
	Steps         []StepResult      `json:"steps"`
	Outcome       string            `json:"outcome"`
	RefusedReason string            `json:"refused_reason,omitempty"`
	Verification  *Verification     `json:"verification,omitempty"`
	Rescan        *Rescan           `json:"rescan,omitempty"`
	Quarantine    []QuarantineEntry `json:"quarantine,omitempty"`
}

// StepResult es el resultado de un comando o, en la sesión paso a paso, de un paso.
type StepResult struct {
	Argv       []string `json:"argv"`
	ExitCode   int      `json:"exit_code"`
	OutputTail string   `json:"output_tail"`
	DurationMS int64    `json:"duration_ms"`
	// Solo en la sesión paso a paso (mode "steps").
	Kind        string `json:"kind,omitempty"`        // run | manual | info
	Status      string `json:"status,omitempty"`      // done | done_manually | skipped | failed
	Description string `json:"description,omitempty"` // qué hace el paso
	Command     string `json:"command,omitempty"`     // texto mostrado al operador
}

// Verification es el resultado de la verificación de la acción.
type Verification struct {
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// Rescan es el resultado del re-análisis en memoria de los dominios afectados (no se guarda
// en el historial: research R7).
type Rescan struct {
	Resolved int      `json:"resolved"`
	Total    int      `json:"total"`
	Domains  []string `json:"domains"`
	// StillAt son las ubicaciones que siguen vulnerables (spec 007).
	StillAt []string `json:"still_at,omitempty"`
}

// logPath es <data-dir>/fixes/actions.ndjson.
func logPath(dataDir string) string { return filepath.Join(dataDir, "fixes", "actions.ndjson") }

// appendLog agrega una línea al registro con outfs (0600, solo agregar).
func appendLog(w *outfs.Writer, dataDir string, a Attempt) error {
	p := logPath(dataDir)
	if err := w.MkdirAll(filepath.Dir(p)); err != nil {
		return err
	}
	f, err := w.Append(p)
	if err != nil {
		return err
	}
	b, err := json.Marshal(a)
	if err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
