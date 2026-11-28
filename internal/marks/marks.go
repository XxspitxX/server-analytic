// Package marks guarda las marcas del operador ("Falso positivo" o "Aceptado") y las aplica a
// los hallazgos del análisis (constitución IV, "Marcas del operador"; spec 008 FR-018/FR-019).
// Las marcas son por equipo, viven en <data-dir>/marks/marks.json (0600) y dejan de valer si el
// archivo marcado cambia de hash. No tiene red.
package marks

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"server-analytic/internal/outfs"
	rs "server-analytic/pkg/reportschema"
)

// Mark es una marca del operador (data-model §2).
type Mark struct {
	HostID      string `json:"host_id"`
	Fingerprint string `json:"fingerprint"`
	SHA256      string `json:"sha256,omitempty"`
	RuleID      string `json:"rule_id,omitempty"`
	Title       string `json:"title,omitempty"`
	Kind        string `json:"kind"`
	Reason      string `json:"reason"`
	By          string `json:"by"`
	At          string `json:"at"`
}

type file struct {
	Version int    `json:"version"`
	Marks   []Mark `json:"marks"`
}

// ErrCorrupt indica que marks.json no se pudo leer: se trata como "sin marcas".
var ErrCorrupt = errors.New("el archivo de marcas está dañado: se ignora")

var (
	reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	procMu  sync.Mutex
)

// Path devuelve <data-dir>/marks/marks.json.
func Path(dataDir string) string { return filepath.Join(dataDir, "marks", "marks.json") }

// Store lee y escribe marks.json con outfs.
type Store struct {
	Path string
	W    *outfs.Writer
}

// Load devuelve todas las marcas. Un archivo inexistente es una lista vacía; uno dañado
// devuelve ErrCorrupt (y ninguna marca).
func (s Store) Load() ([]Mark, error) {
	ms, _, err := s.read()
	return ms, err
}

func (s Store) read() ([]Mark, []byte, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil || f.Version != 1 {
		return nil, b, ErrCorrupt
	}
	return f.Marks, b, nil
}

// Validate comprueba una marca antes de guardarla.
func Validate(m Mark) error {
	if m.Kind != rs.MarkFalsePositive && m.Kind != rs.MarkAccepted {
		return fmt.Errorf("tipo de marca inválido %q", m.Kind)
	}
	if err := ValidReason(m.Reason); err != nil {
		return err
	}
	if !reHex64.MatchString(m.HostID) {
		return errors.New("identificador de host inválido")
	}
	if !reHex64.MatchString(m.Fingerprint) {
		return errors.New("huella inválida")
	}
	if m.SHA256 != "" && !reHex64.MatchString(m.SHA256) {
		return errors.New("sha256 inválido")
	}
	return nil
}

// ValidReason exige entre 3 y 500 caracteres, sin caracteres de control.
func ValidReason(r string) error {
	n := utf8.RuneCountInString(r)
	if !utf8.ValidString(r) || n < 3 || n > 500 || hasControl(r) {
		return errors.New("el motivo debe tener entre 3 y 500 caracteres, sin caracteres de control")
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// Set guarda m (reemplaza la marca previa del mismo host y huella) y devuelve la marca guardada.
func (s Store) Set(m Mark) (Mark, error) {
	if m.At == "" {
		m.At = time.Now().UTC().Format(time.RFC3339)
	}
	if err := Validate(m); err != nil {
		return Mark{}, err
	}
	err := s.update(func(ms []Mark) []Mark {
		out := ms[:0]
		for _, x := range ms {
			if x.HostID != m.HostID || x.Fingerprint != m.Fingerprint {
				out = append(out, x)
			}
		}
		return append(out, m)
	})
	return m, err
}

// Unset quita la marca de ese host y huella. Devuelve si existía.
func (s Store) Unset(hostID, fp string) (bool, error) {
	removed := false
	err := s.update(func(ms []Mark) []Mark {
		out := ms[:0]
		for _, x := range ms {
			if x.HostID == hostID && x.Fingerprint == fp {
				removed = true
				continue
			}
			out = append(out, x)
		}
		return out
	})
	return removed, err
}

// update toma el candado del directorio, relee, aplica f y escribe de forma atómica. Si el
// archivo estaba dañado, antes guarda una copia .bak (nunca se sobrescribe sin copia).
func (s Store) update(f func([]Mark) []Mark) error {
	procMu.Lock() // el candado de archivo no distingue goroutines del mismo proceso
	defer procMu.Unlock()
	dir := filepath.Dir(s.Path)
	if err := s.W.MkdirAll(dir); err != nil {
		return err
	}
	var lk *outfs.Lock
	var err error
	for i := 0; i < 40; i++ {
		if lk, err = s.W.Lock(dir); err == nil {
			break
		}
		if !errors.Is(err, outfs.ErrLocked) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer lk.Release()
	ms, raw, err := s.read()
	if errors.Is(err, ErrCorrupt) {
		if werr := s.W.WriteFileAtomic(s.Path+".bak", raw); werr != nil {
			return werr
		}
		ms = nil
	} else if err != nil {
		return err
	}
	ms = f(ms)
	if ms == nil {
		ms = []Mark{}
	}
	b, err := json.MarshalIndent(file{Version: 1, Marks: ms}, "", "  ")
	if err != nil {
		return err
	}
	return s.W.WriteFileAtomic(s.Path, b)
}

// Sufijos del título (data-model; research R13).
var titleSuffix = map[string]string{
	rs.MarkFalsePositive: " (marcado por el operador: falso positivo)",
	rs.MarkAccepted:      " (marcado por el operador: aceptado)",
}

// FileSHA256 devuelve evidence.sha256 si el hallazgo es de un archivo.
func FileSHA256(f rs.Finding) string {
	if s, ok := f.Evidence["sha256"].(string); ok {
		return s
	}
	return ""
}

// Apply aplica las marcas de hostID a los hallazgos (in situ) y devuelve cuántas se aplicaron
// y cuántas caducaron (el archivo cambió desde que se marcó).
func Apply(fs []rs.Finding, hostID string, ms []Mark) (applied, expired int) {
	by := map[string]Mark{}
	for _, m := range ms {
		if m.HostID == hostID {
			by[m.Fingerprint] = m
		}
	}
	if len(by) == 0 {
		return 0, 0
	}
	for i := range fs {
		f := &fs[i]
		m, ok := by[f.Fingerprint]
		if !ok {
			continue
		}
		if f.Evidence == nil {
			f.Evidence = map[string]any{}
		}
		om := rs.OperatorMark{Kind: m.Kind, Reason: m.Reason, By: m.By, At: m.At}
		cur := FileSHA256(*f)
		// Una marca de archivo vale solo si el hash actual es el mismo: si cambió o ya no se
		// pudo calcular (archivo ilegible o reemplazado), la marca deja de valer.
		if m.SHA256 != "" && cur != m.SHA256 {
			f.Evidence["operator_mark_expired"] = rs.ExpiredMark{OperatorMark: om, SHA256Marked: m.SHA256}
			expired++
			continue
		}
		if _, has := f.Evidence["original_severity"]; !has {
			f.Evidence["original_severity"] = f.Severity
		}
		f.Severity = rs.SeverityInfo
		f.Evidence["operator_mark"] = om
		f.Title = withSuffix(f.Title, titleSuffix[m.Kind])
		applied++
	}
	return applied, expired
}

// maxTitle es el largo máximo del título en el esquema del reporte.
const maxTitle = 120

// withSuffix agrega el sufijo recortando el título para no pasar de maxTitle caracteres.
func withSuffix(title, suffix string) string {
	r, sr := []rune(title), []rune(suffix)
	if len(r)+len(sr) <= maxTitle {
		return title + suffix
	}
	keep := maxTitle - len(sr) - 1
	if keep < 0 {
		keep = 0
	}
	return string(r[:keep]) + "…" + suffix
}

// NeedsHash indica si un hallazgo es de un archivo cuya marca debe atarse a su hash (los de
// malware siempre llevan sha256; sin él no se puede marcar).
func NeedsHash(f rs.Finding) bool { return f.Domain == rs.DomainMalware }

// Unapply devuelve el hallazgo a como estaba antes de cualquier marca del operador (la que
// aplicó el análisis al escribir el reporte): severidad original, título sin el sufijo y sin
// evidence.operator_mark ni operator_mark_expired. Sirve para mostrar el estado actual de las
// marcas sin volver a analizar.
func Unapply(f *rs.Finding) {
	if _, ok := f.Evidence["operator_mark"]; ok {
		test, _ := f.Evidence["test_fixture"].(bool)
		if orig, ok := f.Evidence["original_severity"].(string); ok && !test {
			f.Severity = orig
			delete(f.Evidence, "original_severity")
		}
		for _, suf := range titleSuffix {
			f.Title = strings.TrimSuffix(f.Title, suf)
		}
	}
	delete(f.Evidence, "operator_mark")
	delete(f.Evidence, "operator_mark_expired")
}

// Marked indica si el hallazgo tiene una marca vigente (evidence.operator_mark).
func Marked(f rs.Finding) bool {
	_, ok := f.Evidence["operator_mark"]
	return ok
}
