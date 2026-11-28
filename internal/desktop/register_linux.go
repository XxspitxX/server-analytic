//go:build linux

package desktop

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"server-analytic/internal/outfs"
)

const (
	desktopName = "server-analytic-fix.desktop"
	schemeKey   = "x-scheme-handler/server-analytic="
	ourLine     = schemeKey + desktopName + ";"
	defaultSect = "[Default Applications]"
)

// RegisterOptions configura el registro del enlace. Getenv es inyectable (pruebas).
type RegisterOptions struct {
	Exe, OutputDir, DataDir string
	User                    string
	Getenv                  func(string) string
}

// Result lista los archivos tocados (para informar al operador).
type Result struct{ Created, Updated, Removed []string }

// registration es lo que se creó, para deshacerlo con exactitud (data-model).
type registration struct {
	CreatedFiles    []string `json:"created_files"`
	CreatedDirs     []string `json:"created_dirs"`
	MimeappsPath    string   `json:"mimeapps_path"`
	AddedLine       string   `json:"added_line"`
	MimeappsExisted bool     `json:"mimeapps_existed"`
	AddedSection    bool     `json:"added_section"`
	AddedNewline    bool     `json:"added_newline"`
	PreviousLine    string   `json:"previous_line,omitempty"`
	Exec            string   `json:"exec"`
	RegisteredAt    string   `json:"registered_at"`
}

type paths struct{ home, apps, config, state, desktop, mimeapps, reg string }

func resolve(getenv func(string) string) (paths, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	home := getenv("HOME")
	if home == "" || !filepath.IsAbs(home) {
		return paths{}, errors.New("HOME is not set to an absolute path")
	}
	data := getenv("XDG_DATA_HOME")
	if data == "" || !filepath.IsAbs(data) {
		data = filepath.Join(home, ".local", "share")
	}
	cfg := getenv("XDG_CONFIG_HOME")
	if cfg == "" || !filepath.IsAbs(cfg) {
		cfg = filepath.Join(home, ".config")
	}
	p := paths{home: home, apps: filepath.Join(data, "applications"), config: cfg, state: filepath.Join(data, "server-analytic")}
	p.desktop = filepath.Join(p.apps, desktopName)
	p.mimeapps = filepath.Join(cfg, "mimeapps.list")
	p.reg = filepath.Join(p.state, "link-registration.json")
	return p, nil
}

// quoteExecArg cita un argumento del Exec según la especificación Desktop Entry: comillas
// dobles; dentro se escapan " ` $ y \ (este último dos veces: escape de cadena + de Exec);
// % pasa a %% (códigos de campo). Rechaza caracteres de control.
func quoteExecArg(s string) (string, error) {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			return "", fmt.Errorf("control character in %q", s)
		case r == '"' || r == '`' || r == '$':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\\':
			b.WriteString(`\\\\`)
		case r == '%':
			b.WriteString("%%")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String(), nil
}

func execLine(o RegisterOptions) (string, error) {
	for _, p := range []string{o.Exe, o.OutputDir, o.DataDir} {
		if !filepath.IsAbs(p) {
			return "", fmt.Errorf("path must be absolute: %q", p)
		}
	}
	exe, err := quoteExecArg(o.Exe)
	if err != nil {
		return "", err
	}
	out, err := quoteExecArg(o.OutputDir)
	if err != nil {
		return "", err
	}
	data, err := quoteExecArg(o.DataDir)
	if err != nil {
		return "", err
	}
	return exe + " fix --from-link %u --output-dir " + out + " --data-dir " + data, nil
}

// missingDirs devuelve los directorios que habría que crear para dir (del más profundo al
// más cercano a la raíz).
func missingDirs(dir string) []string {
	var out []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil {
			break
		}
		out = append(out, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	return out
}

// Register registra el enlace para el usuario actual (constitución III, Integraciones de
// escritorio): un .desktop propio y una línea en mimeapps.list. Registrar de nuevo actualiza.
func Register(o RegisterOptions) (Result, error) {
	var res Result
	p, err := resolve(o.Getenv)
	if err != nil {
		return res, err
	}
	exec, err := execLine(o)
	if err != nil {
		return res, err
	}
	prev, _ := loadRegistration(p.reg)
	var created []string
	for _, d := range []string{p.apps, p.config, p.state} {
		for _, m := range missingDirs(d) {
			if !contains(created, m) {
				created = append(created, m)
			}
		}
	}
	w, err := outfs.New(p.apps, p.config, p.state)
	if err != nil {
		return res, err
	}
	reg := registration{MimeappsPath: p.mimeapps, AddedLine: ourLine, Exec: exec, RegisteredAt: time.Now().UTC().Format(time.RFC3339)}
	if prev != nil { // re-registro: se conserva lo que se creó la primera vez
		reg.CreatedFiles, reg.CreatedDirs = prev.CreatedFiles, prev.CreatedDirs
		reg.MimeappsExisted, reg.AddedSection, reg.AddedNewline, reg.PreviousLine = prev.MimeappsExisted, prev.AddedSection, prev.AddedNewline, prev.PreviousLine
	} else {
		reg.CreatedDirs = created
	}

	content := "[Desktop Entry]\nType=Application\nName=server-analytic fix\n" +
		"Comment=Open a server-analytic fix from the HTML report (Resolve button)\n" +
		"Exec=" + exec + "\nNoDisplay=true\nTerminal=false\nMimeType=x-scheme-handler/server-analytic;\n"
	_, existed := os.Stat(p.desktop)
	if err := w.WriteFileAtomic(p.desktop, []byte(content)); err != nil {
		return res, err
	}
	if existed != nil {
		res.Created = append(res.Created, p.desktop)
		if prev == nil {
			reg.CreatedFiles = append(reg.CreatedFiles, p.desktop)
		}
	} else {
		res.Updated = append(res.Updated, p.desktop)
	}

	old, rerr := os.ReadFile(p.mimeapps)
	if prev == nil {
		reg.MimeappsExisted = rerr == nil
	}
	updated, previous, addedSect, addedNL := addLine(string(old))
	if prev == nil {
		reg.PreviousLine, reg.AddedSection, reg.AddedNewline = previous, addedSect, addedNL
	}
	if updated != string(old) {
		if err := w.WriteFileAtomic(p.mimeapps, []byte(updated)); err != nil {
			return res, err
		}
		if rerr != nil {
			res.Created = append(res.Created, p.mimeapps)
			if prev == nil {
				reg.CreatedFiles = append(reg.CreatedFiles, p.mimeapps)
			}
		} else {
			res.Updated = append(res.Updated, p.mimeapps+" (+1 line)")
		}
	}
	b, _ := json.MarshalIndent(reg, "", "  ")
	if err := w.WriteFileAtomic(p.reg, b); err != nil {
		return res, err
	}
	return res, nil
}

// addLine agrega (o reemplaza) la línea del esquema en [Default Applications], conservando
// el resto del archivo byte a byte.
func addLine(content string) (out, previous string, addedSection, addedNewline bool) {
	lines := strings.SplitAfter(content, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	sect := ""
	headerIdx := -1
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") {
			sect = t
			if t == defaultSect && headerIdx < 0 {
				headerIdx = i
			}
			continue
		}
		if sect == defaultSect && strings.HasPrefix(t, schemeKey) {
			if t == ourLine {
				return content, "", false, false
			}
			nl := "\n"
			if !strings.HasSuffix(l, "\n") {
				nl = ""
			}
			lines[i] = ourLine + nl
			return strings.Join(lines, ""), t, false, false
		}
	}
	if headerIdx >= 0 {
		rest := append([]string{ourLine + "\n"}, lines[headerIdx+1:]...)
		hdr := lines[headerIdx]
		if !strings.HasSuffix(hdr, "\n") {
			hdr += "\n"
			addedNewline = true
		}
		lines = append(append(lines[:headerIdx:headerIdx], hdr), rest...)
		return strings.Join(lines, ""), "", false, addedNewline
	}
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
		addedNewline = true
	}
	return content + defaultSect + "\n" + ourLine + "\n", "", true, addedNewline
}

// removeLine deshace addLine.
func removeLine(content string, r *registration) string {
	lines := strings.SplitAfter(content, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	sect := ""
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") {
			sect = t
			continue
		}
		if sect == defaultSect && t == ourLine {
			if r.PreviousLine != "" {
				nl := "\n"
				if !strings.HasSuffix(l, "\n") {
					nl = ""
				}
				lines[i] = r.PreviousLine + nl
			} else {
				lines = append(lines[:i], lines[i+1:]...)
				if r.AddedSection {
					// Quitar el encabezado agregado si la sección quedó vacía.
					for j := len(lines) - 1; j >= 0; j-- {
						if strings.TrimSpace(lines[j]) == defaultSect {
							if j == len(lines)-1 || strings.HasPrefix(strings.TrimSpace(lines[j+1]), "[") {
								lines = append(lines[:j], lines[j+1:]...)
							}
							break
						}
					}
				}
			}
			break
		}
	}
	out := strings.Join(lines, "")
	if r.AddedNewline && strings.HasSuffix(out, "\n") {
		out = strings.TrimSuffix(out, "\n")
	}
	return out
}

// LinkStatus informa si el enlace "Resolver" está registrado para el usuario actual (spec 010,
// US1): sirve para diagnosticar por qué "Resolver" abre o no una terminal.
type LinkStatus struct {
	Registered    bool // .desktop presente Y mimeapps.list asocia el esquema
	DesktopPath   string
	DesktopExists bool
	MimeappsPath  string
	MimeHandler   bool // mimeapps.list contiene x-scheme-handler/server-analytic=...
}

// Status devuelve el estado del registro del enlace para el usuario actual.
func Status(o RegisterOptions) (LinkStatus, error) {
	p, err := resolve(o.Getenv)
	if err != nil {
		return LinkStatus{}, err
	}
	st := LinkStatus{DesktopPath: p.desktop, MimeappsPath: p.mimeapps}
	if _, err := os.Stat(p.desktop); err == nil {
		st.DesktopExists = true
	}
	if b, err := os.ReadFile(p.mimeapps); err == nil { // #nosec G304 -- ruta propia en $XDG_CONFIG_HOME
		st.MimeHandler = strings.Contains(string(b), schemeKey)
	}
	st.Registered = st.DesktopExists && st.MimeHandler
	return st, nil
}

func loadRegistration(path string) (*registration, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- archivo propio en $XDG_DATA_HOME/server-analytic
	if err != nil {
		return nil, err
	}
	var r registration
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Unregister deshace exactamente el registro: borra lo que creó y quita (o restaura) la línea.
func Unregister(o RegisterOptions) (Result, error) {
	var res Result
	p, err := resolve(o.Getenv)
	if err != nil {
		return res, err
	}
	reg, err := loadRegistration(p.reg)
	if err != nil {
		return res, nil // sin registro: nada que hacer
	}
	w, err := outfs.New(p.apps, p.config, p.state)
	if err != nil {
		return res, err
	}
	if b, err := os.ReadFile(reg.MimeappsPath); err == nil { // #nosec G304 -- ruta propia registrada
		updated := removeLine(string(b), reg)
		if !reg.MimeappsExisted && strings.TrimSpace(updated) == "" {
			if err := w.Remove(reg.MimeappsPath); err == nil {
				res.Removed = append(res.Removed, reg.MimeappsPath)
			}
		} else if updated != string(b) {
			if err := w.WriteFileAtomic(reg.MimeappsPath, []byte(updated)); err != nil {
				return res, err
			}
			res.Removed = append(res.Removed, reg.MimeappsPath+" (-1 line)")
		}
	}
	for _, f := range reg.CreatedFiles {
		if f == reg.MimeappsPath {
			continue
		}
		if err := w.Remove(f); err == nil {
			res.Removed = append(res.Removed, f)
		}
	}
	if err := w.Remove(p.reg); err == nil {
		res.Removed = append(res.Removed, p.reg)
	}
	// Directorios creados por el registro, del más profundo al más cercano, solo si quedaron
	// vacíos (os.Remove falla si no lo están).
	dirs := append([]string{}, reg.CreatedDirs...)
	sortDeepFirst(dirs)
	for _, d := range dirs {
		_ = os.Remove(d) // #nosec G104 -- solo borra si está vacío
	}
	return res, nil
}

func sortDeepFirst(d []string) {
	for i := 0; i < len(d); i++ {
		for j := i + 1; j < len(d); j++ {
			if strings.Count(d[j], string(filepath.Separator)) > strings.Count(d[i], string(filepath.Separator)) {
				d[i], d[j] = d[j], d[i]
			}
		}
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
