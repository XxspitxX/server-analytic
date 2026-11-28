package trustbaseline

import (
	"os"
	"path/filepath"
	"strings"
)

// ExclusionVersion versiona el set semilla de exclusiones (spec 013, FR-015).
const ExclusionVersion = "2026.11"

// seedPatterns: directorios de desarrollo/herramientas/snapshots excluidos de los detectores
// propensos a falsos positivos (heurísticas de malware; dependencias de código no desplegado).
// Se comparan como subcadena de la ruta en formato slash; los delimitadores evitan coincidencias
// parciales (p. ej. "/.git/" no coincide con "/.github/").
// Nota: se excluyen directorios de SNAPSHOT/VCS/SOURCE de toolchain (donde solo vive código o
// historial, fuente real de los FP por pattern-matching de texto). NO se excluyen cachés o temp
// genéricos (p. ej. /tmp/.cache): el malware suele esconderse ahí y el escáner DEBE recorrerlos.
var seedPatterns = []struct{ Needle, Reason string }{
	{"/.claude/file-history/", "snapshots de historial de Claude Code"},
	{"/.history/", "snapshots de historial del editor"},
	{"/.git/", "control de versiones"},
	{"/Android/Sdk/", "SDK de Android (código del toolchain)"},
	{"/go/pkg/mod/", "módulos de Go (fuente del toolchain)"},
	{"/.rustup/toolchains/", "toolchain de Rust (fuente)"},
}

// Excluder decide qué rutas/componentes se excluyen de los detectores propensos a FP. Incluye la
// auto-exclusión de la propia herramienta (FR-017).
type Excluder struct {
	selfDir string // directorio del propio ejecutable
	selfMod string // ruta de módulo propia
}

// NewExcluder crea el excluder con el set semilla y la identidad del propio binario.
func NewExcluder() *Excluder {
	e := &Excluder{selfMod: "server-analytic"}
	if exe, err := os.Executable(); err == nil {
		if ap, err := filepath.Abs(filepath.Dir(exe)); err == nil {
			e.selfDir = filepath.ToSlash(ap)
		}
	}
	return e
}

// Dir indica si path cae en un directorio excluido (FR-015) o en la propia herramienta (FR-017),
// y el motivo. Comparación independiente de la home del usuario.
func (e *Excluder) Dir(path string) (reason string, ok bool) {
	p := filepath.ToSlash(path) + "/" // el "/" final hace que el directorio mismo también coincida
	for _, s := range seedPatterns {
		if strings.Contains(p, s.Needle) {
			return s.Reason, true
		}
	}
	if e.selfDir != "" {
		if ap, err := filepath.Abs(path); err == nil {
			if sp := filepath.ToSlash(ap); sp == e.selfDir || strings.HasPrefix(sp, e.selfDir+"/") {
				return "archivos de la propia herramienta", true
			}
		}
	}
	return "", false
}

// Component indica si un componente/paquete es la propia herramienta (auto-exclusión, FR-017).
func (e *Excluder) Component(name string) (reason string, ok bool) {
	if name == e.selfMod || strings.HasPrefix(name, e.selfMod+"/") {
		return "dependencia de la propia herramienta", true
	}
	return "", false
}

// SelfBinary indica si una ruta apunta a uno de los PROPIOS binarios de la herramienta
// (server-analytic, -legacy, -console, -db, con cualquier sufijo de plataforma), esté donde esté
// —desplegado, en dist/ o en la Papelera— para no reportar vulnerabilidades de sus propias
// dependencias embebidas (spec 013, FR-017). Pensado para el escaneo de dependencias, no para
// malware (un nombre no basta para confiar en una heurística de malware).
func (e *Excluder) SelfBinary(path string) bool {
	if e.selfMod == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(filepath.ToSlash(path)))
	return strings.HasPrefix(base, e.selfMod) // e.selfMod = "server-analytic"
}
