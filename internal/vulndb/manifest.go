// Package vulndb lee, verifica e importa la base de vulnerabilidades offline (.sadb,
// contracts/vulndb-bundle.md) y resuelve coincidencias por ecosistema y versión.
package vulndb

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// Rango de format_version soportado por este binario.
const (
	FormatVersionMin = 1
	FormatVersionMax = 1
)

// StaleAfterDays es la antigüedad a partir de la cual la base se considera desactualizada.
const StaleAfterDays = 7

// Errores tipados de verificación (en el orden de las reglas de aceptación del contrato).
var (
	ErrSignature   = errors.New("firma inválida")
	ErrFormat      = errors.New("versión de formato no soportada")
	ErrToolVersion = errors.New("la base requiere una versión más nueva de la herramienta")
	ErrHash        = errors.New("hash o tamaño de archivo no coincide")
	ErrCorrupt     = errors.New("base corrupta o ilegible")
	ErrNoPubKey    = errors.New("el binario no tiene llave pública de confianza compilada (SA_DB_PUBKEY)")
	ErrNoDB        = errors.New("no hay base de vulnerabilidades activa")
)

// Source describe una fuente de datos incluida en la base.
type Source struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	FetchedAt string `json:"fetched_at"`
	Records   int    `json:"records"`
	SHA256    string `json:"sha256"`
	License   string `json:"license"`
}

// FileEntry es un archivo del paquete con su hash.
type FileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// MalwareInfo resume las firmas de malware incluidas.
type MalwareInfo struct {
	HashCount        int      `json:"hash_count"`
	YaraRulesLoaded  int      `json:"yara_rules_loaded"`
	YaraRulesDropped int      `json:"yara_rules_dropped"`
	Sources          []string `json:"sources"`
	// Campos de la ficha del malware (spec 006).
	FamilySource      string         `json:"family_source,omitempty"`
	Families          int            `json:"families,omitempty"`
	CuratedFamilies   int            `json:"curated_families,omitempty"`
	RulesMapped       int            `json:"rules_mapped,omitempty"`
	MaliciousPackages map[string]int `json:"malicious_packages,omitempty"`
}

// Manifest es manifest.json.
type Manifest struct {
	FormatVersion  int         `json:"format_version"`
	DBVersion      string      `json:"db_version"`
	GeneratedAt    string      `json:"generated_at"`
	MinToolVersion string      `json:"min_tool_version"`
	Sources        []Source    `json:"sources"`
	Files          []FileEntry `json:"files"`
	Malware        MalwareInfo `json:"malware"`
}

// Generated devuelve generated_at como time.Time.
func (m *Manifest) Generated() time.Time {
	t, _ := time.Parse(time.RFC3339, m.GeneratedAt)
	return t
}

// AgeDays devuelve la antigüedad en días completos respecto de now.
func (m *Manifest) AgeDays(now time.Time) int {
	g := m.Generated()
	if g.IsZero() {
		return 0
	}
	d := int(now.Sub(g).Hours() / 24)
	if d < 0 {
		return 0
	}
	return d
}

// SourceNames devuelve los nombres de las fuentes.
func (m *Manifest) SourceNames() []string {
	out := make([]string, 0, len(m.Sources))
	for _, s := range m.Sources {
		out = append(out, s.Name)
	}
	return out
}

// versionLess compara versiones semver simples "1.2.3"; "dev" o vacía se considera la más alta.
func versionLess(a, b string) bool {
	if a == "" || a == "dev" || strings.HasPrefix(a, "dev") {
		return false
	}
	pa, pb := semverParts(a), semverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

func semverParts(v string) [3]int {
	v = strings.TrimPrefix(v, "v")
	v = strings.SplitN(v, "-", 2)[0]
	var out [3]int
	for i, p := range strings.SplitN(v, ".", 3) {
		out[i], _ = strconv.Atoi(p)
	}
	return out
}
