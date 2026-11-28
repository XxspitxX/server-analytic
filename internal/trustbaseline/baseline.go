package trustbaseline

// BaselineVersion versiona el baseline de confianza embebido (spec 013, FR-008).
const BaselineVersion = "2026.11"

// Entry describe un componente legítimo del SO reconocible offline (spec 013, FR-001).
type Entry struct {
	OS              string   `json:"os"`
	Publisher       string   `json:"publisher"`
	CanonicalPaths  []string `json:"canonical_paths"`
	KnownGoodHashes []string `json:"known_good_hashes,omitempty"`
	BaselineVersion string   `json:"baseline_version"`
	Evidence        string   `json:"evidence"`
}

// Baseline es el conjunto de entradas de confianza (cargado offline del paquete/.sadb).
type Baseline struct {
	Version string
	Entries []Entry
}

// Default devuelve el baseline embebido por defecto. Hoy es mínimo; la curación del build
// (dbbuilder/trustcurate, US3) lo amplía con entradas verificadas por firma/catálogo.
func Default() Baseline { return Baseline{Version: BaselineVersion} }
