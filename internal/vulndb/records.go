package vulndb

import (
	rs "server-analytic/pkg/reportschema"
)

// Nombres de archivos dentro del paquete y del directorio activo.
const (
	FileManifest     = "manifest.json"
	FileSignature    = "manifest.json.minisig"
	FileVulns        = "vulns.bbolt"
	FileEOL          = "eol.json"
	FileKEV          = "kev.json"
	FileEPSS         = "epss.json"
	FileMalwareHash  = "malware/hashes.bin"
	FileMalwareRules = "malware/rules.yar"
	// Archivos opcionales de la ficha del malware (spec 006, contracts/vulndb-malware-intel.md).
	FileMalwareHashInfo = "malware/hashinfo.bin"
	FileMalwareFamilies = "malware/families.json"
	FileMalwareRuleMap  = "malware/rulemap.json"
)

// Buckets del índice bbolt.
var (
	BucketPkg  = []byte("pkg")
	BucketWin  = []byte("win")
	BucketMeta = []byte("meta")
	BucketVuln = []byte("vuln")
)

// Event es un evento de un rango OSV.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// Range es un rango de versiones afectadas.
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Record es una vulnerabilidad normalizada para un paquete de un ecosistema.
type Record struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity string   `json:"severity,omitempty"` // critical|high|medium|low (si la fuente lo da)
	CVSS     *rs.CVSS `json:"cvss,omitempty"`
	Ranges   []Range  `json:"ranges,omitempty"`
	Versions []string `json:"versions,omitempty"` // versiones afectadas explícitas
	Fixed    []string `json:"fixed,omitempty"`
	Refs     []string `json:"refs,omitempty"`
	// Malicious marca un paquete malicioso conocido (ID MAL-* o malicious-packages-origins).
	Malicious bool `json:"malicious,omitempty"`
	// Imitates es el paquete legítimo probable que imita (solo texto, nunca en comandos).
	Imitates string `json:"imitates,omitempty"`
}

// WinUpdate relaciona un build de Windows con el UBR que corrige un conjunto de CVE.
type WinUpdate struct {
	KB       string   `json:"kb"`
	FixedUBR int      `json:"fixed_ubr"`
	CVEs     []string `json:"cves"`
	MaxCVSS  float64  `json:"max_cvss,omitempty"`
	Released string   `json:"released,omitempty"`
}

// EOLEntry es una fecha de fin de soporte de un producto/versión.
type EOLEntry struct {
	Product string `json:"product"` // p.ej. "ubuntu", "rhel", "centos", "windows-server", "macos"
	Cycle   string `json:"cycle"`   // p.ej. "22.04", "7", "2012-r2", "13"
	EOL     string `json:"eol"`     // AAAA-MM-DD o "" si sin fecha
	Label   string `json:"label,omitempty"`
}

// Match es una vulnerabilidad que afecta a un componente, enriquecida.
type Match struct {
	Record
	FixedVersion   string
	KnownExploited bool
	EPSS           *float64
	// Unverifiable indica que hay avisos para este componente pero la versión instalada no es
	// comparable con el rango: el incidente es "no verificable", no confirmado (spec 012, FR-008).
	Unverifiable bool
}

// AllIDs devuelve el id y sus alias.
func (r Record) AllIDs() []string { return append([]string{r.ID}, r.Aliases...) }

// SeverityFromCVSS deriva la severidad de la puntuación CVSS.
func SeverityFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return rs.SeverityCritical
	case score >= 7.0:
		return rs.SeverityHigh
	case score >= 4.0:
		return rs.SeverityMedium
	case score > 0:
		return rs.SeverityLow
	}
	return ""
}

// EffectiveSeverity devuelve la severidad de la fuente, o la derivada del CVSS, o medium.
func (r Record) EffectiveSeverity() string {
	if r.Severity != "" && rs.SeverityRank(r.Severity) >= 0 {
		return r.Severity
	}
	if r.CVSS != nil {
		if s := SeverityFromCVSS(r.CVSS.Score); s != "" {
			return s
		}
	}
	return rs.SeverityMedium
}
