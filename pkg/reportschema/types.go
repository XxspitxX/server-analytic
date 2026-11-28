// Package reportschema define los tipos del reporte de server-analytic (contrato
// specs/001-server-security-scanner/contracts/report.schema.json, versión 1.x).
//
// Este paquete es un módulo independiente compatible con Go 1.20 para que el flavor
// legacy y herramientas externas lean y escriban reportes con los mismos tipos.
// No usar generics nuevos ni APIs de la librería estándar posteriores a Go 1.20.
package reportschema

// SchemaVersion es la versión del esquema del reporte que producen estos tipos.
const SchemaVersion = "1.8.0"

// Nivel de confianza de un incidente, común a malware y vulnerabilidades (esquema 1.7.0, spec 012).
// Conjunto cerrado. "confirmed" = evidencia fuerte; "probable" = fuerte parcial; "suspected" = solo
// señal débil (heurística); "unverifiable" = no se pudo verificar (p. ej. versión no comparable).
const (
	ConfidenceConfirmed    = "confirmed"
	ConfidenceProbable     = "probable"
	ConfidenceSuspected    = "suspected"
	ConfidenceUnverifiable = "unverifiable"
)

// Fuerza de una señal de evidencia (spec 012).
const (
	StrengthStrong = "strong"
	StrengthWeak   = "weak"
)

// Disponibilidad de la corrección de una solución (esquema 1.7.0, spec 012). Conjunto cerrado.
// "no_fix" = el aviso afirma que no hay corrección; "no_fix_data" = el aviso no trae el dato (no se
// pudo determinar; baja la confianza, no se afirma "no hay fix").
const (
	FixAvailAvailable     = "available"
	FixAvailNoFix         = "no_fix"
	FixAvailNoFixData     = "no_fix_data"
	FixAvailDevOnly       = "dev_only"
	FixAvailNotApplicable = "not_applicable"
)

// Signal es una señal de evidencia que respalda un incidente (spec 012): qué lo detectó, su fuente
// y su fuerza. Aditiva; no interviene en el fingerprint.
type Signal struct {
	Kind     string `json:"kind"`     // p. ej. malware_hash, yara, heuristic, version_in_range, advisory, kev
	Source   string `json:"source"`   // origen del dato
	Strength string `json:"strength"` // strong | weak
}

// Estado de reconciliación incremental de un hallazgo (esquema 1.5.0, spec 009).
// Conjunto cerrado. Supersede DiffStatus (new/pending/resolved) añadiendo regressed y
// unverified. "still_open" equivale al "pending" del diff; "regressed" es un hallazgo que
// estuvo resuelto y se volvió a detectar; "unverified" es un hallazgo cuyo estado no se pudo
// re-verificar en esta corrida (nunca se marca resuelto en silencio).
const (
	StatusStillOpen  = "still_open"
	StatusResolved   = "resolved"
	StatusNew        = "new"
	StatusRegressed  = "regressed"
	StatusUnverified = "unverified"
)

// AllFindingStatuses es el conjunto cerrado de estados incrementales (spec 009).
var AllFindingStatuses = []string{
	StatusStillOpen, StatusResolved, StatusNew, StatusRegressed, StatusUnverified,
}

// Severidades (orden: critical > high > medium > low > info).
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Dominios de análisis.
const (
	DomainOSPackages      = "os_packages"
	DomainAppDependencies = "app_dependencies"
	DomainNetworkPorts    = "network_ports"
	DomainProcesses       = "processes"
	DomainMalware         = "malware"
	DomainPersistence     = "persistence"
	DomainAccounts        = "accounts"
	DomainHardening       = "hardening"
	DomainFilesystem      = "filesystem"
	DomainPatchLevel      = "patch_level"
)

// AllDomains lista los dominios en el orden canónico del reporte.
var AllDomains = []string{
	DomainOSPackages, DomainAppDependencies, DomainNetworkPorts, DomainProcesses,
	DomainMalware, DomainPersistence, DomainAccounts, DomainHardening,
	DomainFilesystem, DomainPatchLevel,
}

// Estados de un dominio. pending/running solo existen durante la ejecución.
const (
	DomainPending       = "pending"
	DomainRunning       = "running"
	DomainDone          = "done"
	DomainPartial       = "partial"
	DomainFailed        = "failed"
	DomainSkipped       = "skipped"
	DomainNotApplicable = "not_applicable"
)

// Estados de un análisis.
const (
	ScanRunning     = "running"
	ScanComplete    = "complete"
	ScanPartial     = "partial"
	ScanInterrupted = "interrupted"
)

// Privilegios.
const (
	PrivilegeAdmin   = "admin"
	PrivilegeLimited = "limited"
)

// Exposición de red.
const (
	ExposureNetwork   = "network_exposed"
	ExposureLocalOnly = "local_only"
	ExposureNone      = "none"
	ExposureUnknown   = "unknown"
)

// Motivos de limitación de un dominio.
const (
	LimitedPrivilege     = "privilege"
	LimitedTimeout       = "timeout"
	LimitedOSUnsupported = "os_unsupported"
	LimitedGenericMode   = "generic_mode"
	LimitedNoVulnDB      = "no_vulndb"
)

// Report es el reporte completo de un análisis.
type Report struct {
	SchemaVersion       string         `json:"schema_version"`
	ScanID              string         `json:"scan_id"`
	Tool                Tool           `json:"tool"`
	Host                Host           `json:"host"`
	StartedAt           string         `json:"started_at"`
	FinishedAt          *string        `json:"finished_at"`
	DurationMS          int64          `json:"duration_ms"`
	Status              string         `json:"status"`
	Privilege           string         `json:"privilege"`
	SkippedForPrivilege []SkippedCheck `json:"skipped_for_privilege"`
	Options             Options        `json:"options"`
	VulnDB              *VulnDBInfo    `json:"vulndb"`
	Domains             []DomainResult `json:"domains"`
	Findings            []Finding      `json:"findings"`
	ComponentsWithVulns []Component    `json:"components_with_vulns"`
	Summary             Summary        `json:"summary"`
	Diff                *Diff          `json:"diff"`
	Warnings            []Warning      `json:"warnings"`
	// FixPlan es el plan de soluciones agrupadas (esquema 1.1.0, opcional).
	FixPlan *FixPlan `json:"fix_plan,omitempty"`
	// ProgressHistory es el registro compacto de re-análisis del proyecto por host
	// (esquema 1.5.0, spec 009; aditivo y opcional).
	ProgressHistory []ProgressPoint `json:"progress_history,omitempty"`
	// AttackPaths son combinaciones de hallazgos que forman un riesgo encadenado, detectadas por
	// reglas deterministas (esquema 1.6.0, spec 011; aditivo y opcional).
	AttackPaths []AttackPath `json:"attack_paths,omitempty"`
	// Reducción de ruido (esquema 1.8.0, spec 013; aditivos, opcionales). ExclusionsApplied lista
	// qué directorios/identidades se excluyeron de los detectores propensos a FP y por qué;
	// TrustBaselineVersion es la versión del baseline de confianza usado.
	ExclusionsApplied    []Exclusion `json:"exclusions_applied,omitempty"`
	TrustBaselineVersion string      `json:"trust_baseline_version,omitempty"`
}

// Exclusion registra un directorio/identidad excluido de los detectores propensos a falsos
// positivos (spec 013, FR-015), para que el reporte sea auditable.
type Exclusion struct {
	Pattern string `json:"pattern"`
	Reason  string `json:"reason"`
	Count   int    `json:"count,omitempty"`
}

// AttackPath es un camino de ataque: una combinación nombrada de hallazgos que forma un riesgo
// encadenado (spec 011, US3). Se emite SOLO cuando todas las condiciones de su regla están
// presentes (FR-008); nunca por inferencia especulativa ni por IA (FR-015).
type AttackPath struct {
	// ID estable de la regla de camino: "SA-PATH-" + 3 dígitos.
	ID    string `json:"id"`
	Title string `json:"title"`
	// Severity = la máxima de los hallazgos miembros (una regla puede subirla, nunca bajarla).
	Severity string `json:"severity"`
	// Why explica en español por qué estos hallazgos forman un camino.
	Why string `json:"why"`
	// FindingFingerprints son los hallazgos que componen el camino (deben existir en Findings).
	FindingFingerprints []string `json:"finding_fingerprints"`
	// ConditionsMet siempre es true al emitirse (todas las condiciones presentes).
	ConditionsMet bool `json:"conditions_met"`
}

// ProgressPoint resume un re-análisis del proyecto de un host (spec 009, US2).
// Compacto: solo conteos y las transiciones de la corrida, no una copia de cada hallazgo.
// Semántica de los conteos (fija aquí para evitar ambigüedad, spec 009 SC-004):
//   - Open: hallazgos todavía abiertos tras esta corrida (conteo actual).
//   - Resolved: total acumulado de resueltos del proyecto hasta esta corrida.
//   - New: hallazgos vistos por primera vez en esta corrida.
//   - Regressed: hallazgos resueltos que se volvieron a detectar en esta corrida.
type ProgressPoint struct {
	At          string             `json:"at"`
	Open        int                `json:"open"`
	Resolved    int                `json:"resolved"`
	New         int                `json:"new"`
	Regressed   int                `json:"regressed"`
	Transitions []StatusTransition `json:"transitions,omitempty"`
}

// StatusTransition es el cambio de estado de un hallazgo en una corrida de re-análisis.
type StatusTransition struct {
	FindingID string `json:"finding_id"`
	From      string `json:"from"`
	To        string `json:"to"`
}

// Tool identifica la herramienta que generó el reporte.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Flavor  string `json:"flavor"`
	Commit  string `json:"commit,omitempty"`
}

// Host describe el equipo analizado.
type Host struct {
	HostID        string  `json:"host_id"`
	Hostname      string  `json:"hostname"`
	OSFamily      string  `json:"os_family"`
	OSName        string  `json:"os_name"`
	OSVersion     string  `json:"os_version"`
	DistroFamily  *string `json:"distro_family"`
	DistroID      *string `json:"distro_id"`
	KernelVersion string  `json:"kernel_version"`
	Arch          string  `json:"arch"`
	Environment   string  `json:"environment"`
	EOL           *EOL    `json:"eol,omitempty"`
}

// EOL indica si el sistema operativo está fuera de soporte del fabricante.
type EOL struct {
	IsEOL   bool    `json:"is_eol"`
	EOLDate *string `json:"eol_date"`
	Source  string  `json:"source,omitempty"`
}

// Options registra las opciones con que se ejecutó el análisis.
type Options struct {
	DomainsEnabled  []string `json:"domains_enabled"`
	FullDisk        bool     `json:"full_disk"`
	LiveMinSeverity string   `json:"live_min_severity"`
	CPUs            int      `json:"cpus"`
}

// VulnDBInfo describe la base de vulnerabilidades usada.
type VulnDBInfo struct {
	Version     string   `json:"version"`
	GeneratedAt string   `json:"generated_at"`
	AgeDays     int      `json:"age_days"`
	Stale       bool     `json:"stale"`
	Sources     []string `json:"sources,omitempty"`
}

// SkippedCheck es una verificación omitida por falta de privilegios.
type SkippedCheck struct {
	Domain string `json:"domain"`
	Check  string `json:"check"`
	Reason string `json:"reason"`
}

// DomainResult es el resultado de un dominio de análisis.
type DomainResult struct {
	Domain         string   `json:"domain"`
	Status         string   `json:"status"`
	StartedAt      *string  `json:"started_at"`
	FinishedAt     *string  `json:"finished_at"`
	FindingsCount  int      `json:"findings_count"`
	ItemsInspected int      `json:"items_inspected"`
	Reason         *string  `json:"reason"`
	LimitedBy      []string `json:"limited_by"`
}

// Finding es un problema detectado.
type Finding struct {
	Fingerprint    string                 `json:"fingerprint"`
	RuleID         string                 `json:"rule_id"`
	Domain         string                 `json:"domain"`
	Category       string                 `json:"category,omitempty"`
	Title          string                 `json:"title"`
	Severity       string                 `json:"severity"`
	CVSS           *CVSS                  `json:"cvss"`
	KnownExploited bool                   `json:"known_exploited"`
	EPSS           *float64               `json:"epss"`
	Exposure       string                 `json:"exposure"`
	PriorityScore  int                    `json:"priority_score"`
	PriorityBand   string                 `json:"priority_band"`
	Evidence       map[string]interface{} `json:"evidence"`
	EvidenceKey    string                 `json:"evidence_key"`
	Risk           string                 `json:"risk"`
	Remediation    *Remediation           `json:"remediation,omitempty"`
	Verification   *Verification          `json:"verification,omitempty"`
	References     []Reference            `json:"references"`
	VulnIDs        []string               `json:"vuln_ids,omitempty"`
	DetectedAt     string                 `json:"detected_at"`
	DiffStatus     *string                `json:"diff_status"`
	MalwareIntel   *MalwareIntel          `json:"malware_intel,omitempty"`

	// Reconciliación incremental y timeline por hallazgo (esquema 1.5.0, spec 009).
	// Aditivos y opcionales: lectores 1.4.0 los ignoran.
	// Status es uno de StatusStillOpen/Resolved/New/Regressed/Unverified.
	Status string `json:"status,omitempty"`
	// FirstSeen se arrastra entre re-análisis y nunca retrocede en el tiempo (FR-011).
	FirstSeen string `json:"first_seen,omitempty"`
	// ResolvedAt está presente si y solo si Status == StatusResolved; se limpia al regresar.
	ResolvedAt *string `json:"resolved_at,omitempty"`
	// LastChecked es la corrida que verificó por última vez el estado del hallazgo.
	LastChecked string `json:"last_checked,omitempty"`

	// Confianza + evidencia del incidente (esquema 1.7.0, spec 012; aditivos, opcionales). Confidence
	// es uno de ConfidenceConfirmed/Probable/Suspected/Unverifiable; EvidenceSignals lista las señales
	// que lo respaldan (hash, YARA, versión en rango, aviso, KEV...).
	Confidence      string   `json:"confidence,omitempty"`
	EvidenceSignals []Signal `json:"evidence_signals,omitempty"`

	// Consolidación y supresión (esquema 1.8.0, spec 013; aditivos, opcionales). AffectedLocations
	// lista todas las ubicaciones de una misma vulnerabilidad consolidada (FR-014); Suppressed marca
	// un hallazgo que el baseline/exclusión evitó como amenaza, con su evidencia (FR-005/FR-015).
	AffectedLocations   []string `json:"affected_locations,omitempty"`
	AffectedCount       int      `json:"affected_count,omitempty"`
	Suppressed          bool     `json:"suppressed,omitempty"`
	SuppressionEvidence []Signal `json:"suppression_evidence,omitempty"`

	// Señales internas para el cálculo de prioridad (no se serializan).
	ProcessActive   bool `json:"-"`
	ConfirmedThreat bool `json:"-"`
}

// CVSS es la puntuación CVSS de una vulnerabilidad.
type CVSS struct {
	Version string  `json:"version"`
	Score   float64 `json:"score"`
	Vector  string  `json:"vector,omitempty"`
}

// Remediation agrupa los pasos de corrección de un hallazgo.
type Remediation struct {
	Steps        []RemediationStep `json:"steps"`
	Generic      bool              `json:"generic"`
	OSFamily     string            `json:"os_family,omitempty"`
	DistroFamily *string           `json:"distro_family"`
}

// RemediationStep es un paso concreto. La herramienta nunca lo ejecuta.
type RemediationStep struct {
	Order          int     `json:"order"`
	Description    string  `json:"description"`
	Command        *string `json:"command"`
	RequiresAdmin  bool    `json:"requires_admin"`
	RequiresReboot bool    `json:"requires_reboot"`
	Notes          *string `json:"notes"`
	Phase          string  `json:"phase,omitempty"`
}

// Verification describe cómo comprobar que la corrección funcionó.
type Verification struct {
	Description string  `json:"description"`
	Command     *string `json:"command"`
}

// Reference es una referencia externa (CVE, CIS, proveedor...).
type Reference struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
	URL  string `json:"url,omitempty"`
}

// Component es un paquete del sistema o dependencia de aplicación.
type Component struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Ecosystem    string   `json:"ecosystem"`
	PURL         string   `json:"purl,omitempty"`
	Source       string   `json:"source"`
	Locations    []string `json:"locations,omitempty"`
	OwnerPackage *string  `json:"owner_package"`
	VulnIDs      []string `json:"vuln_ids,omitempty"`

	// Campos de la spec 007 (esquema 1.3.0), solo en dependencias de aplicaciones.

	// Origin es dónde se encontró: binary | installed | manifest | toolchain.
	Origin string `json:"origin,omitempty"`
	// Direct indica si es directa (solo con origin = manifest); nil = no se sabe.
	Direct *bool `json:"direct,omitempty"`
	// Owner es quién provee el programa o el paquete instalado.
	Owner *DepOwner `json:"owner,omitempty"`
	// Env es el entorno de un paquete instalado (PyPI).
	Env *DepEnv `json:"env,omitempty"`
	// ProjectDir es la carpeta del proyecto (lockfile) o del código del programa.
	ProjectDir string `json:"project_dir,omitempty"`
	// TestFixture indica que la ubicación está en una carpeta de prueba.
	TestFixture bool `json:"test_fixture,omitempty"`
}

// Valores de Component.Origin.
const (
	OriginBinary    = "binary"
	OriginInstalled = "installed"
	OriginManifest  = "manifest"
	OriginToolchain = "toolchain"
)

// DepOwner es el dueño de un programa compilado o de un paquete instalado (spec 007).
type DepOwner struct {
	// Kind: os_package | snap | flatpak | homebrew | source | toolchain | vendor | cache.
	Kind string `json:"kind"`
	// Name es el paquete, snap, id de flatpak, fórmula, DisplayName o carpeta de la aplicación.
	Name string `json:"name,omitempty"`
	// Dir es la carpeta de la aplicación, del código o de la instalación.
	Dir string `json:"dir,omitempty"`
	// Manager es el gestor del SO para os_package (apt-get, dnf, yum, zypper, apk, pacman, brew).
	Manager string `json:"manager,omitempty"`
	// Scope indica si un flatpak es de sistema o de usuario (system | user).
	Scope string `json:"scope,omitempty"`
}

// Valores de DepOwner.Kind (además de OwnerOSPackage, definido en malware.go).
const (
	OwnerSnap      = "snap"
	OwnerFlatpak   = "flatpak"
	OwnerHomebrew  = "homebrew"
	OwnerSource    = "source"
	OwnerToolchain = "toolchain"
	OwnerVendor    = "vendor"
)

// DepEnv es el entorno de un paquete instalado (spec 007).
type DepEnv struct {
	// Kind: venv | conda | pyenv | framework | base | system | local | broken.
	Kind string `json:"kind"`
	Root string `json:"root"`
	// Interpreter es la ruta completa del intérprete; vacía en system y broken.
	Interpreter string `json:"interpreter,omitempty"`
	// Scope: user | system.
	Scope string `json:"scope"`
}

// Summary resume los hallazgos.
type Summary struct {
	BySeverity  SeverityCounts `json:"by_severity"`
	ByDomain    map[string]int `json:"by_domain"`
	MaxSeverity *string        `json:"max_severity"`
	ExitCode    int            `json:"exit_code"`
}

// SeverityCounts cuenta hallazgos por severidad.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// Add suma un hallazgo de la severidad dada.
func (c *SeverityCounts) Add(sev string) {
	switch sev {
	case SeverityCritical:
		c.Critical++
	case SeverityHigh:
		c.High++
	case SeverityMedium:
		c.Medium++
	case SeverityLow:
		c.Low++
	default:
		c.Info++
	}
}

// Total devuelve el total de hallazgos.
func (c SeverityCounts) Total() int { return c.Critical + c.High + c.Medium + c.Low + c.Info }

// Diff compara un análisis con el anterior del mismo host.
type Diff struct {
	PreviousScanID       string   `json:"previous_scan_id"`
	New                  int      `json:"new"`
	Pending              int      `json:"pending"`
	Resolved             int      `json:"resolved"`
	ResolvedFingerprints []string `json:"resolved_fingerprints,omitempty"`
}

// Warning es un problema no fatal durante el análisis.
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Domain  string `json:"domain,omitempty"`
}

// SeverityRank devuelve un rango numérico (critical=4 ... info=0, desconocido=-1).
func SeverityRank(sev string) int {
	switch sev {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	case SeverityInfo:
		return 0
	}
	return -1
}

// ExitCodeFor mapea la severidad máxima al código de salida (0..4).
func ExitCodeFor(maxSeverity string) int {
	r := SeverityRank(maxSeverity)
	if r <= 0 {
		return 0
	}
	return r
}

// Acciones de una solución (Fix).
const (
	FixUpgrade             = "upgrade"
	FixReinstall           = "reinstall"
	FixUpdateDependency    = "update_dependency"
	FixReinstallDependency = "reinstall_dependency"
	FixQuarantine          = "quarantine"
	FixClosePort           = "close_port"
	FixEditConfig          = "edit_config"
	FixUpgradeOS           = "upgrade_os"
	FixReboot              = "reboot"
	FixManual              = "manual"
	FixRemoveDependency    = "remove_dependency"
)

// FixPlan es la lista ordenada de soluciones de un análisis (specs/003, data-model).
type FixPlan struct {
	Fixes          []Fix     `json:"fixes"`
	Totals         FixTotals `json:"totals"`
	PreviousScanID *string   `json:"previous_scan_id"`
	Recap          *FixRecap `json:"recap"`
}

// Fix es una acción única que corrige uno o varios hallazgos.
type Fix struct {
	// ID estable entre análisis: "FIX-" + 6 hex en mayúsculas de sha256(Key).
	ID        string    `json:"id"`
	Key       string    `json:"key"`
	Action    string    `json:"action"`
	Target    FixTarget `json:"target"`
	Title     string    `json:"title"`
	ToVersion *string   `json:"to_version,omitempty"`
	// ToVersionDev indica que to_version es una versión de desarrollo (spec 007).
	ToVersionDev    bool      `json:"to_version_dev,omitempty"`
	Severity        string    `json:"severity"`
	Score           int       `json:"score"`
	Counts          FixCounts `json:"counts"`
	Fingerprints    []string  `json:"fingerprints"`
	Domains         []string  `json:"domains"`
	RequiresAdmin   bool      `json:"requires_admin"`
	RequiresReboot  bool      `json:"requires_reboot"`
	Applyable       bool      `json:"applyable"`
	GuideOnlyReason string    `json:"guide_only_reason,omitempty"`
	FixCommand      string    `json:"fix_command"`
	// FixAvailability indica si existe una corrección real y utilizable (esquema 1.7.0, spec 012):
	// available | no_fix | no_fix_data | dev_only | not_applicable. Aditivo; opcional.
	FixAvailability string `json:"fix_availability,omitempty"`
}

// FixTarget es el objeto sobre el que actúa la solución.
type FixTarget struct {
	Kind      string   `json:"kind"` // package | dependency | file_set | port | config | system
	Name      string   `json:"name"`
	Ecosystem string   `json:"ecosystem,omitempty"`
	Location  string   `json:"location,omitempty"`
	Paths     []string `json:"paths,omitempty"`
	Port      int      `json:"port,omitempty"`
	Proto     string   `json:"proto,omitempty"`
}

// FixCounts cuenta los hallazgos cubiertos por severidad.
type FixCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Total    int `json:"total"`
}

// FixTotals resume el plan.
type FixTotals struct {
	Fixes           int            `json:"fixes"`
	FindingsCovered int            `json:"findings_covered"`
	BySeverity      SeverityCounts `json:"by_severity"`
}

// FixRecap compara el plan con el del análisis anterior (FR-016).
type FixRecap struct {
	Resolved []FixRecapItem `json:"resolved"`
	Pending  []string       `json:"pending"`
	New      []string       `json:"new"`
}

// FixRecapItem es una solución resuelta y cuántos hallazgos eliminó.
type FixRecapItem struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Findings int    `json:"findings"`
}

// Marcas del operador (esquema 1.4.0, spec 008; constitución IV, "Marcas del operador").
const (
	MarkFalsePositive = "false_positive"
	MarkAccepted      = "accepted"
)

// OperatorMark es una marca vigente del operador sobre un hallazgo (evidence.operator_mark).
type OperatorMark struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	By     string `json:"by"`
	At     string `json:"at"`
}

// ExpiredMark es una marca que dejó de valer porque el archivo cambió desde que se marcó
// (evidence.operator_mark_expired).
type ExpiredMark struct {
	OperatorMark
	SHA256Marked string `json:"sha256_marked"`
}
