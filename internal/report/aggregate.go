package report

import (
	"sort"
	"sync"
	"time"

	"server-analytic/internal/engine/events"
	"server-analytic/internal/findings"
	rs "server-analytic/pkg/reportschema"
)

// Aggregator acumula hallazgos y advertencias desde el bus para el reporte final.
type Aggregator struct {
	mu       sync.Mutex
	byFP     map[string]int
	findings []rs.Finding
	warnings []rs.Warning
}

// NewAggregator crea un agregador.
func NewAggregator() *Aggregator { return &Aggregator{byFP: map[string]int{}} }

// Handle es el suscriptor síncrono del bus.
func (a *Aggregator) Handle(e events.Event) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch e.Type {
	case events.FindingType:
		if e.Finding == nil {
			return
		}
		f := *e.Finding
		if i, ok := a.byFP[f.Fingerprint]; ok {
			a.findings[i] = findings.Merge(a.findings[i], f)
			return
		}
		a.byFP[f.Fingerprint] = len(a.findings)
		a.findings = append(a.findings, f)
	case events.Warning:
		a.warnings = append(a.warnings, rs.Warning{Code: e.Code, Message: e.Message, Domain: e.Domain})
	}
}

// AddWarning agrega una advertencia fuera del bus.
func (a *Aggregator) AddWarning(w rs.Warning) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.warnings = append(a.warnings, w)
}

// Findings devuelve una copia de los hallazgos acumulados.
func (a *Aggregator) Findings() []rs.Finding {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]rs.Finding{}, a.findings...)
}

// Meta son los datos del análisis que no vienen del bus.
type Meta struct {
	ScanID     string
	Tool       rs.Tool
	Host       rs.Host
	StartedAt  time.Time
	FinishedAt *time.Time
	Status     string
	Privilege  string
	Skipped    []rs.SkippedCheck
	Options    rs.Options
	VulnDB     *rs.VulnDBInfo
	Domains    []rs.DomainResult
	Components []rs.Component
}

// Build arma el reporte final.
func (a *Aggregator) Build(m Meta) *rs.Report {
	fs := a.Findings()
	fs = Consolidate(fs) // spec 013 FR-014: una vuln por paquete+versión con todas las ubicaciones
	SortFindings(fs)
	r := &rs.Report{
		SchemaVersion:       rs.SchemaVersion,
		ScanID:              m.ScanID,
		Tool:                m.Tool,
		Host:                m.Host,
		StartedAt:           m.StartedAt.UTC().Format(time.RFC3339),
		Status:              m.Status,
		Privilege:           m.Privilege,
		SkippedForPrivilege: nonNilSkips(m.Skipped),
		Options:             m.Options,
		VulnDB:              m.VulnDB,
		Domains:             m.Domains,
		Findings:            fs,
		ComponentsWithVulns: m.Components,
		Warnings:            a.warningsCopy(),
	}
	if m.FinishedAt != nil {
		s := m.FinishedAt.UTC().Format(time.RFC3339)
		r.FinishedAt = &s
		r.DurationMS = m.FinishedAt.Sub(m.StartedAt).Milliseconds()
	}
	if r.Domains == nil {
		r.Domains = []rs.DomainResult{}
	}
	if r.ComponentsWithVulns == nil {
		r.ComponentsWithVulns = []rs.Component{}
	}
	if r.Options.DomainsEnabled == nil {
		r.Options.DomainsEnabled = []string{}
	}
	// Ajustar findings_count por dominio tras fusiones.
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.Domain]++
	}
	for i := range r.Domains {
		if r.Domains[i].LimitedBy == nil {
			r.Domains[i].LimitedBy = []string{}
		}
		r.Domains[i].FindingsCount = counts[r.Domains[i].Domain]
	}
	r.Summary = Summarize(fs)
	return r
}

func (a *Aggregator) warningsCopy() []rs.Warning {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]rs.Warning{}, a.warnings...)
}

// Summarize calcula el resumen y el código de salida.
func Summarize(fs []rs.Finding) rs.Summary {
	s := rs.Summary{ByDomain: map[string]int{}}
	max := ""
	for _, f := range fs {
		// spec 009 FR-005: en el re-análisis, los resueltos y los no verificados no cuentan
		// en el resumen ni en el código de salida (los análisis normales no fijan Status).
		if f.Status == rs.StatusResolved || f.Status == rs.StatusUnverified {
			continue
		}
		s.BySeverity.Add(f.Severity)
		s.ByDomain[f.Domain]++
		if rs.SeverityRank(f.Severity) > rs.SeverityRank(max) {
			max = f.Severity
		}
	}
	if max != "" {
		s.MaxSeverity = &max
	}
	s.ExitCode = rs.ExitCodeFor(max)
	return s
}

// SortFindings ordena por banda, puntuación, severidad y dominio (orden del plan).
func SortFindings(fs []rs.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.PriorityBand != b.PriorityBand {
			return a.PriorityBand < b.PriorityBand
		}
		if a.PriorityScore != b.PriorityScore {
			return a.PriorityScore > b.PriorityScore
		}
		if ra, rb := rs.SeverityRank(a.Severity), rs.SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		return a.Title < b.Title
	})
}

func nonNilSkips(s []rs.SkippedCheck) []rs.SkippedCheck {
	if s == nil {
		return []rs.SkippedCheck{}
	}
	return s
}
