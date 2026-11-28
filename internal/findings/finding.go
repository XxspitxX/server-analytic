// Package findings contiene la construcción de hallazgos, su fingerprint estable,
// la fórmula de prioridad (research R8), el plan de acción y el diff entre análisis.
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
	"unicode/utf8"

	rs "server-analytic/pkg/reportschema"
)

// MaxTitleRunes es el largo máximo del título (data-model: "máx. 120 caracteres").
const MaxTitleRunes = 120

// Spec son los datos de entrada para construir un hallazgo.
type Spec struct {
	RuleID          string
	HostID          string
	Domain          string
	Category        string
	Title           string
	Severity        string
	Risk            string
	EvidenceKey     string
	Evidence        map[string]any
	CVSS            *rs.CVSS
	KnownExploited  bool
	EPSS            *float64
	Exposure        string
	References      []rs.Reference
	VulnIDs         []string
	ProcessActive   bool
	ConfirmedThreat bool
	Remediation     *rs.Remediation
	Verification    *rs.Verification
	// Guides es la cadena de guías candidatas (familia, tipo, veredicto) que env.Build
	// prueba antes del rule_id (spec 006, FR-016).
	Guides []string
	// MalwareIntel es la ficha del malware (spec 006). No interviene en el fingerprint.
	MalwareIntel *rs.MalwareIntel
}

// Fingerprint calcula sha256(rule_id | host_id | evidence_key) en hex (64 caracteres).
func Fingerprint(ruleID, hostID, evidenceKey string) string {
	h := sha256.Sum256([]byte(ruleID + "|" + hostID + "|" + evidenceKey))
	return hex.EncodeToString(h[:])
}

// New construye un hallazgo, calcula fingerprint y prioridad.
func New(s Spec) rs.Finding {
	exp := s.Exposure
	if exp == "" {
		exp = rs.ExposureUnknown
	}
	refs := s.References
	if refs == nil {
		refs = []rs.Reference{}
	}
	ev := s.Evidence
	if ev == nil {
		ev = map[string]any{}
	}
	f := rs.Finding{
		Fingerprint:     Fingerprint(s.RuleID, s.HostID, s.EvidenceKey),
		RuleID:          s.RuleID,
		Domain:          s.Domain,
		Category:        s.Category,
		Title:           TruncateTitle(s.Title),
		Severity:        s.Severity,
		CVSS:            s.CVSS,
		KnownExploited:  s.KnownExploited,
		EPSS:            s.EPSS,
		Exposure:        exp,
		Evidence:        ev,
		EvidenceKey:     s.EvidenceKey,
		Risk:            s.Risk,
		Remediation:     s.Remediation,
		Verification:    s.Verification,
		References:      refs,
		VulnIDs:         s.VulnIDs,
		DetectedAt:      time.Now().UTC().Format(time.RFC3339),
		ProcessActive:   s.ProcessActive,
		ConfirmedThreat: s.ConfirmedThreat,
		MalwareIntel:    s.MalwareIntel,
	}
	Prioritize(&f)
	return f
}

// Prioritize recalcula priority_score y priority_band.
func Prioritize(f *rs.Finding) {
	f.PriorityScore = Score(f)
	f.PriorityBand = Band(f.PriorityScore)
}

// TruncateTitle recorta a MaxTitleRunes caracteres terminando en "…".
func TruncateTitle(t string) string {
	if utf8.RuneCountInString(t) <= MaxTitleRunes {
		return t
	}
	r := []rune(t)
	return string(r[:MaxTitleRunes-1]) + "…"
}

// Merge fusiona dos hallazgos con el mismo fingerprint: conserva la severidad más alta
// (y sus datos) y une las referencias y vuln_ids.
func Merge(a, b rs.Finding) rs.Finding {
	base, other := a, b
	if rs.SeverityRank(b.Severity) > rs.SeverityRank(a.Severity) {
		base, other = b, a
	}
	seen := map[string]bool{}
	var refs []rs.Reference
	for _, r := range append(append([]rs.Reference{}, base.References...), other.References...) {
		k := r.Type + "|" + r.ID + "|" + r.URL
		if !seen[k] {
			seen[k] = true
			refs = append(refs, r)
		}
	}
	base.References = refs
	ids := map[string]bool{}
	var vids []string
	for _, v := range append(append([]string{}, base.VulnIDs...), other.VulnIDs...) {
		if !ids[v] {
			ids[v] = true
			vids = append(vids, v)
		}
	}
	base.VulnIDs = vids
	base.KnownExploited = base.KnownExploited || other.KnownExploited
	base.ProcessActive = base.ProcessActive || other.ProcessActive
	base.ConfirmedThreat = base.ConfirmedThreat || other.ConfirmedThreat
	Prioritize(&base)
	return base
}
