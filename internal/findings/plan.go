package findings

import (
	"fmt"
	"sort"

	rs "server-analytic/pkg/reportschema"
)

// Action es una acción del plan: uno o varios hallazgos que se corrigen juntos.
type Action struct {
	Band     string
	Score    int
	Severity string
	Title    string
	Domain   string
	Findings []rs.Finding
}

// Fingerprints devuelve los fingerprints de la acción.
func (a Action) Fingerprints() []string {
	out := make([]string, len(a.Findings))
	for i, f := range a.Findings {
		out[i] = f.Fingerprint
	}
	return out
}

// BuildActionPlan agrupa los hallazgos de vulnerabilidades del mismo componente en una
// sola acción y ordena por banda (P1 primero), puntuación, severidad y dominio.
func BuildActionPlan(fs []rs.Finding) []Action {
	groups := map[string]*Action{}
	var order []string
	for _, f := range fs {
		key := f.Fingerprint
		comp, _ := f.Evidence["component"].(map[string]any)
		if (f.Domain == rs.DomainOSPackages || f.Domain == rs.DomainAppDependencies) && comp != nil {
			key = fmt.Sprintf("%s|%v|%v|%v", f.Domain, comp["ecosystem"], comp["name"], comp["location"])
		}
		a, ok := groups[key]
		if !ok {
			a = &Action{Band: f.PriorityBand, Score: f.PriorityScore, Severity: f.Severity, Title: f.Title, Domain: f.Domain}
			groups[key] = a
			order = append(order, key)
		}
		a.Findings = append(a.Findings, f)
		if f.PriorityScore > a.Score {
			a.Score = f.PriorityScore
		}
		if f.PriorityBand < a.Band {
			a.Band = f.PriorityBand
		}
		if rs.SeverityRank(f.Severity) > rs.SeverityRank(a.Severity) {
			a.Severity = f.Severity
		}
	}
	out := make([]Action, 0, len(order))
	for _, k := range order {
		a := groups[k]
		if len(a.Findings) > 1 {
			comp, _ := a.Findings[0].Evidence["component"].(map[string]any)
			a.Title = fmt.Sprintf("Actualizar %v %v (%d vulnerabilidades)", comp["name"], comp["version"], len(a.Findings))
			// Dentro del grupo, la más grave primero.
			sort.SliceStable(a.Findings, func(i, j int) bool { return a.Findings[i].PriorityScore > a.Findings[j].PriorityScore })
		}
		out = append(out, *a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Band != b.Band {
			return a.Band < b.Band
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if ra, rb := rs.SeverityRank(a.Severity), rs.SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		return a.Domain < b.Domain
	})
	return out
}
