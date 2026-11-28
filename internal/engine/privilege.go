package engine

import (
	"sort"

	rs "server-analytic/pkg/reportschema"
)

// ApplyPrivilege deduplica las verificaciones omitidas y, si el análisis corre sin
// privilegios de administrador, agrega limited_by "privilege" a los dominios afectados (FR-006).
func ApplyPrivilege(domains []rs.DomainResult, skipped []rs.SkippedCheck, privilege string) ([]rs.DomainResult, []rs.SkippedCheck) {
	seen := map[string]bool{}
	out := []rs.SkippedCheck{}
	affected := map[string]bool{}
	for _, s := range skipped {
		k := s.Domain + "|" + s.Check
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
		affected[s.Domain] = true
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].Check < out[j].Check
	})
	if privilege == rs.PrivilegeLimited {
		for i := range domains {
			if affected[domains[i].Domain] {
				domains[i].LimitedBy = appendUnique(domains[i].LimitedBy, rs.LimitedPrivilege)
			}
		}
	}
	return domains, out
}
