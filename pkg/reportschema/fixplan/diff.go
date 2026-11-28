package fixplan

import rs "server-analytic/pkg/reportschema"

// Diff compara el plan del análisis anterior con el actual (FR-016): una solución que estaba
// y ya no está quedó resuelta (con los hallazgos que eliminó); la que sigue está pendiente; la
// que aparece es nueva. Los IDs son estables entre análisis.
func Diff(prev, cur []rs.Fix) *rs.FixRecap {
	r := &rs.FixRecap{Resolved: []rs.FixRecapItem{}, Pending: []string{}, New: []string{}}
	inCur := make(map[string]bool, len(cur))
	for _, f := range cur {
		inCur[f.ID] = true
	}
	inPrev := make(map[string]bool, len(prev))
	for _, f := range prev {
		inPrev[f.ID] = true
		if inCur[f.ID] {
			r.Pending = append(r.Pending, f.ID)
		} else {
			r.Resolved = append(r.Resolved, rs.FixRecapItem{ID: f.ID, Title: f.Title, Findings: f.Counts.Total})
		}
	}
	for _, f := range cur {
		if !inPrev[f.ID] {
			r.New = append(r.New, f.ID)
		}
	}
	return r
}
