package findings

import rs "server-analytic/pkg/reportschema"

// Estados de diff.
const (
	DiffNew      = "new"
	DiffPending  = "pending"
	DiffResolved = "resolved"
)

// Diff compara el análisis actual con el anterior por fingerprint y marca diff_status en
// cada hallazgo del actual (FR-022).
//
// Solo se comparan los dominios analizados en ambas ejecuciones: un hallazgo de un dominio
// que no se analizó ahora no cuenta como "resuelto", ni uno de un dominio nuevo como "nuevo".
func Diff(prev, curr *rs.Report) rs.Diff {
	d := rs.Diff{PreviousScanID: prev.ScanID}
	common := commonDomains(prev, curr)
	prevFP := map[string]bool{}
	for _, f := range prev.Findings {
		if common(f.Domain) {
			prevFP[f.Fingerprint] = true
		}
	}
	currFP := map[string]bool{}
	for i := range curr.Findings {
		f := &curr.Findings[i]
		currFP[f.Fingerprint] = true
		if !common(f.Domain) {
			continue
		}
		st := DiffNew
		if prevFP[f.Fingerprint] {
			st = DiffPending
			d.Pending++
		} else {
			d.New++
		}
		s := st
		f.DiffStatus = &s
	}
	for _, f := range prev.Findings {
		if common(f.Domain) && !currFP[f.Fingerprint] {
			d.Resolved++
			d.ResolvedFingerprints = append(d.ResolvedFingerprints, f.Fingerprint)
		}
	}
	return d
}

func commonDomains(a, b *rs.Report) func(string) bool {
	if len(a.Options.DomainsEnabled) == 0 || len(b.Options.DomainsEnabled) == 0 {
		return func(string) bool { return true }
	}
	inA := map[string]bool{}
	for _, d := range a.Options.DomainsEnabled {
		inA[d] = true
	}
	both := map[string]bool{}
	for _, d := range b.Options.DomainsEnabled {
		if inA[d] {
			both[d] = true
		}
	}
	return func(d string) bool { return both[d] }
}
