package vulndb

import (
	"strings"

	"github.com/google/osv-scalibr/semantic"
)

// compareEcosystem traduce ecosistemas propios (no-OSV) a uno con comparación conocida.
func compareEcosystem(eco string) string {
	base := strings.SplitN(eco, ":", 2)[0]
	switch base {
	case "CentOS", "Fedora", "Amazon Linux", "Oracle Linux", "Arch Linux", "Photon OS", "openEuler":
		return "Red Hat"
	case "Windows":
		return "Maven" // comparación numérica por segmentos
	}
	return eco
}

// ecosystemCandidates devuelve las claves a probar: exacta y sin sufijos (":LTS", ":Pro").
func ecosystemCandidates(eco string) []string {
	out := []string{eco}
	if strings.HasSuffix(eco, ":LTS") {
		out = append(out, strings.TrimSuffix(eco, ":LTS"))
	}
	return out
}

// Match devuelve las vulnerabilidades que afectan a name@version en el ecosistema.
func (d *DB) Match(ecosystem, name, version string) ([]Match, error) {
	if d == nil || d.bolt == nil {
		return nil, ErrNoDB
	}
	var recs []Record
	for _, eco := range ecosystemCandidates(ecosystem) {
		r, err := d.records(eco, name)
		if err != nil {
			return nil, err
		}
		if len(r) > 0 {
			recs = r
			break
		}
	}
	if len(recs) == 0 {
		return nil, nil
	}
	cmpEco := compareEcosystem(ecosystem)
	v, err := semantic.Parse(version, cmpEco)
	if err != nil {
		// Hay avisos para este componente pero la versión no es comparable: en vez de descartarlo
		// en silencio, se devuelve una coincidencia "no verificable" (spec 012, FR-008). No afirma
		// que esté afectado; el detector lo marca con confianza unverifiable y baja prioridad.
		return []Match{{Record: recs[0], Unverifiable: true}}, nil
	}
	var out []Match
	for _, r := range recs {
		affected, fixed := isAffected(v, version, r, cmpEco)
		if !affected {
			continue
		}
		m := Match{Record: r, FixedVersion: fixed}
		m.KnownExploited = d.IsKEV(r.AllIDs()...)
		m.EPSS = d.EPSS(r.AllIDs()...)
		out = append(out, m)
	}
	return out, nil
}

// isAffected evalúa rangos OSV (introduced/fixed/last_affected) y versiones explícitas.
// Devuelve también la versión corregida aplicable (la menor "fixed" mayor que v).
func isAffected(v semantic.Version, raw string, r Record, eco string) (bool, string) {
	for _, ex := range r.Versions {
		if ex == raw {
			return true, firstFixedAbove(v, r, eco)
		}
	}
	for _, rg := range r.Ranges {
		if rg.Type == "GIT" {
			continue
		}
		affected := false
		for _, e := range rg.Events {
			switch {
			case e.Introduced != "":
				if e.Introduced == "0" {
					affected = true
				} else if c, err := v.CompareStr(e.Introduced); err == nil && c >= 0 {
					affected = true
				}
			case e.Fixed != "":
				if c, err := v.CompareStr(e.Fixed); err == nil && c >= 0 {
					affected = false
				} else if affected {
					return true, e.Fixed
				}
			case e.LastAffected != "":
				if c, err := v.CompareStr(e.LastAffected); err == nil && c > 0 {
					affected = false
				} else if affected {
					return true, ""
				}
			}
		}
		if affected {
			return true, ""
		}
	}
	return false, ""
}

// firstFixedAbove devuelve la versión corregida MÍNIMA mayor que v entre todos los rangos del
// registro (no la primera en orden de iteración), para no recomendar saltar más alto de lo
// necesario cuando hay varios `fixed`.
func firstFixedAbove(v semantic.Version, r Record, eco string) string {
	first := "" // primer fixed > v (respaldo si ninguno parsea)
	best := ""
	haveBest := false
	var bestV semantic.Version
	for _, rg := range r.Ranges {
		for _, e := range rg.Events {
			f := e.Fixed
			if f == "" {
				continue
			}
			if c, err := v.CompareStr(f); err != nil || c >= 0 { // f debe ser estrictamente > v
				continue
			}
			if first == "" {
				first = f
			}
			pv, err := semantic.Parse(f, eco)
			if err != nil {
				continue
			}
			if !haveBest {
				best, bestV, haveBest = f, pv, true
			} else if c, err := bestV.CompareStr(f); err == nil && c > 0 { // best > f ⇒ f es menor
				best, bestV = f, pv
			}
		}
	}
	if haveBest {
		return best
	}
	if first != "" {
		return first
	}
	if len(r.Fixed) > 0 {
		return r.Fixed[0]
	}
	return ""
}

// CompareVersions compara a y b con las reglas del ecosistema (dpkg, rpm, apk, semver…), las
// mismas que usa Match. ok=false si alguna no se puede interpretar.
func CompareVersions(ecosystem, a, b string) (int, bool) {
	if ecosystem == "" {
		return 0, false
	}
	v, err := semantic.Parse(a, compareEcosystem(ecosystem))
	if err != nil {
		return 0, false
	}
	c, err := v.CompareStr(b)
	if err != nil {
		return 0, false
	}
	return c, true
}
