package report

import (
	"sort"
	"strings"

	rs "server-analytic/pkg/reportschema"
)

// Consolidate agrupa los hallazgos de vulnerabilidad que comparten la misma vulnerabilidad y el
// mismo paquete+versión en UN hallazgo con todas las ubicaciones afectadas (spec 013, FR-014).
// Determinista: ordena las ubicaciones; el hallazgo que queda es el de la primera ubicación. Los
// hallazgos no agrupables (sin componente/vuln) se devuelven intactos.
func Consolidate(fs []rs.Finding) []rs.Finding {
	type group struct {
		idx   int      // índice en out del representante
		count int      // cuántos hallazgos se agruparon (incluye los de ubicación vacía)
		locs  []string // ubicaciones conocidas (no vacías)
	}
	groups := map[string]*group{}
	var out []rs.Finding
	for i := range fs {
		f := fs[i]
		key, loc := consolidationKey(&f)
		if key == "" { // no consolidable
			out = append(out, f)
			continue
		}
		if g, ok := groups[key]; ok {
			g.count++
			if loc != "" {
				g.locs = append(g.locs, loc)
			}
			continue // se absorbe en el representante
		}
		out = append(out, f)
		g := &group{idx: len(out) - 1, count: 1}
		if loc != "" {
			g.locs = append(g.locs, loc)
		}
		groups[key] = g
	}
	// Fijar conteo/ubicaciones en los representantes que agruparon más de un hallazgo (aunque las
	// ubicaciones sean vacías: el conteo no se pierde).
	for _, g := range groups {
		if g.count <= 1 {
			continue
		}
		sort.Strings(g.locs)
		g.locs = dedupStrings(g.locs)
		out[g.idx].AffectedCount = g.count
		if len(g.locs) > 0 {
			out[g.idx].AffectedLocations = g.locs
		}
	}
	return out
}

// consolidationKey devuelve la clave (vuln + paquete + versión) y la ubicación de un hallazgo de
// vulnerabilidad de dependencias/paquetes del SO; "" si no es consolidable.
func consolidationKey(f *rs.Finding) (key, location string) {
	if f.Domain != rs.DomainAppDependencies && f.Domain != rs.DomainOSPackages {
		return "", ""
	}
	if len(f.VulnIDs) == 0 {
		return "", ""
	}
	comp, _ := f.Evidence["component"].(map[string]any)
	if comp == nil {
		return "", ""
	}
	name, _ := comp["name"].(string)
	version, _ := comp["version"].(string)
	if name == "" {
		return "", ""
	}
	location, _ = comp["location"].(string)
	vids := append([]string{}, f.VulnIDs...)
	sort.Strings(vids)
	return strings.Join(vids, ",") + "|" + name + "|" + version, location
}

func dedupStrings(s []string) []string {
	out := s[:0]
	var last string
	for i, v := range s {
		if i == 0 || v != last {
			out = append(out, v)
		}
		last = v
	}
	return out
}
