package malintel

import (
	"encoding/hex"
	"sort"

	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
)

// EICARSHA256 es el hash del archivo de prueba antivirus EICAR.
const EICARSHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

// EICARRule es la regla YARA interna del archivo de prueba.
const EICARRule = "EICAR_Test_File"

var eicar = func() [32]byte {
	var a [32]byte
	b, _ := hex.DecodeString(EICARSHA256)
	copy(a[:], b)
	return a
}()

func confidenceRank(c string) int {
	switch c {
	case rs.ConfidenceExact:
		return 0
	case rs.ConfidenceSignature:
		return 1
	}
	return 2
}

// Classify devuelve las coincidencias de un archivo ordenadas por confianza: hash exacto,
// regla de firma y heurística (FR-005). db puede ser nil.
func Classify(db *vulndb.DB, sum [32]byte, yaraRules []string, heur []string) []rs.MalwareMatch {
	var out []rs.MalwareMatch
	if db != nil && db.HasMalwareHash(sum) {
		m := rs.MalwareMatch{Engine: rs.EngineHash, Rule: "sha256", Confidence: rs.ConfidenceExact, Type: rs.MalwareUnknown, Source: "malwarebazaar"}
		if f, ok := db.FamilyOf(sum); ok {
			m.Family, m.Type = f.ID, f.Type
		}
		if sum == eicar {
			m.Family, m.Type = "", rs.MalwareTest
		}
		out = append(out, m)
	}
	for _, r := range yaraRules {
		m := rs.MalwareMatch{Engine: rs.EngineYara, Rule: r, Confidence: rs.ConfidenceSignature, Type: rs.MalwareUnknown, Source: "yara-forge"}
		if r == EICARRule {
			m.Type, m.Source = rs.MalwareTest, "server-analytic"
		} else if ri, ok := db.RuleIntel(r); ok {
			m.Family, m.Type = ri.Family, ri.Type
		}
		out = append(out, m)
	}
	for _, h := range heur {
		out = append(out, rs.MalwareMatch{Engine: rs.EngineHeuristic, Rule: h, Confidence: rs.ConfidenceHeuristic, Type: HeuristicType(h), Source: "server-analytic"})
	}
	sort.SliceStable(out, func(i, j int) bool { return confidenceRank(out[i].Confidence) < confidenceRank(out[j].Confidence) })
	return out
}

// IsTest indica si la coincidencia principal es el archivo de prueba antivirus.
func IsTest(ms []rs.MalwareMatch) bool { return len(ms) > 0 && ms[0].Type == rs.MalwareTest }

// Intel arma la ficha a partir de las coincidencias (la primera manda). El veredicto por
// defecto es "Quitar"; lo reemplaza Decide (US2).
func Intel(db *vulndb.DB, ms []rs.MalwareMatch) *rs.MalwareIntel {
	in := &rs.MalwareIntel{Type: rs.MalwareUnknown, Confidence: rs.ConfidenceHeuristic, Matches: ms, Verdict: rs.VerdictRemove,
		Links: rs.MalwareLinks{Complete: true}}
	if len(ms) > 0 {
		in.Type, in.Confidence = ms[0].Type, ms[0].Confidence
		if ms[0].Family != "" {
			if f, ok := db.FamilyByID(ms[0].Family); ok {
				in.Family = &rs.MalwareFamilyRef{ID: f.ID, Name: f.Name, Curated: f.Curated}
				if vulndb.ValidMalwareType(f.Type) {
					in.Type = f.Type
				}
				in.Description, in.Entry, in.Persistence, in.Risk = f.Description, f.Entry, f.Persistence, f.Risk
			}
		}
	}
	ti := Type(in.Type)
	in.TypeLabel = ti.Label
	if in.Description == "" {
		in.Description = ti.Description
	}
	if in.Entry == "" {
		in.Entry = ti.Entry
	}
	if in.Persistence == "" {
		in.Persistence = ti.Persistence
	}
	if in.Risk == "" {
		in.Risk = ti.Risk
	}
	if db != nil {
		m := db.Manifest()
		in.IntelSource = rs.IntelSource{DBVersion: m.DBVersion, GeneratedAt: m.GeneratedAt, Stale: db.Stale()}
	}
	return in
}
