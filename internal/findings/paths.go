package findings

import (
	rs "server-analytic/pkg/reportschema"
)

// Correlación de caminos de ataque por reglas deterministas (spec 011, US3).
//
// Un camino se emite SOLO cuando TODAS las condiciones de su regla están presentes en el análisis
// (FR-008); nunca por inferencia especulativa ni por IA (FR-015). La correlación es lineal sobre los
// hallazgos y reproducible: las mismas entradas producen los mismos caminos.

// pathCondition es una condición de una regla de camino: un predicado sobre un hallazgo.
type pathCondition struct {
	name string
	pred func(f rs.Finding) bool
}

// pathRule es una regla de camino de ataque versionada y embebida en el binario.
type pathRule struct {
	id, title, why string
	conditions     []pathCondition
}

// Predicados reutilizables (solo leen atributos ya presentes en los hallazgos).

func isReachableService(f rs.Finding) bool {
	return f.Domain == rs.DomainNetworkPorts && evBool(f, "externally_reachable")
}

func isReachableVulnerableService(f rs.Finding) bool {
	return isReachableService(f) && evBool(f, "vulnerable_version")
}

func isWeakCredential(f rs.Finding) bool {
	if f.Domain != rs.DomainAccounts {
		return false
	}
	switch ev(f, "issue") {
	case "default_password", "empty_password", "passwd_notreqd":
		return true
	}
	return false
}

func isExposedSecret(f rs.Finding) bool {
	return f.Domain == rs.DomainFilesystem && (f.RuleID == "SA-FS-SEC-001" || f.RuleID == "SA-FS-SEC-002" || f.RuleID == "SA-FS-SEC-003")
}

// pathRules es el conjunto inicial de reglas de camino (versionado, embebido). Ampliable.
var pathRules = []pathRule{
	{
		id: "SA-PATH-001", title: "Entrada por servicio expuesto vulnerable",
		why:        "Un servicio accesible desde la red corre una versión con vulnerabilidades conocidas: es una vía de entrada directa.",
		conditions: []pathCondition{{"servicio expuesto y vulnerable", isReachableVulnerableService}},
	},
	{
		id: "SA-PATH-002", title: "Servicio expuesto con credenciales débiles",
		why:        "Hay un servicio accesible desde la red y, a la vez, credenciales débiles o por defecto en el equipo: un atacante puede entrar y tomar control.",
		conditions: []pathCondition{{"servicio expuesto", isReachableService}, {"credencial débil", isWeakCredential}},
	},
	{
		id: "SA-PATH-003", title: "Secreto expuesto junto a servicio accesible",
		why:        "Un secreto en texto plano con permisos abiertos coexiste con un servicio accesible desde la red: facilita el acceso o el movimiento lateral.",
		conditions: []pathCondition{{"secreto expuesto", isExposedSecret}, {"servicio expuesto", isReachableService}},
	},
}

// Correlate aplica las reglas de camino sobre los hallazgos y devuelve los caminos de ataque cuyas
// condiciones están TODAS presentes (spec 011, US3; FR-007/FR-008). Determinista.
func Correlate(fs []rs.Finding) []rs.AttackPath {
	var out []rs.AttackPath
	for _, r := range pathRules {
		fpSet := map[string]bool{}
		var fps []string
		allMet := true
		for _, c := range r.conditions {
			matched := false
			for i := range fs {
				if c.pred(fs[i]) {
					matched = true
					if fp := fs[i].Fingerprint; fp != "" && !fpSet[fp] {
						fpSet[fp] = true
						fps = append(fps, fp)
					}
				}
			}
			if !matched {
				allMet = false
				break
			}
		}
		if !allMet || len(fps) == 0 {
			continue
		}
		out = append(out, rs.AttackPath{
			ID: r.id, Title: r.title, Severity: maxSeverityOf(fs, fpSet), Why: r.why,
			FindingFingerprints: fps, ConditionsMet: true,
		})
	}
	return out
}

// maxSeverityOf devuelve la severidad máxima de los hallazgos cuyos fingerprints están en el set.
func maxSeverityOf(fs []rs.Finding, fpSet map[string]bool) string {
	max := rs.SeverityInfo
	for i := range fs {
		if fpSet[fs[i].Fingerprint] && rs.SeverityRank(fs[i].Severity) > rs.SeverityRank(max) {
			max = fs[i].Severity
		}
	}
	return max
}

func ev(f rs.Finding, k string) string {
	if f.Evidence == nil {
		return ""
	}
	s, _ := f.Evidence[k].(string)
	return s
}

func evBool(f rs.Finding, k string) bool {
	if f.Evidence == nil {
		return false
	}
	b, _ := f.Evidence[k].(bool)
	return b
}
