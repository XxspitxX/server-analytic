package findings

import rs "server-analytic/pkg/reportschema"

// Confianza + evidencia por incidente (spec 012). Vocabulario único para malware y vulnerabilidades:
// confirmed | probable | suspected | unverifiable. Determinista, sin IA.

// MalwareConfidence deriva la confianza y las señales de evidencia de un hallazgo de malware a partir
// de su ficha (spec 012, US1). Regla honesta (FR-001/FR-002/FR-004):
//   - cualquier señal FUERTE (hash conocido o firma YARA) ⇒ confirmed;
//   - solo señales débiles (heurística), sin hash/firma ⇒ suspected (NUNCA confirmed).
// La evidencia lista todas las señales que respaldan el incidente.
func MalwareConfidence(mi *rs.MalwareIntel) (confidence string, signals []rs.Signal) {
	if mi == nil {
		return "", nil
	}
	strong := false
	for _, m := range mi.Matches {
		kind, strength := signalFor(m.Engine)
		if strength == rs.StrengthStrong {
			strong = true
		}
		signals = append(signals, rs.Signal{Kind: kind, Source: m.Source, Strength: strength})
	}
	// Sin matches detallados: usar la confianza global de la ficha como una señal.
	if len(signals) == 0 {
		switch mi.Confidence {
		case rs.ConfidenceExact:
			strong = true
			signals = append(signals, rs.Signal{Kind: "malware_hash", Source: "malwarebazaar", Strength: rs.StrengthStrong})
		case rs.ConfidenceSignature:
			strong = true
			signals = append(signals, rs.Signal{Kind: "yara", Source: "yara", Strength: rs.StrengthStrong})
		case rs.ConfidenceHeuristic:
			signals = append(signals, rs.Signal{Kind: "heuristic", Source: "heuristic", Strength: rs.StrengthWeak})
		}
	}
	if strong {
		return rs.ConfidenceConfirmed, signals // FR-001: hash/firma ⇒ confirmed
	}
	return rs.ConfidenceSuspected, signals // FR-004: sin señal fuerte ⇒ nunca confirmed
}

// signalFor mapea un motor de coincidencia de malware a (kind, strength).
func signalFor(engine string) (kind, strength string) {
	switch engine {
	case rs.EngineHash:
		return "malware_hash", rs.StrengthStrong
	case rs.EngineYara:
		return "yara", rs.StrengthStrong
	case rs.EngineHeuristic:
		return "heuristic", rs.StrengthWeak
	default:
		return engine, rs.StrengthWeak
	}
}

// Annotate fija la confianza + evidencia de cada hallazgo (spec 012). Por ahora: malware (US1). La
// confianza de vulnerabilidades se añade en US2 desde el veredicto de aplicabilidad.
func Annotate(fs []rs.Finding) {
	for i := range fs {
		f := &fs[i]
		if f.Confidence != "" {
			continue // ya anotado (p. ej. una vuln no verificable fijada por su detector)
		}
		switch {
		case f.MalwareIntel != nil:
			f.Confidence, f.EvidenceSignals = MalwareConfidence(f.MalwareIntel)
		case (f.Domain == rs.DomainOSPackages || f.Domain == rs.DomainAppDependencies) && len(f.VulnIDs) > 0:
			// Un hallazgo de vulnerabilidad emitido ya pasó la verificación de rango/ecosistema de
			// Match (spec 012, FR-005/FR-006): la versión instalada está en el rango afectado del
			// componente correcto ⇒ confirmed, con su evidencia (FR-012/FR-013).
			f.Confidence = rs.ConfidenceConfirmed
			sig := []rs.Signal{
				{Kind: "version_in_range", Source: "osv", Strength: rs.StrengthStrong},
				{Kind: "advisory", Source: "vulndb", Strength: rs.StrengthStrong},
			}
			if f.KnownExploited {
				sig = append(sig, rs.Signal{Kind: "kev", Source: "cisa-kev", Strength: rs.StrengthStrong})
			}
			f.EvidenceSignals = sig
		}
	}
}
