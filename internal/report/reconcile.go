package report

import (
	"time"

	rs "server-analytic/pkg/reportschema"
)

// Reconcile fija el estado incremental de cada hallazgo del proyecto de un host comparando el
// reporte anterior (prev, nil en el primer análisis) con el análisis recién hecho (curr), y
// devuelve la unión de hallazgos del proyecto más el punto de progreso de la corrida
// (spec 009, US1/US2).
//
// La unión conserva los hallazgos resueltos (status = resolved) para que el timeline por
// hallazgo (first_seen / resolved_at, FR-011) y la detección de regresiones funcionen; el plan
// los excluye (FR-005). Reglas de reconciliación (R2 de research.md):
//
//   - detectado ahora, ausente antes                      -> new
//   - detectado ahora, abierto/nuevo antes                 -> still_open
//   - detectado ahora, resuelto antes                      -> regressed (resolved_at se limpia)
//   - no detectado, abierto antes, dominio re-escaneado     -> resolved (resolved_at = now)
//   - no detectado, resuelto antes                          -> resolved (se conserva resolved_at)
//   - no detectado, dominio NO re-escaneado                 -> unverified (nunca resuelto en silencio, FR-008)
//
// Las marcas del operador vigentes (falso positivo / aceptado) excluyen al hallazgo de los
// conteos de abiertos y de resueltos-por-corrección (FR-003, constitución IV); el hallazgo
// conserva su estado de detección pero no suma en el progreso.
func Reconcile(prev, curr *rs.Report, now time.Time) (merged []rs.Finding, pp rs.ProgressPoint) {
	nowStr := now.UTC().Format(time.RFC3339)
	pp.At = nowStr

	freshByFP := make(map[string]bool, len(curr.Findings))
	for i := range curr.Findings {
		freshByFP[curr.Findings[i].Fingerprint] = true
	}
	prevByFP := map[string]rs.Finding{}
	if prev != nil {
		for _, f := range prev.Findings {
			prevByFP[f.Fingerprint] = f
		}
	}

	addTransition := func(fp, from, to string) {
		pp.Transitions = append(pp.Transitions, rs.StatusTransition{FindingID: fp, From: from, To: to})
	}

	// 1) Hallazgos detectados en esta corrida.
	for i := range curr.Findings {
		fc := curr.Findings[i]
		prior, had := prevByFP[fc.Fingerprint]
		excluded := hasActiveMark(fc)

		fc.FirstSeen = firstSeen(prior, had, fc, nowStr)
		fc.LastChecked = nowStr
		fc.ResolvedAt = nil

		switch {
		case !had:
			fc.Status = rs.StatusNew
			if !excluded {
				pp.New++
			}
			addTransition(fc.Fingerprint, "", rs.StatusNew)
		case prior.Status == rs.StatusResolved:
			fc.Status = rs.StatusRegressed
			if !excluded {
				pp.Regressed++
			}
			addTransition(fc.Fingerprint, rs.StatusResolved, rs.StatusRegressed)
		default:
			fc.Status = rs.StatusStillOpen
			// Persistir un hallazgo ya conocido no es una transición "interesante": se omite
			// para mantener compacto el ledger (R4).
		}
		if !excluded && (fc.Status == rs.StatusStillOpen || fc.Status == rs.StatusNew || fc.Status == rs.StatusRegressed) {
			pp.Open++
		}
		merged = append(merged, fc)
	}

	// 2) Hallazgos del proyecto anterior que no se detectaron en esta corrida.
	for _, fp := range findingsOf(prev) {
		if freshByFP[fp.Fingerprint] {
			continue
		}
		switch {
		case !scannedNow(curr, fp.Domain):
			// No se pudo re-verificar: unverified, nunca resuelto en silencio (FR-008).
			from := fp.Status
			fp.Status = rs.StatusUnverified
			// first_seen y resolved_at se conservan; last_checked no cambia (no se verificó).
			if from != rs.StatusUnverified {
				addTransition(fp.Fingerprint, from, rs.StatusUnverified)
			}
			merged = append(merged, fp)
		case fp.Status == rs.StatusResolved:
			// Sigue resuelto: se conserva resolved_at; cuenta en el acumulado.
			fp.LastChecked = nowStr
			merged = append(merged, fp)
		default:
			// Dejó de detectarse en un dominio re-escaneado: recién resuelto.
			from := fp.Status
			if from == "" {
				from = rs.StatusStillOpen
			}
			fp.Status = rs.StatusResolved
			fp.ResolvedAt = &nowStr
			fp.LastChecked = nowStr
			addTransition(fp.Fingerprint, from, rs.StatusResolved)
			merged = append(merged, fp)
		}
	}

	// Resolved del punto de progreso = total acumulado de resueltos en el proyecto (SC-004).
	for i := range merged {
		if merged[i].Status == rs.StatusResolved {
			pp.Resolved++
		}
	}
	return merged, pp
}

// firstSeen determina el first_seen de un hallazgo detectado, arrastrándolo del anterior y sin
// permitir que retroceda en el tiempo (FR-011, R3).
func firstSeen(prior rs.Finding, had bool, fc rs.Finding, nowStr string) string {
	if had {
		if prior.FirstSeen != "" {
			return prior.FirstSeen
		}
		if prior.DetectedAt != "" {
			return prior.DetectedAt
		}
	}
	if fc.DetectedAt != "" {
		return fc.DetectedAt
	}
	return nowStr
}

// scannedNow indica si el dominio se re-escaneó en esta corrida. Si no hay lista de dominios
// (compatibilidad), se asume que todos se escanearon.
func scannedNow(curr *rs.Report, domain string) bool {
	if len(curr.Options.DomainsEnabled) == 0 {
		return true
	}
	for _, d := range curr.Options.DomainsEnabled {
		if d == domain {
			return true
		}
	}
	return false
}

// findingsOf devuelve los hallazgos del reporte anterior (nil-safe).
func findingsOf(prev *rs.Report) []rs.Finding {
	if prev == nil {
		return nil
	}
	return prev.Findings
}

// hasActiveMark indica si el hallazgo tiene una marca del operador vigente (no caducada).
func hasActiveMark(f rs.Finding) bool {
	if f.Evidence == nil {
		return false
	}
	_, ok := f.Evidence["operator_mark"]
	return ok
}
