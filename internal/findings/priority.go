package findings

import rs "server-analytic/pkg/reportschema"

// Score aplica la fórmula de prioridad de research R8 (0..100).
func Score(f *rs.Finding) int {
	s := 0.0
	switch f.Severity {
	case rs.SeverityCritical:
		s = 40
	case rs.SeverityHigh:
		s = 30
	case rs.SeverityMedium:
		s = 20
	case rs.SeverityLow:
		s = 10
	}
	if f.KnownExploited {
		s += 20
	}
	if f.EPSS != nil {
		s += *f.EPSS * 15
	}
	if f.Exposure == rs.ExposureNetwork {
		s += 15
	}
	if f.ProcessActive {
		s += 10
	}
	if f.ConfirmedThreat {
		s += 10
	}
	if s > 100 {
		s = 100
	}
	return int(s + 0.5)
}

// Band mapea la puntuación a la banda P1..P4.
func Band(score int) string {
	switch {
	case score >= 70:
		return "P1"
	case score >= 50:
		return "P2"
	case score >= 25:
		return "P3"
	default:
		return "P4"
	}
}
