package report

import (
	"encoding/json"

	rs "server-analytic/pkg/reportschema"
)

// Marcas del operador en los reportes estáticos (spec 008, FR-019). La evidencia puede traer la
// marca como estructura (recién analizada) o como mapa (leída de un report.json).

func toMark(v any) *rs.ExpiredMark {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var m rs.ExpiredMark
	if json.Unmarshal(b, &m) != nil || m.Kind == "" {
		return nil
	}
	return &m
}

// OpMark devuelve la marca vigente del hallazgo (o nil).
func OpMark(ev map[string]any) *rs.ExpiredMark { return toMark(ev["operator_mark"]) }

// OpMarkExpired devuelve la marca que dejó de valer (o nil).
func OpMarkExpired(ev map[string]any) *rs.ExpiredMark { return toMark(ev["operator_mark_expired"]) }

// MarkLabel es el texto de la marca.
func MarkLabel(m *rs.ExpiredMark) string {
	if m == nil {
		return ""
	}
	if m.Kind == rs.MarkAccepted {
		return "Aceptado (marcado por el operador)"
	}
	return "Falso positivo (marcado por el operador)"
}

func init() {
	funcs["opMark"] = OpMark
	funcs["opMarkExpired"] = OpMarkExpired
	funcs["markLabel"] = MarkLabel
}
