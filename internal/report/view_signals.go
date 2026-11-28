package report

import (
	"server-analytic/internal/i18n"
	rs "server-analytic/pkg/reportschema"
)

// Señales de presentación del reporte (spec 010). No cambian el esquema: se derivan del modelo
// del hallazgo en tiempo de render.

func init() {
	funcs["malGroup"] = malwareGroup
	funcs["malGroupLabel"] = func(g string) string {
		switch g {
		case "confirmed":
			return i18n.T("malware.group.confirmed")
		case "heuristic":
			return i18n.T("malware.group.heuristic")
		}
		return ""
	}
	funcs["genericNotice"] = func() string { return i18n.T("malware.generic_notice") }
	// spec 012: etiquetas de confianza y disponibilidad de fix.
	funcs["confidenceLabel"] = func(c string) string {
		if c == "" {
			return ""
		}
		return i18n.T("confidence." + c)
	}
	funcs["fixAvailLabel"] = func(a string) string {
		if a == "" {
			return ""
		}
		return i18n.T("fixavail." + a)
	}
}

// malwareGroup clasifica un hallazgo de malware por confianza para la presentación (spec 010,
// US4, FR-012/FR-013): "confirmed" si la coincidencia es exacta/por firma o el veredicto es una
// acción concreta; si no, "heuristic". Confianza desconocida ⇒ heuristic (nunca confirmed,
// FR-015). Devuelve "" si no hay ficha de malware.
func malwareGroup(mi *rs.MalwareIntel) string {
	if mi == nil {
		return ""
	}
	if mi.Confidence == rs.ConfidenceExact || mi.Confidence == rs.ConfidenceSignature {
		return "confirmed"
	}
	if mi.Verdict != "" && mi.Verdict != rs.VerdictNoAction {
		return "confirmed"
	}
	return "heuristic"
}
