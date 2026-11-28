// Package index arma el índice compacto de un reporte para la consola (data-model §5). Solo
// depende del esquema del reporte: lo usan el broker y la consola (vista de flota).
package index

import (
	"path/filepath"
	"strings"

	"server-analytic/internal/broker"
	rs "server-analytic/pkg/reportschema"
)

// Build arma el índice compacto de un reporte (data-model §5).
func Build(r *rs.Report) []broker.IndexRow {
	fixOf := map[string]rs.Fix{}
	if r.FixPlan != nil {
		for _, fx := range r.FixPlan.Fixes {
			for _, fp := range fx.Fingerprints {
				fixOf[fp] = fx
			}
		}
	}
	rows := make([]broker.IndexRow, 0, len(r.Findings))
	for _, f := range r.Findings {
		row := broker.IndexRow{FP: f.Fingerprint, Rule: f.RuleID, Title: f.Title, Sev: max(rs.SeverityRank(f.Severity), 0),
			Dom: f.Domain, Path: FindingPath(f), Pkg: findingPkg(f), Proc: findingProc(f), KEV: f.KnownExploited,
			State: broker.StateOpen}
		if b, ok := f.Evidence["test_fixture"].(bool); ok && b {
			row.Test = true
		}
		if fx, ok := fixOf[f.Fingerprint]; ok {
			row.Fix = fx.ID
			row.Mode = "guide"
			if fx.Applyable {
				row.Mode = "apply"
			}
		}
		if mi := f.MalwareIntel; mi != nil {
			row.MConf, row.MVerd = mi.Confidence, mi.Verdict
		}
		if v, ok := f.Evidence["operator_mark"]; ok {
			row.State = markKind(v)
		} else if _, ok := f.Evidence["operator_mark_expired"]; ok {
			row.State = broker.StateExpired
		}
		rows = append(rows, row)
	}
	return rows
}

// markKind lee el tipo de marca, sea un mapa (reporte leído de JSON) o la estructura (marca
// aplicada en memoria).
func markKind(v any) string {
	k := ""
	switch m := v.(type) {
	case map[string]any:
		k, _ = m["kind"].(string)
	case rs.OperatorMark:
		k = m.Kind
	case *rs.OperatorMark:
		if m != nil {
			k = m.Kind
		}
	}
	if k == rs.MarkFalsePositive || k == rs.MarkAccepted {
		return k
	}
	return broker.StateOpen
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// FindingPath devuelve la ruta principal del hallazgo.
func FindingPath(f rs.Finding) string {
	ev := f.Evidence
	for _, k := range []string{"path", "exe_path", "location", "file"} {
		if v := str(ev, k); v != "" {
			return v
		}
	}
	if c, ok := ev["component"].(map[string]any); ok {
		if v := str(c, "location"); v != "" {
			return v
		}
	}
	if v := str(ev, "target"); strings.HasPrefix(v, "/") || (len(v) > 2 && v[1] == ':') {
		return v
	}
	return ""
}

func findingPkg(f rs.Finding) string {
	if c, ok := f.Evidence["component"].(map[string]any); ok {
		return str(c, "name")
	}
	if mi := f.MalwareIntel; mi != nil && mi.Owner != nil {
		return mi.Owner.Name
	}
	return ""
}

func findingProc(f rs.Finding) string {
	if v := str(f.Evidence, "process_name"); v != "" {
		return v
	}
	if f.Domain == rs.DomainProcesses {
		if v := str(f.Evidence, "exe_path"); v != "" {
			return filepath.Base(v)
		}
	}
	return ""
}

