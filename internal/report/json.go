package report

import (
	"bytes"
	"encoding/json"

	"server-analytic/internal/outfs"
	rs "server-analytic/pkg/reportschema"
)

// MarshalReport serializa el reporte (JSON indentado, sin escapar HTML).
// Nota: se usa encoding/json (v1) en lugar de v2 para compartir el formato exacto con el
// flavor legacy (Go 1.20) y tolerar rutas con bytes no UTF-8.
func MarshalReport(r *rs.Report) ([]byte, error) {
	Normalize(r)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteJSON escribe report.json de forma atómica con permisos 0600.
func WriteJSON(w *outfs.Writer, path string, r *rs.Report) error {
	b, err := MarshalReport(r)
	if err != nil {
		return err
	}
	return w.WriteFileAtomic(path, b)
}

// ReadReport lee un report.json.
func ReadReport(b []byte) (*rs.Report, error) {
	var r rs.Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Normalize reemplaza listas nil por vacías (el esquema exige arrays, no null).
func Normalize(r *rs.Report) {
	if r.Findings == nil {
		r.Findings = []rs.Finding{}
	}
	if r.Domains == nil {
		r.Domains = []rs.DomainResult{}
	}
	if r.Warnings == nil {
		r.Warnings = []rs.Warning{}
	}
	if r.SkippedForPrivilege == nil {
		r.SkippedForPrivilege = []rs.SkippedCheck{}
	}
	if r.ComponentsWithVulns == nil {
		r.ComponentsWithVulns = []rs.Component{}
	}
	if r.Options.DomainsEnabled == nil {
		r.Options.DomainsEnabled = []string{}
	}
	if r.Summary.ByDomain == nil {
		r.Summary.ByDomain = map[string]int{}
	}
	for i := range r.Findings {
		if r.Findings[i].References == nil {
			r.Findings[i].References = []rs.Reference{}
		}
		if r.Findings[i].Evidence == nil {
			r.Findings[i].Evidence = map[string]any{}
		}
	}
	for i := range r.Domains {
		if r.Domains[i].LimitedBy == nil {
			r.Domains[i].LimitedBy = []string{}
		}
	}
}
