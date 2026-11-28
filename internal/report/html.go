package report

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"regexp"
	"sort"
	"strings"
	texttemplate "text/template"
	"time"

	"server-analytic/internal/i18n"
	rs "server-analytic/pkg/reportschema"
	"server-analytic/pkg/reportschema/fixplan"
)

//go:embed templates/*.tmpl
var tmplFS embed.FS

// ActionGroup es una acción del plan (opcionalmente agrupando varios hallazgos).
type ActionGroup struct {
	Band     string
	Title    string
	Severity string
	Score    int
	Findings []rs.Finding
}

// View son los datos para las plantillas.
type View struct {
	R         *rs.Report
	Generated string
	Plan      []ActionGroup
	Domains   []rs.DomainResult
	Resolved  []string
	// Plan de soluciones (specs/003): cada solución con su hallazgo representativo, y el
	// índice fingerprint → solución para el botón "Fix" de cada hallazgo.
	Fixes []FixView
	FixOf map[string]FixView
	// HasStatus indica que el reporte trae estado incremental por hallazgo (spec 009, scan
	// --update): habilita el filtro por "estado" en el reporte (spec 010, FR-002).
	HasStatus bool
}

// FixView es una solución con el hallazgo cuyos pasos se muestran (para upgrade, el que
// pide justamente to_version: la versión mínima que corrige todo, FR-009).
type FixView struct {
	Fix     rs.Fix
	Rep     *rs.Finding
	Covered []rs.Finding
}

var funcs = map[string]any{
	"sev":        i18n.SeverityLabel,
	"dom":        i18n.DomainLabel,
	"status":     func(s string) string { return i18n.T("status." + s) },
	"scanStatus": func(s string) string { return i18n.T("live.status." + s) },
	"deref": func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	},
	"evidence": func(m map[string]any) []kv {
		var out []kv
		for k, v := range m {
			out = append(out, kv{K: k, V: fmtValue(v)})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].K < out[j].K })
		return out
	},
	"pct": func(n, total int) int {
		if total == 0 {
			return 0
		}
		return n * 100 / total
	},
	"join":      strings.Join,
	"sevn":      func(s string) int { return rs.SeverityRank(s) },
	"fixAction": func(a string) string { return i18n.T("fix.action." + a) },
	"firstN": func(fs []rs.Finding, n int) []rs.Finding {
		if len(fs) > n {
			return fs[:n]
		}
		return fs
	},
	"sub":     func(a, b int) int { return a - b },
	"fixLink": fixLink,
	"lower":   strings.ToLower,
}

type kv struct{ K, V string }

func fmtValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	case []string:
		return strings.Join(x, ", ")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// BuildView prepara la vista; planner agrupa hallazgos en acciones (nil = uno por hallazgo).
func BuildView(r *rs.Report, planner func([]rs.Finding) []ActionGroup) View {
	v := View{R: r, Generated: time.Now().UTC().Format(time.RFC3339), Domains: r.Domains}
	if planner != nil {
		v.Plan = planner(r.Findings)
	} else {
		for _, f := range r.Findings {
			v.Plan = append(v.Plan, ActionGroup{Band: f.PriorityBand, Title: f.Title, Severity: f.Severity, Score: f.PriorityScore, Findings: []rs.Finding{f}})
		}
	}
	if r.Diff != nil {
		v.Resolved = r.Diff.ResolvedFingerprints
	}
	for i := range r.Findings {
		if r.Findings[i].Status != "" {
			v.HasStatus = true
			break
		}
	}
	if r.FixPlan != nil {
		byFP := make(map[string]*rs.Finding, len(r.Findings))
		for i := range r.Findings {
			byFP[r.Findings[i].Fingerprint] = &r.Findings[i]
		}
		v.FixOf = map[string]FixView{}
		for _, fx := range r.FixPlan.Fixes {
			fv := FixView{Fix: fx, Covered: fixplan.Covered(fx, byFP)}
			fv.Rep = fixplan.Representative(fx, fv.Covered)
			v.Fixes = append(v.Fixes, fv)
			for _, fp := range fx.Fingerprints {
				v.FixOf[fp] = fv
			}
		}
	}
	return v
}

// HTML genera el reporte HTML autocontenido.
func HTML(v View) ([]byte, error) {
	t, err := template.New("report.html.tmpl").Funcs(funcs).ParseFS(tmplFS, "templates/report.html.tmpl")
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Markdown genera el reporte en Markdown.
func Markdown(v View) ([]byte, error) {
	t, err := texttemplate.New("report.md.tmpl").Funcs(funcs).ParseFS(tmplFS, "templates/report.md.tmpl")
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

var (
	reFixLinkID   = regexp.MustCompile(`^FIX-[0-9A-F]{6}$`)
	reFixLinkHost = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// fixLink devuelve el enlace "Resolver" (constitución I, 2.1.1):
// server-analytic://fix/<FIX-ID>?host=<host_id>. Solo en reportes main de Linux, para
// soluciones con comando y que no sean la informativa "vigilar" (FR-008). Si no, "" y el botón
// solo copia el comando.
func fixLink(fx rs.Fix, r *rs.Report) string {
	if r == nil || r.Host.OSFamily != "linux" || r.Tool.Flavor == "legacy" || fx.FixCommand == "" || fx.Key == "pkg-unfixed" {
		return ""
	}
	if !reFixLinkID.MatchString(fx.ID) || !reFixLinkHost.MatchString(r.Host.HostID) {
		return ""
	}
	return "server-analytic://fix/" + fx.ID + "?host=" + r.Host.HostID
}
