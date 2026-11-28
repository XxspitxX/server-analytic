package sources

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"server-analytic/dbbuilder/data"
	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
)

// OSVBaseURL es el bucket público con los exports por ecosistema.
const OSVBaseURL = "https://osv-vulnerabilities.storage.googleapis.com/"

// DefaultOSVEcosystems son los ecosistemas incluidos por defecto.
var DefaultOSVEcosystems = []string{
	"Debian", "Ubuntu", "Alpine", "Red Hat", "Rocky Linux", "AlmaLinux", "SUSE", "openSUSE", "Mageia", "Wolfi",
	"Go", "npm", "PyPI", "Maven", "RubyGems", "Packagist", "NuGet", "crates.io", "Pub",
}

// OSV descarga <ecosistema>/all.zip y normaliza cada registro.
type OSV struct{ Ecosystems []string }

// Name implementa Source.
func (OSV) Name() string { return "osv" }

type osvRecord struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string           `json:"type"`
			Events []map[string]any `json:"events"`
		} `json:"ranges"`
		Versions          []string       `json:"versions"`
		DatabaseSpecific  map[string]any `json:"database_specific"`
		EcosystemSpecific map[string]any `json:"ecosystem_specific"`
	} `json:"affected"`
	DatabaseSpecific map[string]any `json:"database_specific"`
	References       []struct {
		URL string `json:"url"`
	} `json:"references"`
}

// Fetch implementa Source.
func (o OSV) Fetch(ctx context.Context, f Fetcher, s Sink) error {
	ecos := o.Ecosystems
	if len(ecos) == 0 {
		ecos = DefaultOSVEcosystems
	}
	// Los ecosistemas son independientes: se descargan en paralelo con concurrencia acotada
	// (el Sink es seguro para concurrencia). Baja el tiempo de pared de suma → ≈ el más lento.
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(osvConcurrency)
	for _, eco := range ecos {
		eco := eco
		g.Go(func() error {
			u := OSVBaseURL + url.PathEscape(eco) + "/all.zip"
			n, sum, err := o.fetchOne(ctx, f, s, u)
			if err != nil {
				return fmt.Errorf("osv %s: %w", eco, err)
			}
			s.AddSource(vulndb.Source{Name: "osv:" + eco, URL: u, FetchedAt: time.Now().UTC().Format(time.RFC3339), Records: n, SHA256: sum, License: "CC-BY-4.0 / según la fuente"})
			return nil
		})
	}
	return g.Wait()
}

// osvConcurrency acota las descargas paralelas de ecosistemas OSV (cortés con el bucket público).
const osvConcurrency = 6

func (o OSV) fetchOne(ctx context.Context, f Fetcher, s Sink, u string) (int, string, error) {
	rc, err := f.Get(ctx, u)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = rc.Close() }()
	raw, err := io.ReadAll(rc)
	if err != nil {
		return 0, "", err
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return 0, "", err
	}
	n := 0
	for _, zf := range zr.File {
		if !strings.HasSuffix(zf.Name, ".json") {
			continue
		}
		r, err := zf.Open()
		if err != nil {
			continue
		}
		var rec osvRecord
		err = json.NewDecoder(r).Decode(&rec)
		_ = r.Close()
		if err != nil || rec.Withdrawn != "" {
			continue
		}
		n += AddOSVRecord(s, rec)
	}
	return n, sha(raw), nil
}

// AddOSVRecord normaliza un registro OSV (exportado para pruebas).
func AddOSVRecord(s Sink, rec osvRecord) int {
	cvss := cvssOf(rec)
	sev := severityOf(rec)
	var refs []string
	for i, r := range rec.References {
		if i >= 2 {
			break
		}
		refs = append(refs, r.URL)
	}
	summary := rec.Summary
	if summary == "" {
		summary = firstLine(rec.Details)
	}
	n := 0
	for _, a := range rec.Affected {
		if a.Package.Name == "" {
			continue
		}
		out := vulndb.Record{ID: rec.ID, Aliases: rec.Aliases, Summary: truncate(summary, 200), CVSS: cvss, Severity: sev, Versions: a.Versions, Refs: refs}
		out.Malicious = IsMalicious(rec.ID, rec.DatabaseSpecific, a.DatabaseSpecific)
		if s2 := dbSeverity(a.DatabaseSpecific); s2 != "" && out.Severity == "" {
			out.Severity = s2
		}
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				continue
			}
			rg := vulndb.Range{Type: r.Type}
			for _, e := range r.Events {
				ev := vulndb.Event{}
				if v, ok := e["introduced"].(string); ok {
					ev.Introduced = v
				}
				if v, ok := e["fixed"].(string); ok {
					ev.Fixed = v
					out.Fixed = append(out.Fixed, v)
				}
				if v, ok := e["last_affected"].(string); ok {
					ev.LastAffected = v
				}
				rg.Events = append(rg.Events, ev)
			}
			out.Ranges = append(out.Ranges, rg)
		}
		// Los rangos bastan (reduce tamaño), salvo en paquetes maliciosos: la lista explícita
		// de versiones comprometidas permite indicar "cualquier versión distinta de" (R4).
		if len(out.Versions) > 200 || (len(out.Ranges) > 0 && !out.Malicious) {
			out.Versions = nil
		}
		eco := NormalizeEcosystem(a.Package.Ecosystem)
		if out.Malicious {
			out.Imitates = Imitates(a.Package.Name, data.Popular(eco))
		}
		if strings.Contains(eco, ":Pro:") || strings.Contains(strings.ToUpper(eco), "FIPS") {
			continue // variantes de suscripción: no aplican a sistemas estándar
		}
		s.AddRecord(eco, a.Package.Name, out)
		n++
	}
	return n
}

// NormalizeEcosystem simplifica variantes de ecosistema a la clave del índice
// ("Red Hat:enterprise_linux:9::appstream" → "Red Hat:enterprise_linux:9").
func NormalizeEcosystem(eco string) string {
	if strings.HasPrefix(eco, "Red Hat:") {
		parts := strings.Split(eco, ":")
		if len(parts) >= 3 {
			return strings.Join(parts[:3], ":")
		}
	}
	return eco
}

func cvssOf(rec osvRecord) *rs.CVSS {
	for _, s := range rec.Severity {
		if strings.HasPrefix(s.Type, "CVSS_V3") || strings.HasPrefix(s.Score, "CVSS:3") {
			if score, ok := CVSS3Score(s.Score); ok {
				return &rs.CVSS{Version: strings.TrimPrefix(strings.SplitN(s.Score, "/", 2)[0], "CVSS:"), Score: score, Vector: s.Score}
			}
		}
	}
	return nil
}

func severityOf(rec osvRecord) string { return dbSeverity(rec.DatabaseSpecific) }

func dbSeverity(m map[string]any) string {
	if m == nil {
		return ""
	}
	v, _ := m["severity"].(string)
	switch strings.ToLower(v) {
	case "critical":
		return rs.SeverityCritical
	case "high", "important":
		return rs.SeverityHigh
	case "medium", "moderate":
		return rs.SeverityMedium
	case "low", "negligible", "unimportant":
		return rs.SeverityLow
	}
	return ""
}

func firstLine(s string) string { return strings.TrimSpace(strings.SplitN(s, "\n", 2)[0]) }

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// IsMalicious indica si un registro OSV es de un paquete malicioso: ID MAL-* o
// database_specific con malicious-packages-origins (research R4).
func IsMalicious(id string, dbs ...map[string]any) bool {
	if strings.HasPrefix(id, "MAL-") {
		return true
	}
	for _, m := range dbs {
		if _, ok := m["malicious-packages-origins"]; ok {
			return true
		}
	}
	return false
}

func squash(s string) string {
	s = strings.ToLower(s)
	return strings.NewReplacer("-", "", "_", "", ".", "").Replace(s)
}

// Imitates devuelve el paquete popular que name probablemente imita: distancia de edición
// ≤ 2 o igual sin "-", "_" y ".". Solo si hay un único candidato y name no es popular.
func Imitates(name string, popular []string) string {
	ln := strings.ToLower(name)
	for _, p := range popular {
		if strings.ToLower(p) == ln {
			return "" // el propio paquete es popular: versión comprometida, no imitación
		}
	}
	found := ""
	for _, p := range popular {
		lp := strings.ToLower(p)
		if squash(lp) == squash(ln) || editDistance(lp, ln, 2) <= 2 {
			if found != "" && found != p {
				return ""
			}
			found = p
		}
	}
	return found
}

// editDistance calcula la distancia de Levenshtein, cortando en max+1.
func editDistance(a, b string, max int) int {
	ra, rb := []rune(a), []rune(b)
	if d := len(ra) - len(rb); d > max || -d > max {
		return max + 1
	}
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		best := cur[0]
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if cur[j] < best {
				best = cur[j]
			}
		}
		if best > max {
			return max + 1
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}
