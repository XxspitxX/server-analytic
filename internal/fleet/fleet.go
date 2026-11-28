// Package fleet consolida reportes de varios servidores en una vista de flota, sin red
// (FR-027, FR-028).
package fleet

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"server-analytic/internal/schemacheck"
	rs "server-analytic/pkg/reportschema"
)

// Rejected es un reporte que no se pudo procesar.
type Rejected struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// HostRow es una fila del ranking de hosts.
type HostRow struct {
	HostID         string            `json:"host_id"`
	Hostname       string            `json:"hostname"`
	OS             string            `json:"os"`
	LastScanAt     string            `json:"last_scan_at"`
	RiskScore      int               `json:"risk_score"`
	OpenBySeverity rs.SeverityCounts `json:"open_by_severity"`
	Rounds         int               `json:"rounds"`
	Trend          Trend             `json:"trend"`
	EOL            bool              `json:"eol"`
	// Antigüedad de la base de vulnerabilidades por equipo (spec 014, FR-006). Tomados del
	// VulnDBInfo del reporte; permiten ver a qué equipos les falta una base más fresca.
	DBVersion     string `json:"db_version,omitempty"`
	DBGeneratedAt string `json:"db_generated_at,omitempty"`
	// Sin omitempty: edad 0 (base fresca) debe distinguirse de "sin datos de base" (DBVersion vacío).
	DBAgeDays int  `json:"db_age_days"`
	DBStale   bool `json:"db_stale"`
}

// Trend es el avance entre las dos últimas rondas de un host.
type Trend struct {
	New      int `json:"new"`
	Pending  int `json:"pending"`
	Resolved int `json:"resolved"`
}

// VulnRow es una vulnerabilidad y cuántos hosts afecta.
type VulnRow struct {
	VulnID         string   `json:"vuln_id"`
	Severity       string   `json:"severity"`
	KnownExploited bool     `json:"known_exploited"`
	HostsAffected  int      `json:"hosts_affected"`
	HostIDs        []string `json:"host_ids"`
	Example        string   `json:"example"`
}

// Round resume una ronda de análisis.
type Round struct {
	Label            string            `json:"round_label"`
	Scans            int               `json:"scans"`
	TotalsBySeverity rs.SeverityCounts `json:"totals_by_severity"`
}

// View es la vista de flota (data-model FleetView).
type View struct {
	GeneratedAt    string         `json:"generated_at"`
	Inputs         Inputs         `json:"inputs"`
	Hosts          []HostRow      `json:"hosts"`
	TopVulns       []VulnRow      `json:"top_vulns"`
	OSDistribution map[string]int `json:"os_distribution"`
	Rounds         []Round        `json:"rounds"`
}

// Inputs resume los archivos procesados.
type Inputs struct {
	Processed int        `json:"processed"`
	Rejected  []Rejected `json:"rejected"`
}

type loaded struct {
	path  string
	round string
	r     *rs.Report
}

// Load recorre dir, valida cada report.json en paralelo y devuelve los válidos y los
// rechazados (sin abortar). roundsBy: "subdir" (primer nivel de carpeta) o "date" (día).
func Load(dir, roundsBy string) ([]loaded, []Rejected) { //nolint:revive // unexported-return: tipo interno, solo lo consume este paquete
	var paths []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "report.json" {
			paths = append(paths, p)
		}
		return nil
	})
	sort.Strings(paths)
	out := make([]loaded, len(paths))
	errs := make([]string, len(paths))
	var wg sync.WaitGroup
	sem := make(chan struct{}, runtime.NumCPU())
	for i, p := range paths {
		wg.Add(1)
		go func(i int, p string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			b, err := os.ReadFile(p)
			if err != nil {
				errs[i] = err.Error()
				return
			}
			var head struct {
				SchemaVersion string `json:"schema_version"`
			}
			if err := json.Unmarshal(b, &head); err != nil {
				errs[i] = "JSON inválido o truncado: " + shortErr(err)
				return
			}
			if !strings.HasPrefix(head.SchemaVersion, "1.") {
				errs[i] = fmt.Sprintf("versión de esquema incompatible: %q (se acepta 1.x)", head.SchemaVersion)
				return
			}
			if err := schemacheck.ValidateReport(b); err != nil {
				errs[i] = "no cumple el esquema: " + shortErr(err)
				return
			}
			var r rs.Report
			if err := json.Unmarshal(b, &r); err != nil {
				errs[i] = shortErr(err)
				return
			}
			out[i] = loaded{path: p, r: &r, round: roundOf(dir, p, &r, roundsBy)}
		}(i, p)
	}
	wg.Wait()
	var ok []loaded
	var rej []Rejected
	for i := range paths {
		if errs[i] != "" {
			rej = append(rej, Rejected{File: paths[i], Reason: errs[i]})
		} else {
			ok = append(ok, out[i])
		}
	}
	return ok, rej
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return strings.ReplaceAll(s, "\n", " ")
}

func roundOf(base, p string, r *rs.Report, by string) string {
	if by == "date" {
		if t, err := time.Parse(time.RFC3339, r.StartedAt); err == nil {
			return t.UTC().Format("2006-01-02")
		}
		return "sin-fecha"
	}
	rel, err := filepath.Rel(base, p)
	if err != nil {
		return "ronda"
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) > 1 {
		return parts[0]
	}
	return "ronda"
}

// Aggregate arma la vista de flota.
func Aggregate(items []loaded, rejected []Rejected) View {
	v := View{GeneratedAt: time.Now().UTC().Format(time.RFC3339), OSDistribution: map[string]int{}, Inputs: Inputs{Processed: len(items), Rejected: rejected}}
	if v.Inputs.Rejected == nil {
		v.Inputs.Rejected = []Rejected{}
	}
	byHost := map[string][]loaded{}
	roundTotals := map[string]*Round{}
	for _, it := range items {
		byHost[it.r.Host.HostID] = append(byHost[it.r.Host.HostID], it)
		rd, ok := roundTotals[it.round]
		if !ok {
			rd = &Round{Label: it.round}
			roundTotals[it.round] = rd
		}
		rd.Scans++
		rd.TotalsBySeverity.Critical += it.r.Summary.BySeverity.Critical
		rd.TotalsBySeverity.High += it.r.Summary.BySeverity.High
		rd.TotalsBySeverity.Medium += it.r.Summary.BySeverity.Medium
		rd.TotalsBySeverity.Low += it.r.Summary.BySeverity.Low
		rd.TotalsBySeverity.Info += it.r.Summary.BySeverity.Info
	}
	vulns := map[string]*VulnRow{}
	for hostID, scans := range byHost {
		// Ordenar por el instante real (no lexicográfico): RFC3339 con offsets de zona distintos
		// ordenaría mal por string. Si no parsea, cae al orden de string.
		sort.Slice(scans, func(i, j int) bool {
			ti, ei := time.Parse(time.RFC3339, scans[i].r.StartedAt)
			tj, ej := time.Parse(time.RFC3339, scans[j].r.StartedAt)
			if ei == nil && ej == nil {
				return ti.Before(tj)
			}
			return scans[i].r.StartedAt < scans[j].r.StartedAt
		})
		last := scans[len(scans)-1].r
		row := HostRow{HostID: hostID, Hostname: last.Host.Hostname, OS: strings.TrimSpace(last.Host.OSName + " " + last.Host.OSVersion),
			LastScanAt: last.StartedAt, Rounds: len(scans), EOL: last.Host.EOL != nil && last.Host.EOL.IsEOL}
		if last.VulnDB != nil { // spec 014 FR-006: antigüedad de la base por equipo
			row.DBVersion, row.DBGeneratedAt = last.VulnDB.Version, last.VulnDB.GeneratedAt
			row.DBAgeDays, row.DBStale = last.VulnDB.AgeDays, last.VulnDB.Stale
		}
		for _, f := range last.Findings {
			// Igual que report.Summarize: un hallazgo resuelto o sin verificar NO cuenta como
			// abierto (con el incremental por defecto, los reportes traen Status). Sin esto la
			// flota inflaría riesgo/severidades/top-vulns contra lo que ya se corrigió.
			if f.Status == rs.StatusResolved || f.Status == rs.StatusUnverified {
				continue
			}
			row.OpenBySeverity.Add(f.Severity)
			row.RiskScore += f.PriorityScore
			if f.PriorityBand == "P1" {
				row.RiskScore += 50
			}
			for _, id := range f.VulnIDs {
				vr, ok := vulns[id]
				if !ok {
					vr = &VulnRow{VulnID: id, Severity: f.Severity, Example: f.Title}
					vulns[id] = vr
				}
				if rs.SeverityRank(f.Severity) > rs.SeverityRank(vr.Severity) {
					vr.Severity = f.Severity
				}
				vr.KnownExploited = vr.KnownExploited || f.KnownExploited
				if !contains(vr.HostIDs, hostID) {
					vr.HostIDs = append(vr.HostIDs, hostID)
					vr.HostsAffected++
				}
			}
		}
		if len(scans) > 1 {
			prev := scans[len(scans)-2].r
			pf := map[string]bool{}
			for _, f := range prev.Findings {
				pf[f.Fingerprint] = true
			}
			cf := map[string]bool{}
			for _, f := range last.Findings {
				cf[f.Fingerprint] = true
				if pf[f.Fingerprint] {
					row.Trend.Pending++
				} else {
					row.Trend.New++
				}
			}
			for fp := range pf {
				if !cf[fp] {
					row.Trend.Resolved++
				}
			}
		} else {
			row.Trend.New = len(last.Findings)
		}
		v.Hosts = append(v.Hosts, row)
		v.OSDistribution[row.OS]++
	}
	sort.Slice(v.Hosts, func(i, j int) bool {
		if v.Hosts[i].RiskScore != v.Hosts[j].RiskScore {
			return v.Hosts[i].RiskScore > v.Hosts[j].RiskScore
		}
		return v.Hosts[i].Hostname < v.Hosts[j].Hostname
	})
	for _, vr := range vulns {
		v.TopVulns = append(v.TopVulns, *vr)
	}
	sort.Slice(v.TopVulns, func(i, j int) bool {
		a, b := v.TopVulns[i], v.TopVulns[j]
		if a.HostsAffected != b.HostsAffected {
			return a.HostsAffected > b.HostsAffected
		}
		if ra, rb := rs.SeverityRank(a.Severity), rs.SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		return a.VulnID < b.VulnID
	})
	for _, rd := range roundTotals {
		v.Rounds = append(v.Rounds, *rd)
	}
	sort.Slice(v.Rounds, func(i, j int) bool { return v.Rounds[i].Label < v.Rounds[j].Label })
	if v.Hosts == nil {
		v.Hosts = []HostRow{}
	}
	if v.TopVulns == nil {
		v.TopVulns = []VulnRow{}
	}
	return v
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// AggregateReports arma la vista de flota con reportes ya leídos y validados (la consola de
// análisis los recibe del navegador, spec 008 US5). names identifica cada reporte (su archivo)
// y se usa para la ronda con roundsBy "subdir". Mismo cálculo que Aggregate.
func AggregateReports(reports []*rs.Report, names []string, roundsBy string, rejected []Rejected) View {
	items := make([]loaded, 0, len(reports))
	for i, r := range reports {
		name := ""
		if i < len(names) {
			name = names[i]
		}
		items = append(items, loaded{path: name, r: r, round: roundOf("", name, r, roundsBy)})
	}
	return Aggregate(items, rejected)
}
