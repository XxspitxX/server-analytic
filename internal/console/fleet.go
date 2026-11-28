package console

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"

	"server-analytic/internal/broker"
	"server-analytic/internal/broker/index"
	"server-analytic/internal/fleet"
	"server-analytic/internal/schemacheck"
	rs "server-analytic/pkg/reportschema"
)

// Vista de flota (US5, FR-039): el operador elige reportes en el navegador; la consola los
// valida y los agrega con el mismo cálculo que `fleet`. Son solo datos: nunca habilitan
// acciones locales, aunque alguno sea de este equipo (se abren en la vista principal).

const (
	maxFleetFiles = 200
	maxFleetFile  = 64 << 20
)

type fleetState struct {
	mu      sync.Mutex
	reports map[string]*rs.Report // por nombre de archivo
}

func newFleetState() *fleetState { return &fleetState{reports: map[string]*rs.Report{}} }

type fleetRow struct {
	broker.IndexRow
	Host     string `json:"host"`
	HostID   string `json:"host_id"`
	Report   string `json:"report"`
	SameHost bool   `json:"same_host"`
}

func (c *Console) handleFleetLoad(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFleetFiles*maxFleetFile)
	mr, err := r.MultipartReader()
	if err != nil {
		writeErr(w, http.StatusBadRequest, broker.CodeBadRequest, "Envíe los reportes como archivos.")
		return
	}
	var reports []*rs.Report
	var names []string
	var rejected []fleet.Rejected
	count := 0
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "Demasiados datos.")
			return
		}
		if part.FileName() == "" {
			continue
		}
		count++
		if count > maxFleetFiles {
			writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "Como máximo 200 reportes.")
			return
		}
		name := filepath.ToSlash(part.FileName())
		b, err := io.ReadAll(io.LimitReader(part, maxFleetFile+1))
		if err != nil || len(b) > maxFleetFile {
			writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "El reporte "+name+" pasa de 64 MiB.")
			return
		}
		if err := schemacheck.ValidateReport(b); err != nil {
			rejected = append(rejected, fleet.Rejected{File: name, Reason: "no cumple el esquema: " + shortMsg(err.Error())})
			continue
		}
		var rep rs.Report
		if err := json.Unmarshal(b, &rep); err != nil {
			rejected = append(rejected, fleet.Rejected{File: name, Reason: shortMsg(err.Error())})
			continue
		}
		reports = append(reports, &rep)
		names = append(names, name)
	}
	view := fleet.AggregateReports(reports, names, "date", rejected)
	c.fleet.mu.Lock()
	c.fleet.reports = map[string]*rs.Report{}
	var rows []fleetRow
	for i, rep := range reports {
		c.fleet.reports[names[i]] = rep
		for _, ir := range index.Build(rep) {
			rows = append(rows, fleetRow{IndexRow: ir, Host: rep.Host.Hostname, HostID: rep.Host.HostID, Report: names[i],
				SameHost: rep.Host.HostID == c.hello.HostID})
		}
	}
	c.fleet.mu.Unlock()
	if rows == nil {
		rows = []fleetRow{}
	}
	writeJSON(w, map[string]any{"view": view, "rows": rows})
}

// handleFleetFinding devuelve el detalle de un hallazgo de un reporte de la flota (solo datos).
func (c *Console) handleFleetFinding(w http.ResponseWriter, r *http.Request) {
	name, fp := r.URL.Query().Get("report"), r.URL.Query().Get("fp")
	c.fleet.mu.Lock()
	rep := c.fleet.reports[name]
	c.fleet.mu.Unlock()
	if rep == nil {
		writeErr(w, http.StatusNotFound, broker.CodeNotFound, "Reporte de flota no cargado.")
		return
	}
	for _, f := range rep.Findings {
		if f.Fingerprint == fp {
			var fix *rs.Fix
			if rep.FixPlan != nil {
			findFix:
				for i := range rep.FixPlan.Fixes {
					for _, x := range rep.FixPlan.Fixes[i].Fingerprints {
						if x == fp {
							fix = &rep.FixPlan.Fixes[i]
							break findFix // la primera que referencia este hallazgo
						}
					}
				}
			}
			writeJSON(w, map[string]any{"finding": f, "fix": fix, "foreign": true})
			return
		}
	}
	writeErr(w, http.StatusNotFound, broker.CodeNotFound, "El hallazgo no existe en ese reporte.")
}

func shortMsg(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}
