package report

import (
	"os"
	"path/filepath"
	"sort"

	"server-analytic/internal/outfs"
	rs "server-analytic/pkg/reportschema"
)

// HistoryKeep es la cantidad de análisis que se conservan en el historial.
const HistoryKeep = 10

// HistoryDir devuelve el directorio de historial.
func HistoryDir(dataDir string) string { return filepath.Join(dataDir, "history") }

// SaveHistory guarda una copia del reporte en <data-dir>/history/<timestamp>/report.json y
// rota para conservar los últimos HistoryKeep.
func SaveHistory(w *outfs.Writer, dataDir string, r *rs.Report) error {
	b, err := MarshalReport(r)
	if err != nil {
		return err
	}
	stamp := r.StartedAt
	for _, c := range []string{":", "-"} {
		stamp = replaceAll(stamp, c, "")
	}
	dir := filepath.Join(HistoryDir(dataDir), stamp+"-"+r.ScanID[:8])
	if err := w.WriteFileAtomic(filepath.Join(dir, "report.json"), b); err != nil {
		return err
	}
	ents := historyEntries(dataDir)
	for len(ents) > HistoryKeep {
		_ = w.RemoveAll(filepath.Join(HistoryDir(dataDir), ents[0]))
		ents = ents[1:]
	}
	return nil
}

func historyEntries(dataDir string) []string {
	des, err := os.ReadDir(HistoryDir(dataDir))
	if err != nil {
		return nil
	}
	var out []string
	for _, d := range des {
		if d.IsDir() {
			out = append(out, d.Name())
		}
	}
	sort.Strings(out)
	return out
}

// History devuelve los reportes del historial (del más antiguo al más reciente).
func History(dataDir string) []*rs.Report {
	var out []*rs.Report
	for _, e := range historyEntries(dataDir) {
		b, err := os.ReadFile(filepath.Join(HistoryDir(dataDir), e, "report.json"))
		if err != nil {
			continue
		}
		if r, err := ReadReport(b); err == nil {
			out = append(out, r)
		}
	}
	return out
}

// Previous devuelve el análisis más reciente del mismo host (o nil).
func Previous(dataDir, hostID string) *rs.Report {
	h := History(dataDir)
	for i := len(h) - 1; i >= 0; i-- {
		if h[i].Host.HostID == hostID {
			return h[i]
		}
	}
	return nil
}

func replaceAll(s, old, new string) string {
	out := ""
	for i := 0; i < len(s); i++ {
		if s[i:i+1] == old {
			out += new
		} else {
			out += s[i : i+1]
		}
	}
	return out
}
