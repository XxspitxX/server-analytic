// Package report escribe los artefactos del análisis: stream NDJSON en vivo, report.json,
// HTML/Markdown autocontenidos y SBOM; además agrega eventos en el reporte final.
package report

import (
	"encoding/json"
	"os"
	"sync"

	"server-analytic/internal/engine/events"
	"server-analytic/internal/outfs"
)

// NDJSONWriter escribe cada evento como una línea JSON con fsync tras cada hallazgo
// y al terminar el análisis (FR-018c).
type NDJSONWriter struct {
	mu  sync.Mutex
	f   *os.File
	err error
}

// NewNDJSONWriter abre (append) el archivo mediante outfs.
func NewNDJSONWriter(w *outfs.Writer, path string) (*NDJSONWriter, error) {
	f, err := w.Append(path)
	if err != nil {
		return nil, err
	}
	return &NDJSONWriter{f: f}, nil
}

// Handle es el suscriptor síncrono del bus.
func (n *NDJSONWriter) Handle(e events.Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.f == nil || n.err != nil {
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		n.err = err
		return
	}
	b = append(b, '\n')
	if _, err := n.f.Write(b); err != nil {
		n.err = err
		return
	}
	if e.Type == events.FindingType || e.Type == events.ScanFinished || e.Type == events.DomainFinished {
		_ = n.f.Sync()
	}
}

// Close sincroniza y cierra.
func (n *NDJSONWriter) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.f == nil {
		return n.err
	}
	_ = n.f.Sync()
	err := n.f.Close()
	n.f = nil
	if n.err != nil {
		return n.err
	}
	return err
}
