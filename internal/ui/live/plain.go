package live

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"server-analytic/internal/engine/events"
)

// Plain es el renderer de texto simple (sin ANSI): una línea por incidencia visible y una
// línea de progreso cada ProgressEvery.
type Plain struct {
	mu            sync.Mutex
	w             io.Writer
	quiet         bool
	last          time.Time
	ProgressEvery time.Duration
}

// NewPlain crea el renderer.
func NewPlain(w io.Writer, quiet bool) *Plain {
	return &Plain{w: w, quiet: quiet, ProgressEvery: 5 * time.Second}
}

// Handle procesa un evento.
func (p *Plain) Handle(e events.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.quiet {
		return
	}
	switch e.Type {
	case events.FindingType:
		if e.LiveVisible && e.Finding != nil {
			fmt.Fprintln(p.w, FindingLine(e.Finding))
		}
	case events.Warning:
		fmt.Fprintln(p.w, "AVISO: "+e.Message)
	case events.Progress:
		now := time.Now()
		if p.last.IsZero() || now.Sub(p.last) >= p.ProgressEvery {
			p.last = now
			fmt.Fprintln(p.w, ProgressLine(e))
		}
	}
}

// NDJSON escribe cada evento como una línea JSON (para --live-format=ndjson).
type NDJSON struct {
	mu sync.Mutex
	w  io.Writer
}

// NewNDJSON crea el writer.
func NewNDJSON(w io.Writer) *NDJSON { return &NDJSON{w: w} }

// Handle procesa un evento.
func (n *NDJSON) Handle(e events.Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	_, _ = n.w.Write(append(b, '\n'))
}
