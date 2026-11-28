package progress

import (
	"math"
	"sync"
	"time"

	"server-analytic/internal/engine/events"
	rs "server-analytic/pkg/reportschema"
)

// defaultWeights es el peso relativo de cada dominio cuando no hay historial: malware y
// filesystem recorren el disco y suelen ser el 60-80 % del tiempo.
var defaultWeights = map[string]float64{
	rs.DomainMalware:         40,
	rs.DomainFilesystem:      20,
	rs.DomainAppDependencies: 10,
	rs.DomainOSPackages:      10,
}

const (
	defaultWeight = 4
	minETAShare   = 0.25 // FR-003: ETA desde el 25 % del trabajo
	minETAElapsed = 3 * time.Second
	emaAlpha      = 0.3
)

// Estimator calcula porcentaje, ETA y área en curso a partir del estado de los dominios que
// lleva el bus. Es seguro para uso concurrente.
type Estimator struct {
	mu        sync.Mutex
	weights   map[string]float64
	prevItems map[string]int
	shown     int
	eta       float64 // ms, suavizada
	hasETA    bool
	finished  bool
}

// New crea un estimador para los dominios habilitados. prev es el último reporte completo del
// mismo host (puede ser nil): de él salen los pesos (duración por dominio) y los totales
// estimados de los dominios que no informan su total.
func New(enabled []string, prev *rs.Report) *Estimator {
	e := &Estimator{weights: map[string]float64{}, prevItems: map[string]int{}}
	durs := map[string]float64{}
	if prev != nil {
		for _, d := range prev.Domains {
			if d.ItemsInspected > 0 {
				e.prevItems[d.Domain] = d.ItemsInspected
			}
			if d.StartedAt == nil || d.FinishedAt == nil {
				continue
			}
			s, err1 := time.Parse(time.RFC3339Nano, *d.StartedAt)
			f, err2 := time.Parse(time.RFC3339Nano, *d.FinishedAt)
			if err1 == nil && err2 == nil && f.After(s) {
				durs[d.Domain] = float64(f.Sub(s).Milliseconds())
			}
		}
	}
	// Solo se usan las duraciones si cubren al menos la mitad de los dominios habilitados;
	// los que falten toman la menor duración conocida.
	known := 0
	minDur := math.MaxFloat64
	for _, d := range enabled {
		if v, ok := durs[d]; ok {
			known++
			if v < minDur {
				minDur = v
			}
		}
	}
	useHistory := len(enabled) > 0 && known*2 >= len(enabled)
	for _, d := range enabled {
		switch {
		case useHistory && durs[d] > 0:
			e.weights[d] = math.Max(durs[d], 500)
		case useHistory:
			e.weights[d] = math.Max(minDur, 500)
		default:
			if w, ok := defaultWeights[d]; ok {
				e.weights[d] = w
			} else {
				e.weights[d] = defaultWeight
			}
		}
	}
	return e
}

// Finish marca el análisis como terminado: a partir de aquí el porcentaje puede llegar a 100.
func (e *Estimator) Finish() {
	e.mu.Lock()
	e.finished = true
	e.mu.Unlock()
}

// Decorate completa un evento progress (con Domains y ElapsedMS ya cargados por el bus) con
// Percent, EtaMS y CurrentDomain.
func (e *Estimator) Decorate(ev *events.Event) {
	if ev == nil || ev.Type != events.Progress {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	var total, done float64
	current, currentPending := "", -1.0
	for d, w := range e.weights {
		p, ok := ev.Domains[d]
		if ok && (p.Status == rs.DomainSkipped || p.Status == rs.DomainNotApplicable) {
			continue // no consume tiempo
		}
		frac := e.fraction(d, p, ok)
		total += w
		done += w * frac
		if ok && p.Status == rs.DomainRunning {
			if pend := w * (1 - frac); pend > currentPending {
				current, currentPending = d, pend
			}
		}
	}
	share := 0.0
	if total > 0 {
		share = done / total
	}
	pct := int(share * 100)
	if !e.finished && pct > 99 {
		pct = 99
	}
	if e.finished {
		pct = 100
	}
	if pct > e.shown {
		e.shown = pct
	}
	ev.Percent = e.shown
	ev.CurrentDomain = current

	elapsed := time.Duration(ev.ElapsedMS) * time.Millisecond
	switch {
	case e.finished:
		zero := int64(0)
		ev.EtaMS = &zero
	case share >= minETAShare && elapsed >= minETAElapsed:
		raw := float64(ev.ElapsedMS) * (1 - share) / share
		if !e.hasETA {
			e.eta, e.hasETA = raw, true
		} else {
			e.eta = emaAlpha*raw + (1-emaAlpha)*e.eta
		}
		v := int64(math.Round(e.eta))
		ev.EtaMS = &v
	case e.hasETA:
		v := int64(math.Round(e.eta))
		ev.EtaMS = &v
	}
}

// fraction devuelve el avance 0..1 de un dominio.
func (e *Estimator) fraction(d string, p events.DomainProgress, ok bool) float64 {
	if !ok {
		return 0
	}
	switch p.Status {
	case rs.DomainDone, rs.DomainPartial, rs.DomainFailed:
		return 1
	case rs.DomainRunning:
		if p.ItemsTotal != nil && *p.ItemsTotal > 0 {
			return clamp(float64(p.ItemsDone) / float64(*p.ItemsTotal))
		}
		if prev := e.prevItems[d]; prev > 0 {
			return math.Min(clamp(float64(p.ItemsDone)/float64(prev)), 0.95)
		}
		return 0.5
	}
	return 0
}

func clamp(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
