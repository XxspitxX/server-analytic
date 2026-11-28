package events

import (
	"context"
	"sync"
	"time"

	rs "server-analytic/pkg/reportschema"
)

// Handler procesa un evento.
type Handler func(Event)

type asyncSub struct {
	ch   chan Event
	done chan struct{}
}

// Bus asigna seq/ts a cada evento, mantiene el estado de progreso y lo entrega a los
// suscriptores. Los suscriptores síncronos (writer NDJSON, agregador) reciben el evento
// antes de que Publish retorne; los asíncronos (UI) lo reciben por un canal con buffer.
// Un suscriptor asíncrono lento solo puede perder eventos "progress", nunca hallazgos.
type Bus struct {
	mu      sync.Mutex
	seq     int64
	start   time.Time
	sync    []Handler
	async   []*asyncSub
	domains map[string]DomainProgress
	order   []string
	counts  rs.SeverityCounts
	closed  bool
	nowFn   func() time.Time
	// decorate completa los eventos progress (porcentaje, ETA, área en curso). Opcional.
	decorate func(*Event)
}

// NewBus crea un bus.
func NewBus() *Bus {
	return &Bus{start: time.Now(), domains: map[string]DomainProgress{}, nowFn: time.Now}
}

// SubscribeSync registra un suscriptor síncrono.
func (b *Bus) SubscribeSync(h Handler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sync = append(b.sync, h)
}

// SubscribeAsync registra un suscriptor asíncrono con su propia goroutine.
func (b *Bus) SubscribeAsync(h Handler, buffer int) {
	s := &asyncSub{ch: make(chan Event, buffer), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		for e := range s.ch {
			h(e)
		}
	}()
	b.mu.Lock()
	b.async = append(b.async, s)
	b.mu.Unlock()
}

// SetProgressDecorator registra una función que completa cada evento progress antes de
// entregarlo (la usa el estimador de progreso, specs/003). Se llama con el lock del bus.
func (b *Bus) SetProgressDecorator(f func(*Event)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.decorate = f
}

// RegisterDomains fija el orden y estado inicial ("pending") de los dominios.
func (b *Bus) RegisterDomains(domains []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.order = append([]string{}, domains...)
	for _, d := range domains {
		b.domains[d] = DomainProgress{Status: rs.DomainPending}
	}
}

// SetDomainStatus fija el estado de un dominio sin emitir evento (skipped / not_applicable).
func (b *Bus) SetDomainStatus(domain, status string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.domains[domain]
	p.Status = status
	b.domains[domain] = p
}

// ItemsProgress actualiza el avance de un dominio (sin emitir evento; lo refleja el heartbeat).
func (b *Bus) ItemsProgress(domain string, done int, total *int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.domains[domain]
	p.ItemsDone = done
	if total != nil {
		p.ItemsTotal = total
	}
	b.domains[domain] = p
}

// Publish publica un evento.
func (b *Bus) Publish(e Event) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	e.V = 1
	e.Seq = b.seq
	b.seq++
	e.TS = b.nowFn().UTC().Format(time.RFC3339Nano)
	b.track(&e)
	syncH := append([]Handler{}, b.sync...)
	async := append([]*asyncSub{}, b.async...)
	// Los síncronos se llaman bajo el lock para garantizar orden por seq.
	for _, h := range syncH {
		h(e)
	}
	b.mu.Unlock()
	for _, s := range async {
		if e.Type == Progress {
			select {
			case s.ch <- e:
			default: // descartar progreso si la UI va atrasada
			}
			continue
		}
		s.ch <- e
	}
}

// track actualiza el estado interno a partir del evento (debe llamarse con lock).
func (b *Bus) track(e *Event) {
	switch e.Type {
	case DomainStarted:
		p := b.domains[e.Domain]
		p.Status = rs.DomainRunning
		if e.ItemsTotal != nil {
			p.ItemsTotal = e.ItemsTotal
		}
		b.domains[e.Domain] = p
	case DomainFinished:
		p := b.domains[e.Domain]
		p.Status = e.Status
		b.domains[e.Domain] = p
	case FindingType:
		if e.Finding != nil {
			b.counts.Add(e.Finding.Severity)
		}
	case Progress:
		e.ElapsedMS = b.nowFn().Sub(b.start).Milliseconds()
		e.Domains = b.snapshotLocked()
		e.Counts = b.counts
		if b.decorate != nil {
			b.decorate(e)
		}
	}
}

func (b *Bus) snapshotLocked() map[string]DomainProgress {
	m := make(map[string]DomainProgress, len(b.domains))
	for k, v := range b.domains {
		m[k] = v
	}
	return m
}

// Snapshot devuelve el estado de dominios, su orden y contadores.
func (b *Bus) Snapshot() (map[string]DomainProgress, []string, rs.SeverityCounts, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.snapshotLocked(), append([]string{}, b.order...), b.counts, b.nowFn().Sub(b.start)
}

// Heartbeat publica un evento progress al arrancar y luego cada intervalo hasta que ctx
// termine. El primero es inmediato para que incluso un análisis de menos de un intervalo deje
// constancia de progreso (SC-002a: primer progreso en menos de 10 s).
func (b *Bus) Heartbeat(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	if ctx.Err() == nil {
		b.Publish(Event{Type: Progress})
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.Publish(Event{Type: Progress})
		}
	}
}

// Close deja de aceptar eventos y espera a que los suscriptores asíncronos terminen.
func (b *Bus) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	async := b.async
	b.mu.Unlock()
	for _, s := range async {
		close(s.ch)
		<-s.done
	}
}
