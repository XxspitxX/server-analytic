// Package engine orquesta los detectores: concurrencia acotada, timeout por dominio,
// recuperación de fallos, interrupción y publicación de eventos en el bus.
package engine

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"server-analytic/internal/detectors"
	"server-analytic/internal/engine/events"
	"server-analytic/internal/i18n"
	"server-analytic/internal/platform"
	rs "server-analytic/pkg/reportschema"
)

// Options configura la ejecución.
type Options struct {
	// Enabled: dominios habilitados (nil = todos).
	Enabled map[string]bool
	// Concurrency: detectores simultáneos (por defecto 2).
	Concurrency int
	// CPUs: GOMAXPROCS (por defecto 1).
	CPUs int
	// DefaultTimeout por dominio (3m) y Timeouts por dominio específico.
	DefaultTimeout time.Duration
	Timeouts       map[string]time.Duration
	// NoTimeout desactiva el timeout para dominios dados (p.ej. malware con --full-disk).
	NoTimeout map[string]bool
	// LiveMinSeverity decide live_visible de cada hallazgo.
	LiveMinSeverity string
	// Grace es cuánto se espera a un detector que no respeta ctx tras el timeout.
	Grace time.Duration
	// SkipLowerPriority evita bajar la prioridad del proceso (pruebas).
	SkipLowerPriority bool
}

// Result es el resultado de la orquestación.
type Result struct {
	Domains []rs.DomainResult
	Status  string
}

// Run ejecuta los detectores en orden y devuelve el estado de cada dominio.
func Run(ctx context.Context, env *detectors.Env, dets []detectors.Detector, bus *events.Bus, opts Options) Result {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 2
	}
	if opts.CPUs > 0 {
		runtime.GOMAXPROCS(opts.CPUs)
	}
	if opts.DefaultTimeout <= 0 {
		opts.DefaultTimeout = 3 * time.Minute
	}
	if opts.Grace <= 0 {
		opts.Grace = 2 * time.Second
	}
	if opts.LiveMinSeverity == "" {
		opts.LiveMinSeverity = rs.SeverityMedium
	}
	if !opts.SkipLowerPriority {
		_ = platform.LowerPriority()
	}

	results := make([]rs.DomainResult, len(dets))
	domains := make([]string, len(dets))
	for i, d := range dets {
		domains[i] = d.Domain()
	}
	bus.RegisterDomains(domains)

	sem := make(chan struct{}, opts.Concurrency)
	var wg sync.WaitGroup
	for i, d := range dets {
		dom := d.Domain()
		results[i] = rs.DomainResult{Domain: dom, Status: rs.DomainPending, LimitedBy: []string{}}
		if opts.Enabled != nil && !opts.Enabled[dom] {
			results[i].Status = rs.DomainSkipped
			r := i18n.T("reason.skipped_by_operator")
			results[i].Reason = &r
			bus.SetDomainStatus(dom, rs.DomainSkipped)
			continue
		}
		if ok, reason := d.Applicable(env); !ok {
			results[i].Status = rs.DomainNotApplicable
			results[i].Reason = &reason
			results[i].LimitedBy = []string{rs.LimitedOSUnsupported}
			bus.SetDomainStatus(dom, rs.DomainNotApplicable)
			continue
		}
		wg.Add(1)
		go func(i int, d detectors.Detector) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				r := i18n.T("reason.interrupted")
				results[i].Status = rs.DomainPartial
				results[i].Reason = &r
				return
			}
			defer func() { <-sem }()
			results[i] = runOne(ctx, env, d, bus, opts)
		}(i, d)
	}
	wg.Wait()

	status := rs.ScanComplete
	if ctx.Err() != nil {
		status = rs.ScanInterrupted
	} else {
		for _, r := range results {
			if r.Status == rs.DomainPartial || r.Status == rs.DomainFailed {
				status = rs.ScanPartial
			}
		}
	}
	return Result{Domains: results, Status: status}
}

type emitter struct {
	mu        sync.Mutex
	seen      map[string]bool
	closed    bool
	domain    string
	bus       *events.Bus
	minRank   int
	count     int
	items     int
	limitedBy []string
	reasons   []string
}

func (e *emitter) Finding(f rs.Finding) {
	e.mu.Lock()
	if e.closed || e.seen[f.Fingerprint] {
		e.mu.Unlock()
		return
	}
	if e.seen == nil {
		e.seen = map[string]bool{}
	}
	e.seen[f.Fingerprint] = true
	e.count++
	e.mu.Unlock()
	if f.Domain == "" {
		f.Domain = e.domain
	}
	ff := f
	e.bus.Publish(events.Event{Type: events.FindingType, Finding: &ff, LiveVisible: rs.SeverityRank(f.Severity) >= e.minRank})
}

func (e *emitter) Progress(done int, total *int) {
	e.mu.Lock()
	closed := e.closed
	e.items = done
	e.mu.Unlock()
	if !closed {
		e.bus.ItemsProgress(e.domain, done, total)
	}
}

func (e *emitter) Warning(code, msg string) {
	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()
	if !closed {
		e.bus.Publish(events.Event{Type: events.Warning, Code: code, Message: msg, Domain: e.domain})
	}
}

func (e *emitter) Limit(limitedBy, reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, l := range e.limitedBy {
		if l == limitedBy {
			return
		}
	}
	e.limitedBy = append(e.limitedBy, limitedBy)
	if reason != "" {
		e.reasons = append(e.reasons, reason)
	}
}

func runOne(parent context.Context, env *detectors.Env, d detectors.Detector, bus *events.Bus, opts Options) rs.DomainResult {
	dom := d.Domain()
	start := time.Now().UTC()
	startS := start.Format(time.RFC3339)
	res := rs.DomainResult{Domain: dom, StartedAt: &startS, LimitedBy: []string{}}
	bus.Publish(events.Event{Type: events.DomainStarted, Domain: dom})

	ctx := parent
	var cancel context.CancelFunc = func() {}
	timeout := opts.DefaultTimeout
	if t, ok := opts.Timeouts[dom]; ok && t > 0 {
		timeout = t
	}
	if !opts.NoTimeout[dom] {
		ctx, cancel = context.WithTimeout(parent, timeout)
	}
	defer cancel()

	em := &emitter{domain: dom, bus: bus, minRank: rs.SeverityRank(opts.LiveMinSeverity)}
	done := make(chan error, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				done <- fmt.Errorf("%s", i18n.T("reason.panic", p))
			}
		}()
		done <- d.Run(ctx, env, em)
	}()

	var err error
	abandoned := false
	select {
	case err = <-done:
	case <-ctx.Done():
		select {
		case err = <-done:
		case <-time.After(opts.Grace):
			abandoned = true
		}
	}
	em.mu.Lock()
	em.closed = true
	res.FindingsCount = em.count
	res.ItemsInspected = em.items
	res.LimitedBy = append(res.LimitedBy, em.limitedBy...)
	reasons := append([]string{}, em.reasons...)
	em.mu.Unlock()

	switch {
	case parent.Err() != nil:
		res.Status = rs.DomainPartial
		reasons = append(reasons, i18n.T("reason.interrupted"))
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || abandoned:
		res.Status = rs.DomainPartial
		res.LimitedBy = appendUnique(res.LimitedBy, rs.LimitedTimeout)
		reasons = append(reasons, i18n.T("reason.timeout", timeout))
	case err != nil:
		res.Status = rs.DomainFailed
		reasons = append(reasons, i18n.T("reason.failed", err.Error()))
		bus.Publish(events.Event{Type: events.Warning, Code: "detector_failed", Domain: dom, Message: i18n.T("warn.detector_failed", dom, err.Error())})
	case len(res.LimitedBy) > 0 && !onlyPrivilege(res.LimitedBy):
		res.Status = rs.DomainPartial
	default:
		res.Status = rs.DomainDone
	}
	if len(reasons) > 0 {
		r := joinReasons(reasons)
		res.Reason = &r
	}
	end := time.Now().UTC()
	endS := end.Format(time.RFC3339)
	res.FinishedAt = &endS
	bus.Publish(events.Event{Type: events.DomainFinished, Domain: dom, Status: res.Status, Count: res.FindingsCount,
		DurationMS: end.Sub(start).Milliseconds(), Reason: res.Reason})
	return res
}

// onlyPrivilege: una limitación solo por privilegios no vuelve parcial el dominio (se
// declara en skipped_for_privilege), salvo que el detector lo decida.
func onlyPrivilege(l []string) bool {
	for _, x := range l {
		if x != rs.LimitedPrivilege {
			return false
		}
	}
	return true
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func joinReasons(r []string) string {
	out := ""
	for i, s := range r {
		if i > 0 {
			out += "; "
		}
		out += s
	}
	return out
}
