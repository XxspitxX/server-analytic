package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"server-analytic/internal/broker"
	"server-analytic/internal/console/ai"
	"server-analytic/internal/redact"
)

// aiState es la IA opcional de la sesión (constitución I, "IA opcional"). Apagada si no hay
// proveedor, si una política la deshabilita o si el proveedor es remoto sin allow-remote.
type aiState struct {
	mu      sync.Mutex
	name    string
	client  *ai.Client
	err     string
	budget  int
	marker  string
	models  []string
	checked time.Time
	ok      bool
	resolve ai.Resolver
}

func newAIState(cfg cfgWrap, brokerAllows, policyBlocked bool) *aiState {
	s := &aiState{budget: cfg.c.AI.ContextChars, marker: ai.NewMarker(), resolve: ai.SystemResolver}
	name, p := cfg.c.Active()
	switch {
	case p == nil:
		return s
	case policyBlocked || !brokerAllows:
		s.name, s.err = name, "La IA está deshabilitada por política (no-console-ai)."
		return s
	}
	s.name = name
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ai.New(ctx, name, *p, s.resolve, os.Getenv)
	if err != nil {
		s.err = err.Error()
		return s
	}
	s.client = c
	return s
}

// enabled indica si hay un cliente de IA utilizable.
func (s *aiState) enabled() bool { return s != nil && s.client != nil }

func (s *aiState) banner() string {
	switch {
	case s == nil || (s.name == "" && s.client == nil):
		return "IA: no configurada"
	case s.client == nil:
		return "IA: desactivada (" + s.err + ")"
	case s.client.Remote:
		return fmt.Sprintf("IA: %s en %s\nAVISO: los datos de las consultas salen de este equipo hacia %s.", s.name, s.client.P.BaseURL, s.client.Host)
	default:
		return fmt.Sprintf("IA: %s en %s", s.name, s.client.P.BaseURL)
	}
}

func (s *aiState) sessionInfo() any {
	if !s.enabled() {
		return nil
	}
	return map[string]any{"name": s.name, "model": s.client.Model(), "remote": s.client.Remote, "host": s.client.Host}
}

// status consulta el proveedor como mucho cada 30 s.
func (s *aiState) status(ctx context.Context) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.checked) > 30*time.Second {
		models, err := s.client.Status(ctx)
		s.checked, s.models, s.ok, s.err = time.Now(), models, err == nil, ""
		if err != nil {
			s.err = err.Error()
		}
	}
	out := map[string]any{"name": s.name, "base_url": s.client.P.BaseURL, "model": s.client.Model(), "remote": s.client.Remote,
		"reachable": s.ok, "models": s.models, "error": s.err}
	if s.ok && s.client.P.Model != "" && !contains(s.models, s.client.P.Model) {
		out["error"] = fmt.Sprintf("El modelo %q no existe en el servidor. Modelos disponibles: %s", s.client.P.Model, strings.Join(s.models, ", "))
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func (c *Console) handleAIStatus(w http.ResponseWriter, r *http.Request) {
	if !c.ai.enabled() {
		writeJSON(w, nil)
		return
	}
	writeJSON(w, c.ai.status(r.Context()))
}

// askArgs es lo único que manda la página: la pregunta, el historial y qué consultar. La
// evidencia la pide la consola al broker (nunca se acepta del navegador).
type askArgs struct {
	Scope          string       `json:"scope"`
	ID             string       `json:"id"`
	FP             string       `json:"fp,omitempty"`
	FixID          string       `json:"fix_id,omitempty"`
	Question       string       `json:"question"`
	History        []ai.Message `json:"history,omitempty"`
	IncludeInspect bool         `json:"include_inspect,omitempty"`
}

func (c *Console) handleAIAsk(w http.ResponseWriter, r *http.Request) {
	if !c.ai.enabled() {
		writeErr(w, http.StatusNotFound, "no_ai", "La IA no está configurada.")
		return
	}
	var a askArgs
	// El historial puede traer respuestas largas: límite de 2 MiB (ai.Build lo recorta después
	// al presupuesto de contexto).
	if !decodeBodyMax(w, r, &a, 2<<20) {
		return
	}
	a.Question = strings.TrimSpace(a.Question)
	if a.Question == "" || len(a.Question) > 4000 {
		writeErr(w, http.StatusUnprocessableEntity, broker.CodeInvalid, "La pregunta debe tener entre 1 y 4000 caracteres.")
		return
	}
	data, scope, err := c.aiContext(r, a)
	if err != nil {
		c.fail(w, err)
		return
	}
	msgs := ai.Build(scope, a.Question, a.History, data, c.ai.marker, c.ai.budget)

	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	send := func(event string, v any) {
		b, _ := json.Marshal(v)
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
		if fl != nil {
			fl.Flush()
		}
	}
	send("sent", msgs)
	n, err := c.ai.client.Chat(r.Context(), msgs, func(d string) { send("delta", d) })
	detail := map[string]any{"provider": c.ai.name, "model": c.ai.client.Model(), "remote": c.ai.client.Remote, "bytes_sent": n}
	if err != nil {
		send("error", map[string]string{"message": err.Error()})
		c.audit(broker.AuditEvent{Event: broker.EvAIQuery, Report: a.ID, Fingerprint: a.FP, FixID: a.FixID, Detail: detail, Result: "failed", Error: short(err.Error())})
		return
	}
	send("done", map[string]any{})
	c.audit(broker.AuditEvent{Event: broker.EvAIQuery, Report: a.ID, Fingerprint: a.FP, FixID: a.FixID, Detail: detail, Result: "ok"})
}

func short(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 {
			return ' '
		}
		return r
	}, s)
	if len(s) > 500 {
		s = s[:500]
	}
	return s
}

// aiContext pide al broker la evidencia del ámbito y la enmascara.
func (c *Console) aiContext(r *http.Request, a askArgs) (any, string, error) {
	switch a.Scope {
	case "finding":
		var fg map[string]any
		if err := c.call(r, broker.OpFindingGet, broker.FindingArgs{ID: a.ID, FP: a.FP}, &fg); err != nil {
			return nil, "", err
		}
		data := map[string]any{"hallazgo": fg["finding"], "solucion": fg["fix"]}
		if a.IncludeInspect {
			var live map[string]any
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
			err := c.b.Call(ctx, broker.OpInspect, broker.FindingArgs{ID: a.ID, FP: a.FP}, &live)
			cancel()
			if err == nil {
				data["comprobacion_en_vivo"] = live
			} else {
				data["comprobacion_en_vivo"] = "no disponible: " + err.Error()
			}
		}
		return redact.MaskJSON(normalizeJSON(data)), "hallazgo", nil
	case "fix":
		var ri broker.ReportIndex
		if err := c.call(r, broker.OpReportIndex, broker.IDArgs{ID: a.ID}, &ri); err != nil {
			return nil, "", err
		}
		for _, fx := range ri.Fixes {
			if fx.ID == a.FixID {
				return redact.MaskJSON(normalizeJSON(map[string]any{"solucion": fx})), "solución", nil
			}
		}
		return nil, "", broker.Errf(broker.CodeNotFound, "la solución no existe en este reporte")
	case "report":
		var ri broker.ReportIndex
		if err := c.call(r, broker.OpReportIndex, broker.IDArgs{ID: a.ID}, &ri); err != nil {
			return nil, "", err
		}
		top := ri.Fixes
		if len(top) > 40 {
			top = top[:40]
		}
		return redact.MaskJSON(normalizeJSON(map[string]any{"reporte": ri.Report, "soluciones_principales": top})), "todo el análisis", nil
	}
	return nil, "", errors.New("ámbito inválido: use report, finding o fix")
}

func normalizeJSON(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}
