package console

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"server-analytic/internal/broker"
)

// idxCacheMax acota la caché de índices de reporte de la consola (spec: evitar fuga en sesiones largas).
const idxCacheMax = 128

// routes arma las rutas (contracts/console-http-api.md). La seguridad (Host, Origin, sesión,
// CSRF) la aplica session.guard antes de llegar aquí.
func (c *Console) routes() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("/", c.handleIndex)
	m.HandleFunc("/index.html", c.handleIndex)
	m.HandleFunc("/auth", c.sess.handleAuth)
	m.HandleFunc("/pair", c.sess.handlePair)
	m.Handle("/static/", staticHandler())

	m.HandleFunc("GET /api/session", c.handleSession)
	m.HandleFunc("GET /api/reports", c.proxyGet(broker.OpReportsList, func(r *http.Request) any { return struct{}{} }))
	m.HandleFunc("GET /api/report", c.handleReport)
	m.HandleFunc("GET /api/report/index", c.handleReportIndex)
	m.HandleFunc("GET /api/finding", c.proxyGet(broker.OpFindingGet, func(r *http.Request) any {
		return broker.FindingArgs{ID: r.URL.Query().Get("id"), FP: r.URL.Query().Get("fp")}
	}))
	m.HandleFunc("GET /api/diff", c.proxyGet(broker.OpReportDiff, func(r *http.Request) any {
		return broker.DiffArgs{Prev: r.URL.Query().Get("prev"), Curr: r.URL.Query().Get("curr")}
	}))
	m.HandleFunc("GET /api/marks", c.proxyGet(broker.OpMarksList, func(r *http.Request) any { return struct{}{} }))
	m.HandleFunc("POST /api/heartbeat", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{}) })

	m.HandleFunc("POST /api/inspect", c.handleInspect)
	m.HandleFunc("POST /api/mark", c.handleMark)
	m.HandleFunc("POST /api/unmark", c.handleUnmark)

	m.HandleFunc("POST /api/open-folder", c.handleOpenFolder)
	m.HandleFunc("POST /api/open-terminal", c.handleOpenTerminal)
	m.HandleFunc("POST /api/start-steps", c.handleStartSteps)

	m.HandleFunc("GET /api/ai/status", c.handleAIStatus)
	m.HandleFunc("POST /api/ai/ask", c.handleAIAsk)

	m.HandleFunc("POST /api/fleet/load", c.handleFleetLoad)
	m.HandleFunc("GET /api/fleet/finding", c.handleFleetFinding)
	return m
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

// brokerStatus traduce un error del broker a un estado HTTP.
func brokerStatus(err error) (int, string, string) {
	var be *broker.Error
	if errors.As(err, &be) {
		switch be.Code {
		case broker.CodeBadRequest:
			return http.StatusBadRequest, be.Code, be.Message
		case broker.CodeNotFound:
			return http.StatusNotFound, be.Code, be.Message
		case broker.CodeForeignHost:
			return http.StatusConflict, be.Code, be.Message
		case broker.CodeInvalid:
			return http.StatusUnprocessableEntity, be.Code, be.Message
		case broker.CodeForbidden:
			return http.StatusForbidden, be.Code, be.Message
		case broker.CodeTimeout:
			return http.StatusGatewayTimeout, be.Code, be.Message
		}
		return http.StatusInternalServerError, be.Code, be.Message
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout, broker.CodeTimeout, "La operación tardó demasiado."
	}
	return http.StatusInternalServerError, broker.CodeInternal, "Error interno: " + err.Error()
}

// call habla con el broker. El contexto no depende del navegador: una pestaña recargada no
// corta una marca a medias (el cliente descarta respuestas tardías sin romperse).
func (c *Console) call(r *http.Request, op string, args, out any) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	return c.b.Call(ctx, op, args, out)
}

func (c *Console) fail(w http.ResponseWriter, err error) {
	st, code, msg := brokerStatus(err)
	writeErr(w, st, code, msg)
}

func (c *Console) proxyGet(op string, args func(*http.Request) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var out json.RawMessage
		if err := c.call(r, op, args(r), &out); err != nil {
			c.fail(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(out)
	}
}

// decodeBody lee un JSON estricto (campos desconocidos = 400) de hasta 64 KiB.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeBodyMax(w, r, v, 64<<10)
}

// decodeBodyMax es decodeBody con otro límite (el chat manda el historial).
func decodeBodyMax(w http.ResponseWriter, r *http.Request, v any, max int64) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, max))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, broker.CodeBadRequest, "Petición inválida: "+err.Error())
		return false
	}
	return true
}

func (c *Console) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	name := "pair.html"
	if c.sess.hasSession(r) {
		name = "index.html"
	}
	serveStatic(w, r, name)
}

func (c *Console) handleSession(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"csrf": c.sess.csrf, "hostname": c.hello.Hostname, "host_id": c.hello.HostID, "elevated": c.hello.Elevated,
		"user": c.hello.User, "version": version, "idle_minutes": int(c.idle.Minutes()), "ai": c.ai.sessionInfo(),
	})
}

func (c *Console) handleReport(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var ri broker.ReportIndex
	if err := c.call(r, broker.OpReportIndex, broker.IDArgs{ID: id}, &ri); err != nil {
		c.fail(w, err)
		return
	}
	c.idxMu.Lock()
	// Tope: la caché es un atajo entre /api/report y /api/report/index; un índice que nunca se
	// consume quedaría colgado. Al pasar el tope se vacía (el índice se re-obtiene del broker si
	// falta, ver handleReportIndex), evitando crecimiento ilimitado en sesiones largas.
	if len(c.idxCache) >= idxCacheMax {
		c.idxCache = map[string]string{}
	}
	c.idxCache[id] = ri.IndexGzB64
	c.idxMu.Unlock()
	writeJSON(w, map[string]any{"report": ri.Report, "fixes": ri.Fixes})
}

// handleReportIndex devuelve el índice comprimido tal cual (Content-Encoding: gzip).
func (c *Console) handleReportIndex(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	c.idxMu.Lock()
	b64, ok := c.idxCache[id]
	delete(c.idxCache, id)
	c.idxMu.Unlock()
	if !ok {
		var ri broker.ReportIndex
		if err := c.call(r, broker.OpReportIndex, broker.IDArgs{ID: id}, &ri); err != nil {
			c.fail(w, err)
			return
		}
		b64 = ri.IndexGzB64
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, broker.CodeInternal, "Índice dañado.")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Encoding", "gzip")
	_, _ = io.Copy(w, bytes.NewReader(raw))
}

func (c *Console) handleInspect(w http.ResponseWriter, r *http.Request) {
	var a broker.FindingArgs
	if !decodeBody(w, r, &a) {
		return
	}
	var out json.RawMessage
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	if err := c.b.Call(ctx, broker.OpInspect, a, &out); err != nil {
		c.failForeign(w, r, err, a.ID, a.FP, "")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(out)
}

func (c *Console) handleMark(w http.ResponseWriter, r *http.Request) {
	var a broker.MarkArgs
	if !decodeBody(w, r, &a) {
		return
	}
	var out json.RawMessage
	if err := c.call(r, broker.OpMarkSet, a, &out); err != nil {
		c.failForeign(w, r, err, a.ID, a.FP, "")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(out)
}

func (c *Console) handleUnmark(w http.ResponseWriter, r *http.Request) {
	var a broker.FindingArgs
	if !decodeBody(w, r, &a) {
		return
	}
	var out json.RawMessage
	if err := c.call(r, broker.OpMarkUnset, a, &out); err != nil {
		c.failForeign(w, r, err, a.ID, a.FP, "")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(out)
}

// failForeign agrega, en un 409 de otro equipo, el comando del reporte para copiarlo.
func (c *Console) failForeign(w http.ResponseWriter, r *http.Request, err error, id, fp, fixID string) {
	var be *broker.Error
	if errors.As(err, &be) && be.Code == broker.CodeForeignHost {
		cmd := c.commandFor(r, id, fp, fixID)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": be.Code, "message": be.Message, "command": cmd})
		return
	}
	c.fail(w, err)
}

// commandFor saca el primer comando del hallazgo o la solución del reporte (para copiar).
func (c *Console) commandFor(r *http.Request, id, fp, fixID string) string {
	var res struct {
		Finding struct {
			Remediation *struct {
				Steps []struct {
					Command *string `json:"command"`
				} `json:"steps"`
			} `json:"remediation"`
		} `json:"finding"`
		Fix *struct {
			FixCommand string `json:"fix_command"`
		} `json:"fix"`
	}
	if fp == "" {
		return ""
	}
	if err := c.call(r, broker.OpFindingGet, broker.FindingArgs{ID: id, FP: fp}, &res); err != nil {
		return ""
	}
	if fixID != "" && res.Fix != nil {
		return res.Fix.FixCommand
	}
	if res.Finding.Remediation != nil {
		for _, s := range res.Finding.Remediation.Steps {
			if s.Command != nil && *s.Command != "" {
				return *s.Command
			}
		}
	}
	return ""
}
