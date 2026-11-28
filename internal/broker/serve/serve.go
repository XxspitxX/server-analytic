// Package serve es el lado broker del protocolo de la consola (contracts/broker-protocol.md).
// Corre dentro del binario del análisis (sin red) y, si el operador acepta sudo, con
// privilegios. Solo atiende un conjunto cerrado de operaciones de lectura, marcas y registro:
// no ejecuta comandos, no aplica soluciones y no lee rutas libres del disco. Cada argumento se
// valida contra los reportes del directorio de salida.
package serve

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"server-analytic/internal/broker"
	"server-analytic/internal/broker/index"
	"server-analytic/internal/findings"
	"server-analytic/internal/marks"
	"server-analytic/internal/outfs"
	"server-analytic/internal/report"
	rs "server-analytic/pkg/reportschema"
)

// Inspector hace la comprobación en vivo de un hallazgo (internal/inspect).
type Inspector func(ctx context.Context, r *rs.Report, f rs.Finding) (any, error)

// Config configura el broker.
type Config struct {
	OutDir      string
	DataDir     string
	HostID      string
	Hostname    string
	User        string
	ToolVersion string
	Elevated    bool
	AIAllowed   bool
	Writer      *outfs.Writer
	Now         func() time.Time
	Inspect     Inspector
	// InspectTimeout limita cada comprobación en vivo (10 s por defecto).
	InspectTimeout time.Duration
}

type server struct {
	cfg    Config
	known  map[string]bool
	cache  map[string]*rs.Report
	order  []string
	marks  marks.Store
	helloD bool
}

// Serve atiende el protocolo hasta EOF en in.
func Serve(ctx context.Context, in io.Reader, out io.Writer, cfg Config) error {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.InspectTimeout == 0 {
		cfg.InspectTimeout = 10 * time.Second
	}
	s := &server{cfg: cfg, known: map[string]bool{}, cache: map[string]*rs.Report{},
		marks: marks.Store{Path: marks.Path(cfg.DataDir), W: cfg.Writer}}
	r := bufio.NewReaderSize(in, 1<<16)
	bw := bufio.NewWriter(out)
	for {
		line, err := broker.ReadLine(r, broker.MaxLine)
		if errors.Is(err, io.EOF) {
			return nil
		}
		var resp broker.Response
		switch {
		case errors.Is(err, broker.ErrTooLong):
			resp = errResp(0, broker.Errf(broker.CodeBadRequest, "petición demasiado grande"))
		case err != nil:
			return err
		default:
			resp = s.handle(ctx, line)
		}
		b, _ := json.Marshal(resp)
		if _, err := bw.Write(append(b, '\n')); err != nil {
			return err
		}
		if err := bw.Flush(); err != nil {
			return err
		}
	}
}

func errResp(id int, e *broker.Error) broker.Response {
	return broker.Response{ID: id, OK: false, Error: e}
}

func (s *server) handle(ctx context.Context, line []byte) broker.Response {
	var req broker.Request
	if err := json.Unmarshal(line, &req); err != nil || req.Op == "" {
		return errResp(req.ID, broker.Errf(broker.CodeBadRequest, "petición mal formada"))
	}
	res, berr := s.dispatch(ctx, req)
	if berr != nil {
		return errResp(req.ID, berr)
	}
	b, err := json.Marshal(res)
	if err != nil {
		return errResp(req.ID, broker.Errf(broker.CodeInternal, "no se pudo codificar la respuesta"))
	}
	return broker.Response{ID: req.ID, OK: true, Result: b}
}

// decode lee args de forma estricta: campos desconocidos o de más son bad_request.
func decode(raw json.RawMessage, v any) *broker.Error {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return broker.Errf(broker.CodeBadRequest, "argumentos inválidos: %v", err)
	}
	return nil
}

func (s *server) dispatch(ctx context.Context, req broker.Request) (any, *broker.Error) {
	if req.Op != broker.OpHello && !s.helloD {
		return nil, broker.Errf(broker.CodeBadRequest, "falta hello")
	}
	switch req.Op {
	case broker.OpHello:
		var a broker.HelloArgs
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		if a.Protocol != broker.Protocol {
			return nil, broker.Errf(broker.CodeBadRequest, "versión de protocolo %d no soportada (se espera %d)", a.Protocol, broker.Protocol)
		}
		s.helloD = true
		return broker.Hello{Protocol: broker.Protocol, HostID: s.cfg.HostID, Hostname: s.cfg.Hostname, Elevated: s.cfg.Elevated,
			User: s.cfg.User, ToolVersion: s.cfg.ToolVersion, Policies: broker.Policies{AI: s.cfg.AIAllowed}, OutDir: s.cfg.OutDir, DataDir: s.cfg.DataDir}, nil
	case broker.OpReportsList:
		var a struct{}
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		return s.list(), nil
	case broker.OpReportIndex:
		var a broker.IDArgs
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		return s.index(a.ID)
	case broker.OpFindingGet:
		var a broker.FindingArgs
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		return s.findingGet(a)
	case broker.OpReportDiff:
		var a broker.DiffArgs
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		return s.diff(a)
	case broker.OpMarksList:
		var a struct{}
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		ms, _ := s.marks.Load()
		own := []marks.Mark{}
		for _, m := range ms {
			if m.HostID == s.cfg.HostID {
				own = append(own, m)
			}
		}
		return map[string]any{"marks": own}, nil
	case broker.OpMarkSet:
		var a broker.MarkArgs
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		return s.markSet(a)
	case broker.OpMarkUnset:
		var a broker.FindingArgs
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		return s.markUnset(a)
	case broker.OpInspect:
		var a broker.FindingArgs
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		return s.inspect(ctx, a)
	case broker.OpLocalCheck:
		var a broker.LocalCheckArgs
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		return s.localCheck(a)
	case broker.OpAudit:
		var a broker.AuditEvent
		if e := decode(req.Args, &a); e != nil {
			return nil, e
		}
		if e := validAudit(a); e != nil {
			return nil, e
		}
		s.audit(a)
		return struct{}{}, nil
	}
	return nil, broker.Errf(broker.CodeBadRequest, "operación desconocida %q", req.Op)
}

// ---- reportes ----

func (s *server) list() broker.ReportsList {
	m, _ := filepath.Glob(filepath.Join(s.cfg.OutDir, "*", "report.json"))
	type item struct {
		info broker.ReportInfo
		mod  time.Time
	}
	var items []item
	for _, p := range m {
		id := filepath.Base(filepath.Dir(p))
		s.known[id] = true
		st, err := os.Stat(p)
		info := broker.ReportInfo{ID: id}
		var mod time.Time
		if err == nil {
			mod = st.ModTime()
		}
		r, err := s.load(id)
		if err != nil {
			info.Reason = shortErr(err)
		} else {
			info = s.info(id, r)
		}
		items = append(items, item{info, mod})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mod.After(items[j].mod) })
	out := broker.ReportsList{Reports: []broker.ReportInfo{}}
	for _, it := range items {
		out.Reports = append(out.Reports, it.info)
	}
	return out
}

func (s *server) info(id string, r *rs.Report) broker.ReportInfo {
	c := r.Summary.BySeverity
	return broker.ReportInfo{ID: id, HostID: r.Host.HostID, Hostname: r.Host.Hostname,
		OS: strings.TrimSpace(r.Host.OSName + " " + r.Host.OSVersion), CreatedAt: r.StartedAt,
		SchemaVersion: r.SchemaVersion, ToolVersion: r.Tool.Version, Readable: true,
		Totals:   broker.Totals{Critical: c.Critical, High: c.High, Medium: c.Medium, Low: c.Low, Info: c.Info},
		SameHost: r.Host.HostID == s.cfg.HostID, Elevated: s.cfg.Elevated}
}

func shortErr(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "sin permiso para leer el reporte (inicie la consola aceptando sudo)"
	default:
		msg := err.Error()
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return msg
	}
}

var reID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// report devuelve un reporte conocido (que salió de reports.list).
func (s *server) report(id string) (*rs.Report, *broker.Error) {
	if !reID.MatchString(id) || !s.known[id] {
		return nil, broker.Errf(broker.CodeNotFound, "reporte %q no encontrado", id)
	}
	r, err := s.load(id)
	if err != nil {
		return nil, broker.Errf(broker.CodeNotFound, "no se pudo leer el reporte: %s", shortErr(err))
	}
	return r, nil
}

func (s *server) load(id string) (*rs.Report, error) {
	if r, ok := s.cache[id]; ok {
		return r, nil
	}
	b, err := os.ReadFile(filepath.Join(s.cfg.OutDir, id, "report.json"))
	if err != nil {
		return nil, err
	}
	r, err := report.ReadReport(b)
	if err != nil {
		return nil, err
	}
	s.cache[id] = r
	s.order = append(s.order, id)
	if len(s.order) > 4 {
		delete(s.cache, s.order[0])
		s.order = s.order[1:]
	}
	return r, nil
}

func findFinding(r *rs.Report, fp string) (*rs.Finding, *broker.Error) {
	for i := range r.Findings {
		if r.Findings[i].Fingerprint == fp {
			return &r.Findings[i], nil
		}
	}
	return nil, broker.Errf(broker.CodeNotFound, "el hallazgo no existe en este reporte")
}

func (s *server) sameHost(r *rs.Report) *broker.Error {
	if r.Host.HostID != s.cfg.HostID {
		return broker.Errf(broker.CodeForeignHost, "el reporte es de otro equipo (%s): esta acción solo se hace en ese equipo", r.Host.Hostname)
	}
	return nil
}

// ---- índice ----

func (s *server) index(id string) (any, *broker.Error) {
	r, e := s.report(id)
	if e != nil {
		return nil, e
	}
	rows := index.Build(s.current(r))
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(rows); err != nil {
		return nil, broker.Errf(broker.CodeInternal, "no se pudo armar el índice")
	}
	_ = zw.Close()
	return broker.ReportIndex{Report: s.info(id, r), IndexGzB64: base64.StdEncoding.EncodeToString(buf.Bytes()), Fixes: s.fixRows(r)}, nil
}

// current devuelve el reporte con las marcas ACTUALES del equipo: se quitan las que aplicó el
// análisis al escribir el reporte y se aplican las de marks.json (así deshacer una marca se ve
// enseguida). Un reporte de otro equipo se muestra tal cual.
func (s *server) current(r *rs.Report) *rs.Report {
	if r.Host.HostID != s.cfg.HostID {
		return r
	}
	ms, _ := s.marks.Load()
	cp := *r
	cp.Findings = make([]rs.Finding, len(r.Findings))
	for i, f := range r.Findings {
		cp.Findings[i] = withMarks(f, s.cfg.HostID, ms)
	}
	return &cp
}

// withMarks copia el hallazgo, quita las marcas del reporte y aplica las actuales.
func withMarks(f rs.Finding, hostID string, ms []marks.Mark) rs.Finding {
	ev := make(map[string]any, len(f.Evidence))
	for k, v := range f.Evidence {
		ev[k] = v
	}
	f.Evidence = ev
	marks.Unapply(&f)
	tmp := []rs.Finding{f}
	marks.Apply(tmp, hostID, ms)
	return tmp[0]
}

// fixRows resume el plan con el estado del registro de Apply.
func (s *server) fixRows(r *rs.Report) []broker.FixRow {
	out := []broker.FixRow{}
	if r.FixPlan == nil {
		return out
	}
	states := applyStates(s.cfg.DataDir)
	for _, fx := range r.FixPlan.Fixes {
		mode := "guide"
		if fx.Applyable {
			mode = "apply"
		}
		st := states[fx.ID]
		if st == "" {
			st = "pending"
		}
		out = append(out, broker.FixRow{ID: fx.ID, Title: fx.Title, Mode: mode, Findings: fx.Counts.Total, MaxSeverity: fx.Severity, State: st})
	}
	return out
}

// applyStates lee el último resultado de cada solución en <data-dir>/fixes/actions.ndjson.
func applyStates(dataDir string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(filepath.Join(dataDir, "fixes", "actions.ndjson"))
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		var a struct {
			FixID   string `json:"fix_id"`
			Outcome string `json:"outcome"`
		}
		if json.Unmarshal(sc.Bytes(), &a) == nil && a.FixID != "" && a.Outcome != "" {
			out[a.FixID] = a.Outcome
		}
	}
	return out
}

// ---- hallazgo, diff ----

func (s *server) findingGet(a broker.FindingArgs) (any, *broker.Error) {
	r, e := s.report(a.ID)
	if e != nil {
		return nil, e
	}
	f, e := findFinding(r, a.FP)
	if e != nil {
		return nil, e
	}
	cp := *f
	if r.Host.HostID == s.cfg.HostID {
		ms, _ := s.marks.Load()
		cp = withMarks(*f, s.cfg.HostID, ms)
	}
	var fix *rs.Fix
	if r.FixPlan != nil {
		for i := range r.FixPlan.Fixes {
			for _, fp := range r.FixPlan.Fixes[i].Fingerprints {
				if fp == a.FP {
					fix = &r.FixPlan.Fixes[i]
				}
			}
		}
	}
	return map[string]any{"finding": cp, "fix": fix}, nil
}

func (s *server) diff(a broker.DiffArgs) (any, *broker.Error) {
	prev, e := s.report(a.Prev)
	if e != nil {
		return nil, e
	}
	curr, e := s.report(a.Curr)
	if e != nil {
		return nil, e
	}
	if prev.Host.HostID != curr.Host.HostID {
		return nil, broker.Errf(broker.CodeInvalid, "solo se comparan reportes del mismo equipo")
	}
	d := findings.Diff(prev, curr)
	prevFP := map[string]bool{}
	for _, f := range prev.Findings {
		prevFP[f.Fingerprint] = true
	}
	var newFP, persist []string
	currFP := map[string]bool{}
	for _, f := range curr.Findings {
		currFP[f.Fingerprint] = true
		if prevFP[f.Fingerprint] {
			persist = append(persist, f.Fingerprint)
		} else {
			newFP = append(newFP, f.Fingerprint)
		}
	}
	var resolved []map[string]any
	for _, f := range prev.Findings {
		if !currFP[f.Fingerprint] {
			resolved = append(resolved, map[string]any{"fp": f.Fingerprint, "title": f.Title, "sev": max(rs.SeverityRank(f.Severity), 0), "dom": f.Domain})
		}
	}
	return map[string]any{"diff": d, "new": newFP, "persistent": persist, "resolved": resolved}, nil
}

// ---- marcas ----

func (s *server) markSet(a broker.MarkArgs) (any, *broker.Error) {
	r, e := s.report(a.ID)
	if e != nil {
		return nil, e
	}
	if e := s.sameHost(r); e != nil {
		return nil, e
	}
	f, e := findFinding(r, a.FP)
	if e != nil {
		return nil, e
	}
	m := marks.Mark{HostID: s.cfg.HostID, Fingerprint: f.Fingerprint, SHA256: marks.FileSHA256(*f), RuleID: f.RuleID,
		Title: f.Title, Kind: a.Kind, Reason: a.Reason, By: s.cfg.User, At: s.cfg.Now().UTC().Format(time.RFC3339)}
	refuse := func(msg string) (any, *broker.Error) {
		s.audit(broker.AuditEvent{Event: broker.EvMark, Report: a.ID, Fingerprint: a.FP, Result: "refused", Error: msg})
		return nil, broker.Errf(broker.CodeInvalid, "%s", msg)
	}
	if marks.NeedsHash(*f) && m.SHA256 == "" {
		return refuse("no se puede marcar: el análisis no pudo calcular el hash de este archivo, y sin hash la marca no podría vencer si el archivo cambia")
	}
	if err := marks.Validate(m); err != nil {
		return refuse(err.Error())
	}
	saved, err := s.marks.Set(m)
	if err != nil {
		s.audit(broker.AuditEvent{Event: broker.EvMark, Report: a.ID, Fingerprint: a.FP, Result: "failed", Error: err.Error()})
		return nil, broker.Errf(broker.CodeInternal, "no se pudo guardar la marca: %v", err)
	}
	s.audit(broker.AuditEvent{Event: broker.EvMark, Report: a.ID, Fingerprint: a.FP, Path: index.FindingPath(*f),
		Detail: map[string]any{"kind": a.Kind, "reason": a.Reason}, Result: "ok"})
	return map[string]any{"mark": saved}, nil
}

func (s *server) markUnset(a broker.FindingArgs) (any, *broker.Error) {
	r, e := s.report(a.ID)
	if e != nil {
		return nil, e
	}
	if e := s.sameHost(r); e != nil {
		return nil, e
	}
	if _, e := findFinding(r, a.FP); e != nil {
		return nil, e
	}
	ok, err := s.marks.Unset(s.cfg.HostID, a.FP)
	if err != nil {
		s.audit(broker.AuditEvent{Event: broker.EvUnmark, Report: a.ID, Fingerprint: a.FP, Result: "failed", Error: err.Error()})
		return nil, broker.Errf(broker.CodeInternal, "no se pudo quitar la marca: %v", err)
	}
	s.audit(broker.AuditEvent{Event: broker.EvUnmark, Report: a.ID, Fingerprint: a.FP, Result: "ok"})
	return map[string]any{"removed": ok}, nil
}

// ---- comprobación en vivo ----

func (s *server) inspect(ctx context.Context, a broker.FindingArgs) (any, *broker.Error) {
	r, e := s.report(a.ID)
	if e != nil {
		return nil, e
	}
	if e := s.sameHost(r); e != nil {
		return nil, e
	}
	f, e := findFinding(r, a.FP)
	if e != nil {
		return nil, e
	}
	if s.cfg.Inspect == nil {
		return nil, broker.Errf(broker.CodeInternal, "comprobación en vivo no disponible")
	}
	ictx, cancel := context.WithTimeout(ctx, s.cfg.InspectTimeout)
	defer cancel()
	res, err := s.cfg.Inspect(ictx, r, *f)
	result := "ok"
	if err != nil {
		result = "failed"
	}
	s.audit(broker.AuditEvent{Event: broker.EvInspect, Report: a.ID, Fingerprint: a.FP, Path: index.FindingPath(*f), Result: result})
	if errors.Is(err, context.DeadlineExceeded) || ictx.Err() != nil {
		return nil, broker.Errf(broker.CodeTimeout, "la comprobación tardó más de %s", s.cfg.InspectTimeout)
	}
	if err != nil {
		return nil, broker.Errf(broker.CodeInternal, "%v", err)
	}
	return res, nil
}

// ---- acciones locales ----

var reFixID = regexp.MustCompile(`^FIX-[0-9A-F]{6}$`)

func (s *server) localCheck(a broker.LocalCheckArgs) (any, *broker.Error) {
	r, e := s.report(a.ID)
	if e != nil {
		return nil, e
	}
	if e := s.sameHost(r); e != nil {
		return nil, e
	}
	var allowed []string
	cmd := ""
	out := broker.LocalCheck{HostID: r.Host.HostID}
	switch {
	case a.FixID != "":
		if !reFixID.MatchString(a.FixID) {
			return nil, broker.Errf(broker.CodeInvalid, "identificador de solución inválido")
		}
		var fx *rs.Fix
		if r.FixPlan != nil {
			for i := range r.FixPlan.Fixes {
				if r.FixPlan.Fixes[i].ID == a.FixID {
					fx = &r.FixPlan.Fixes[i]
				}
			}
		}
		if fx == nil {
			return nil, broker.Errf(broker.CodeNotFound, "la solución no existe en este reporte")
		}
		out.FixID = fx.ID
		cmd = fx.FixCommand
		if fx.Target.Location != "" {
			allowed = append(allowed, fx.Target.Location)
		}
		allowed = append(allowed, fx.Target.Paths...)
		for _, fp := range fx.Fingerprints {
			if f, e := findFinding(r, fp); e == nil {
				allowed = append(allowed, findingPaths(*f)...)
				if cmd == "" {
					cmd = firstCommand(*f)
				}
			}
		}
	case a.FP != "":
		f, e := findFinding(r, a.FP)
		if e != nil {
			return nil, e
		}
		allowed = findingPaths(*f)
		cmd = firstCommand(*f)
	default:
		return nil, broker.Errf(broker.CodeInvalid, "falta el hallazgo o la solución")
	}
	out.Command = cmd
	if a.Path == "" && len(allowed) > 0 {
		a.Path = allowed[0]
	}
	if a.Path == "" {
		return out, nil // solo el comando (por ejemplo, "Resolver paso a paso")
	}
	ok := false
	for _, p := range allowed {
		if p == a.Path {
			ok = true
		}
	}
	if !ok {
		return nil, broker.Errf(broker.CodeInvalid, "la ruta no pertenece a ese hallazgo o solución")
	}
	if !absPath(a.Path) || hasControl(a.Path) {
		return nil, broker.Errf(broker.CodeInvalid, "la ruta no es absoluta o tiene caracteres de control")
	}
	out.Path = a.Path
	if st, err := os.Stat(a.Path); err == nil {
		out.Exists, out.IsDir = true, st.IsDir()
	} else {
		out.Nearest = nearest(a.Path)
	}
	return out, nil
}

// findingPaths son las rutas del reporte asociadas a un hallazgo (las únicas que se pueden abrir).
func findingPaths(f rs.Finding) []string {
	var out []string
	add := func(p string) {
		if p != "" {
			out = append(out, p)
		}
	}
	add(index.FindingPath(f))
	for _, k := range []string{"path", "exe_path", "location", "file", "project_dir"} {
		add(str(f.Evidence, k))
	}
	if c, ok := f.Evidence["component"].(map[string]any); ok {
		add(str(c, "location"))
		add(str(c, "project_dir"))
		if ow, ok := c["owner"].(map[string]any); ok {
			add(str(ow, "dir"))
		}
		if env, ok := c["env"].(map[string]any); ok {
			add(str(env, "root"))
		}
	}
	return out
}

func firstCommand(f rs.Finding) string {
	if f.Remediation == nil {
		return ""
	}
	for _, st := range f.Remediation.Steps {
		if st.Command != nil && *st.Command != "" {
			return *st.Command
		}
	}
	return ""
}

func absPath(p string) bool {
	return filepath.IsAbs(p) || strings.HasPrefix(p, "/") || (len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// nearest devuelve la carpeta existente más cercana a p.
func nearest(p string) string {
	d := filepath.Dir(p)
	for i := 0; i < 64; i++ {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			return d
		}
		nd := filepath.Dir(d)
		if nd == d {
			break
		}
		d = nd
	}
	return ""
}

// ---- registro ----

func validAudit(a broker.AuditEvent) *broker.Error {
	if !broker.ConsoleEvents[a.Event] {
		return broker.Errf(broker.CodeInvalid, "evento %q no permitido", a.Event)
	}
	for _, v := range []string{a.Report, a.Fingerprint, a.FixID, a.Path, a.Result, a.Error, a.Session} {
		if len(v) > 2048 || hasControl(v) {
			return broker.Errf(broker.CodeInvalid, "texto inválido en el registro")
		}
	}
	if a.At != "" || a.User != "" {
		return broker.Errf(broker.CodeInvalid, "at y user los pone el broker")
	}
	for k, v := range a.Detail {
		if a.Event == broker.EvAIQuery && !broker.AIDetailKeys[k] {
			return broker.Errf(broker.CodeInvalid, "detail de ai_query solo admite provider, model, remote y bytes_sent")
		}
		if sv, ok := v.(string); ok && (len(sv) > 2048 || hasControl(sv)) {
			return broker.Errf(broker.CodeInvalid, "texto inválido en el registro")
		}
	}
	switch a.Result {
	case "ok", "refused", "failed":
	default:
		return broker.Errf(broker.CodeInvalid, "result debe ser ok, refused o failed")
	}
	return nil
}

// LogPath es <data-dir>/console/actions.ndjson.
func LogPath(dataDir string) string { return filepath.Join(dataDir, "console", "actions.ndjson") }

func (s *server) audit(a broker.AuditEvent) {
	a.At = s.cfg.Now().UTC().Format(time.RFC3339)
	a.User = s.cfg.User
	p := LogPath(s.cfg.DataDir)
	if err := s.cfg.Writer.MkdirAll(filepath.Dir(p)); err != nil {
		fmt.Fprintln(os.Stderr, "server-analytic: no se pudo escribir el registro de la consola:", err)
		return
	}
	f, err := s.cfg.Writer.Append(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, "server-analytic: no se pudo escribir el registro de la consola:", err)
		return
	}
	defer func() { _ = f.Close() }()
	b, _ := json.Marshal(a)
	_, _ = f.Write(append(b, '\n'))
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}
