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
	"strings"
	"testing"
	"time"

	"server-analytic/internal/broker"
	"server-analytic/internal/broker/index"
	"server-analytic/internal/outfs"
	rs "server-analytic/pkg/reportschema"
)

var (
	thisHost  = strings.Repeat("a", 64)
	otherHost = strings.Repeat("b", 64)
	fpMal     = strings.Repeat("1", 64)
	fpDep     = strings.Repeat("2", 64)
	fpPort    = strings.Repeat("3", 64)
	fpTest    = strings.Repeat("4", 64)
	sha       = strings.Repeat("c", 64)
)

func ptr(s string) *string { return &s }

// fixtureReport arma un reporte con un hallazgo por tipo de ubicación.
func fixtureReport(host string, dir string) *rs.Report {
	cmd := "cd '" + dir + "' && npm install lodash@4.17.21"
	return &rs.Report{SchemaVersion: rs.SchemaVersion, Host: rs.Host{HostID: host, Hostname: "srv-" + host[:2], OSName: "Debian", OSVersion: "12"},
		StartedAt: "2026-11-24T10:00:00Z", Tool: rs.Tool{Version: "test"},
		Summary: rs.Summary{BySeverity: rs.SeverityCounts{High: 2, Medium: 1, Info: 1}},
		Findings: []rs.Finding{
			{Fingerprint: fpMal, RuleID: "SA-MAL-HEUR-001", Domain: rs.DomainMalware, Title: "Malware en /tmp/x", Severity: rs.SeverityHigh,
				Evidence:     map[string]any{"path": "/tmp/x", "sha256": sha},
				MalwareIntel: &rs.MalwareIntel{Confidence: "heuristic", Verdict: "remove"}},
			{Fingerprint: fpDep, RuleID: "SA-APP-VULN-001", Domain: rs.DomainAppDependencies, Title: "lodash vulnerable", Severity: rs.SeverityHigh,
				KnownExploited: true,
				Evidence:       map[string]any{"component": map[string]any{"name": "lodash", "location": dir + "/package-lock.json", "project_dir": dir}},
				Remediation:    &rs.Remediation{Steps: []rs.RemediationStep{{Order: 1, Description: "Actualizar", Command: ptr(cmd)}}}},
			{Fingerprint: fpPort, RuleID: "SA-NET-PORT-001", Domain: rs.DomainNetworkPorts, Title: "Puerto 22", Severity: rs.SeverityMedium,
				Evidence: map[string]any{"exe_path": "/usr/sbin/sshd", "process_name": "sshd", "port": 22.0}},
			{Fingerprint: fpTest, RuleID: "SA-APP-VULN-001", Domain: rs.DomainAppDependencies, Title: "fixture", Severity: rs.SeverityInfo,
				Evidence: map[string]any{"test_fixture": true, "component": map[string]any{"name": "x", "location": "/srv/testdata/go.mod"}}},
		},
		FixPlan: &rs.FixPlan{Fixes: []rs.Fix{{ID: "FIX-ABC123", Title: "Actualizar lodash", Severity: rs.SeverityHigh, Applyable: false,
			Fingerprints: []string{fpDep}, Counts: rs.FixCounts{High: 1, Total: 1}, FixCommand: cmd,
			Target: rs.FixTarget{Kind: "dependency", Name: "lodash", Location: dir}}}},
	}
}

type env struct {
	out, data string
	c         *broker.Client
	cancel    func()
	done      chan error
}

func writeReport(t *testing.T, out, id string, r *rs.Report, mod time.Time) {
	t.Helper()
	d := filepath.Join(out, id)
	_ = os.MkdirAll(d, 0o700)
	b, _ := json.Marshal(r)
	p := filepath.Join(d, "report.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(p, mod, mod)
}

func start(t *testing.T, inspect Inspector) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{out: filepath.Join(root, "out"), data: filepath.Join(root, "data"), done: make(chan error, 1)}
	proj := filepath.Join(root, "proj")
	_ = os.MkdirAll(proj, 0o700)
	now := time.Now()
	writeReport(t, e.out, "srv-old", fixtureReport(thisHost, proj), now.Add(-2*time.Hour))
	writeReport(t, e.out, "srv-new", fixtureReport(thisHost, proj), now.Add(-time.Hour))
	writeReport(t, e.out, "other", fixtureReport(otherHost, proj), now)
	w, err := outfs.New(e.data)
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = func() { cancel(); _ = inW.Close() }
	go func() {
		e.done <- Serve(ctx, inR, outW, Config{OutDir: e.out, DataDir: e.data, HostID: thisHost, Hostname: "srv", User: "ana",
			Writer: w, Inspect: inspect, InspectTimeout: 200 * time.Millisecond})
		_ = outW.Close()
	}()
	e.c = broker.NewClient(inW, outR)
	t.Cleanup(e.cancel)
	if err := e.c.Call(context.Background(), broker.OpHello, broker.HelloArgs{Protocol: broker.Protocol}, nil); err != nil {
		t.Fatal(err)
	}
	var l broker.ReportsList
	if err := e.c.Call(context.Background(), broker.OpReportsList, struct{}{}, &l); err != nil {
		t.Fatal(err)
	}
	return e
}

func code(err error) string {
	var be *broker.Error
	if errors.As(err, &be) {
		return be.Code
	}
	return fmt.Sprint(err)
}

func (e *env) call(op string, args, out any) error {
	return e.c.Call(context.Background(), op, args, out)
}

func TestHelloAndValidation(t *testing.T) {
	e := start(t, nil)
	if err := e.call(broker.OpHello, broker.HelloArgs{Protocol: 2}, nil); code(err) != broker.CodeBadRequest {
		t.Fatalf("protocolo 2: %v", err)
	}
	if err := e.call("exec.run", map[string]any{"cmd": "id"}, nil); code(err) != broker.CodeBadRequest {
		t.Fatalf("operación desconocida: %v", err)
	}
	if err := e.call(broker.OpReportIndex, map[string]any{"id": "srv-new", "extra": 1}, nil); code(err) != broker.CodeBadRequest {
		t.Fatalf("argumentos de más: %v", err)
	}
	if err := e.call(broker.OpReportIndex, broker.IDArgs{ID: "../etc"}, nil); code(err) != broker.CodeNotFound {
		t.Fatalf("id fuera de la lista: %v", err)
	}
	if err := e.call(broker.OpFindingGet, broker.FindingArgs{ID: "srv-new", FP: strings.Repeat("9", 64)}, nil); code(err) != broker.CodeNotFound {
		t.Fatalf("huella inexistente: %v", err)
	}
	for _, a := range []broker.AuditEvent{
		{Event: "mark", Result: "ok"},
		{Event: broker.EvOpenFolder, Path: strings.Repeat("x", 3000), Result: "ok"},
		{Event: broker.EvOpenFolder, Path: "/a\nb", Result: "ok"},
		{Event: broker.EvAIQuery, Detail: map[string]any{"question": "secreto"}, Result: "ok"},
		{Event: broker.EvOpenFolder, Result: "maybe"},
	} {
		if err := e.call(broker.OpAudit, a, nil); code(err) != broker.CodeInvalid {
			t.Errorf("audit %+v: %v", a, err)
		}
	}
	if err := e.call(broker.OpAudit, broker.AuditEvent{Event: broker.EvAIQuery, Detail: map[string]any{"provider": "local", "bytes_sent": 10}, Result: "ok"}, nil); err != nil {
		t.Fatalf("audit válido: %v", err)
	}
}

func TestBadLinesAndEOF(t *testing.T) {
	root := t.TempDir()
	w, _ := outfs.New(root)
	in := strings.NewReader("no es json\n" + `{"id":2,"op":"reports.list"}` + "\n" + strings.Repeat("x", broker.MaxLine+10) + "\n")
	var out bytes.Buffer
	if err := Serve(context.Background(), in, &out, Config{OutDir: root, DataDir: root, Writer: w}); err != nil {
		t.Fatalf("EOF debe terminar sin error: %v", err)
	}
	sc := bufio.NewScanner(&out)
	var codes []string
	for sc.Scan() {
		var r broker.Response
		_ = json.Unmarshal(sc.Bytes(), &r)
		if r.OK || r.Error == nil {
			t.Fatalf("respuesta inesperada: %s", sc.Text())
		}
		codes = append(codes, r.Error.Code)
	}
	if strings.Join(codes, ",") != "bad_request,bad_request,bad_request" {
		t.Fatalf("códigos: %v (sin hello, toda operación es bad_request)", codes)
	}
}

func decodeIndex(t *testing.T, ri broker.ReportIndex) map[string]broker.IndexRow {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(ri.IndexGzB64)
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var rows []broker.IndexRow
	if err := json.NewDecoder(zr).Decode(&rows); err != nil {
		t.Fatal(err)
	}
	out := map[string]broker.IndexRow{}
	for _, r := range rows {
		out[r.FP] = r
	}
	return out
}

func TestReportsListAndIndex(t *testing.T) {
	e := start(t, nil)
	var l broker.ReportsList
	_ = e.call(broker.OpReportsList, struct{}{}, &l)
	if len(l.Reports) != 3 || l.Reports[0].ID != "other" || l.Reports[2].ID != "srv-old" {
		t.Fatalf("orden de más nuevo a más viejo: %+v", l.Reports)
	}
	if l.Reports[0].SameHost || !l.Reports[1].SameHost || l.Reports[1].Totals.High != 2 {
		t.Fatalf("same_host/totales: %+v", l.Reports)
	}
	var ri broker.ReportIndex
	if err := e.call(broker.OpReportIndex, broker.IDArgs{ID: "srv-new"}, &ri); err != nil {
		t.Fatal(err)
	}
	rows := decodeIndex(t, ri)
	if r := rows[fpMal]; r.Sev != 3 || r.Path != "/tmp/x" || r.MConf != "heuristic" || r.MVerd != "remove" || r.State != "open" {
		t.Errorf("malware: %+v", r)
	}
	if r := rows[fpDep]; r.Pkg != "lodash" || r.Fix != "FIX-ABC123" || r.Mode != "guide" || !r.KEV || !strings.HasSuffix(r.Path, "package-lock.json") {
		t.Errorf("dependencia: %+v", r)
	}
	if r := rows[fpPort]; r.Proc != "sshd" || r.Path != "/usr/sbin/sshd" || r.Sev != 2 {
		t.Errorf("puerto: %+v", r)
	}
	if r := rows[fpTest]; !r.Test || r.Sev != 0 {
		t.Errorf("archivo de prueba: %+v", r)
	}
	if len(ri.Fixes) != 1 || ri.Fixes[0].State != "pending" || ri.Fixes[0].Mode != "guide" {
		t.Errorf("fixes: %+v", ri.Fixes)
	}
}

// Un reporte de un esquema anterior (sin plan, sin campos nuevos) se abre igual (edge case).
func TestOldSchemaReport(t *testing.T) {
	r := &rs.Report{SchemaVersion: "1.0.0", Host: rs.Host{HostID: thisHost}, Findings: []rs.Finding{
		{Fingerprint: fpPort, RuleID: "SA-NET-PORT-001", Domain: rs.DomainNetworkPorts, Title: "Puerto", Severity: rs.SeverityLow, Evidence: map[string]any{}}}}
	rows := index.Build(r)
	if len(rows) != 1 || rows[0].Fix != "" || rows[0].Sev != 1 || rows[0].State != "open" {
		t.Fatalf("índice de un reporte viejo: %+v", rows)
	}
}

func TestBigIndex(t *testing.T) {
	r := &rs.Report{Host: rs.Host{HostID: thisHost}}
	for i := 0; i < 50000; i++ {
		r.Findings = append(r.Findings, rs.Finding{Fingerprint: fmt.Sprintf("%064x", i), RuleID: "SA-APP-VULN-001", Domain: rs.DomainAppDependencies,
			Title: fmt.Sprintf("paquete-%d vulnerable (CVE-2026-%05d)", i%700, i), Severity: []string{"info", "low", "medium", "high", "critical"}[i%5],
			Evidence: map[string]any{"component": map[string]any{"name": fmt.Sprintf("paquete-%d", i%700), "location": fmt.Sprintf("/srv/app%d/requirements.txt", i%90)}}})
	}
	t0 := time.Now()
	rows := index.Build(r)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_ = json.NewEncoder(zw).Encode(rows)
	_ = zw.Close()
	if d := time.Since(t0); d > 2*time.Second {
		t.Errorf("índice de 50 000 hallazgos en %s (máximo 2 s)", d)
	}
	if buf.Len() > 4<<20 {
		t.Errorf("índice comprimido de %d bytes (máximo 4 MB)", buf.Len())
	}
	if dir := os.Getenv("SA_BIG_REPORT_DIR"); dir != "" {
		r.SchemaVersion = rs.SchemaVersion
		writeReport(t, dir, "big-50000", r, time.Now())
	}
}

func TestMarksAndForeignHost(t *testing.T) {
	inspected := 0
	e := start(t, func(ctx context.Context, r *rs.Report, f rs.Finding) (any, error) {
		inspected++
		return map[string]string{"fingerprint": f.Fingerprint}, nil
	})
	if err := e.call(broker.OpMarkSet, broker.MarkArgs{ID: "other", FP: fpMal, Kind: rs.MarkFalsePositive, Reason: "motivo válido"}, nil); code(err) != broker.CodeForeignHost {
		t.Fatalf("marca en otro equipo: %v", err)
	}
	if err := e.call(broker.OpInspect, broker.FindingArgs{ID: "other", FP: fpMal}, nil); code(err) != broker.CodeForeignHost || inspected != 0 {
		t.Fatalf("inspect en otro equipo: %v", err)
	}
	if err := e.call(broker.OpMarkSet, map[string]any{"id": "srv-new", "fp": fpMal, "kind": "false_positive", "reason": "motivo", "sha256": strings.Repeat("f", 64)}, nil); code(err) != broker.CodeBadRequest {
		t.Fatalf("el sha256 nunca lo manda la consola: %v", err)
	}
	if err := e.call(broker.OpMarkSet, broker.MarkArgs{ID: "srv-new", FP: fpMal, Kind: rs.MarkFalsePositive, Reason: "no"}, nil); code(err) != broker.CodeInvalid {
		t.Fatalf("motivo corto: %v", err)
	}
	var res struct {
		Mark struct{ SHA256, By string }
	}
	if err := e.call(broker.OpMarkSet, broker.MarkArgs{ID: "srv-new", FP: fpMal, Kind: rs.MarkFalsePositive, Reason: "binario propio del equipo"}, &res); err != nil {
		t.Fatal(err)
	}
	if res.Mark.SHA256 != sha || res.Mark.By != "ana" {
		t.Fatalf("la marca toma el sha256 del reporte y el usuario del broker: %+v", res.Mark)
	}
	var ri broker.ReportIndex
	_ = e.call(broker.OpReportIndex, broker.IDArgs{ID: "srv-new"}, &ri)
	if decodeIndex(t, ri)[fpMal].State != rs.MarkFalsePositive {
		t.Fatal("el índice debe mostrar la marca")
	}
	var fg struct{ Finding rs.Finding }
	_ = e.call(broker.OpFindingGet, broker.FindingArgs{ID: "srv-new", FP: fpMal}, &fg)
	if _, ok := fg.Finding.Evidence["operator_mark"]; !ok || fg.Finding.Severity != rs.SeverityInfo {
		t.Fatalf("el detalle debe mostrar la marca: %+v", fg.Finding.Evidence)
	}
	if err := e.call(broker.OpInspect, broker.FindingArgs{ID: "srv-new", FP: fpMal}, nil); err != nil || inspected != 1 {
		t.Fatalf("inspect: %v", err)
	}
	if err := e.call(broker.OpMarkUnset, broker.FindingArgs{ID: "srv-new", FP: fpMal}, nil); err != nil {
		t.Fatal(err)
	}
	_ = e.call(broker.OpReportIndex, broker.IDArgs{ID: "srv-new"}, &ri)
	if decodeIndex(t, ri)[fpMal].State != broker.StateOpen {
		t.Fatal("deshacer debe volver a open")
	}
	b, err := os.ReadFile(LogPath(e.data))
	if err != nil {
		t.Fatal(err)
	}
	log := string(b)
	for _, ev := range []string{`"event":"mark"`, `"event":"inspect"`, `"event":"unmark"`} {
		if !strings.Contains(log, ev) {
			t.Errorf("falta %s en el registro:\n%s", ev, log)
		}
	}
	if st, _ := os.Stat(LogPath(e.data)); st.Mode().Perm()&0o077 != 0 {
		t.Errorf("permisos del registro: %v", st.Mode())
	}
}

func TestInspectTimeout(t *testing.T) {
	e := start(t, func(ctx context.Context, r *rs.Report, f rs.Finding) (any, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err := e.call(broker.OpInspect, broker.FindingArgs{ID: "srv-new", FP: fpMal}, nil); code(err) != broker.CodeTimeout {
		t.Fatalf("timeout: %v", err)
	}
}

func TestLocalCheck(t *testing.T) {
	e := start(t, nil)
	var lc broker.LocalCheck
	if err := e.call(broker.OpLocalCheck, broker.LocalCheckArgs{ID: "srv-new", FP: fpDep, Path: "/etc/shadow"}, nil); code(err) != broker.CodeInvalid {
		t.Fatalf("ruta ajena al hallazgo: %v", err)
	}
	if err := e.call(broker.OpLocalCheck, broker.LocalCheckArgs{ID: "other", FP: fpDep}, nil); code(err) != broker.CodeForeignHost {
		t.Fatalf("otro equipo: %v", err)
	}
	if err := e.call(broker.OpLocalCheck, broker.LocalCheckArgs{ID: "srv-new", FixID: "FIX-abc123"}, nil); code(err) != broker.CodeInvalid {
		t.Fatalf("fix_id inválido: %v", err)
	}
	if err := e.call(broker.OpLocalCheck, broker.LocalCheckArgs{ID: "srv-new", FixID: "FIX-FFFFFF"}, nil); code(err) != broker.CodeNotFound {
		t.Fatalf("fix inexistente: %v", err)
	}
	if err := e.call(broker.OpLocalCheck, broker.LocalCheckArgs{ID: "srv-new", FP: fpDep}, &lc); err != nil {
		t.Fatal(err)
	}
	if lc.Exists || !strings.HasSuffix(lc.Path, "package-lock.json") || lc.Nearest == "" || !strings.HasPrefix(lc.Command, "cd '") || lc.HostID != thisHost {
		t.Fatalf("local.check de dependencia: %+v", lc)
	}
	if err := e.call(broker.OpLocalCheck, broker.LocalCheckArgs{ID: "srv-new", FixID: "FIX-ABC123"}, &lc); err != nil {
		t.Fatal(err)
	}
	if lc.FixID != "FIX-ABC123" || !lc.Exists || !lc.IsDir {
		t.Fatalf("local.check de solución: %+v", lc)
	}
}

// Revisión de código: deshacer una marca que el análisis ya escribió en el reporte se ve
// enseguida, y un hallazgo de malware sin hash no se puede marcar.
func TestUnmarkOverReportMark(t *testing.T) {
	e := start(t, nil)
	if err := e.call(broker.OpMarkSet, broker.MarkArgs{ID: "srv-new", FP: fpMal, Kind: rs.MarkFalsePositive, Reason: "binario propio del equipo"}, nil); err != nil {
		t.Fatal(err)
	}
	// Simula el análisis siguiente: el reporte ya trae la marca, la severidad Info y el sufijo.
	r := fixtureReport(thisHost, t.TempDir())
	r.Findings[0].Severity = rs.SeverityInfo
	r.Findings[0].Title += " (marcado por el operador: falso positivo)"
	r.Findings[0].Evidence["operator_mark"] = map[string]any{"kind": "false_positive", "reason": "x", "by": "ana", "at": "t"}
	r.Findings[0].Evidence["original_severity"] = rs.SeverityHigh
	writeReport(t, e.out, "srv-marked", r, time.Now().Add(time.Hour))
	_ = e.call(broker.OpReportsList, struct{}{}, nil)
	if err := e.call(broker.OpMarkUnset, broker.FindingArgs{ID: "srv-marked", FP: fpMal}, nil); err != nil {
		t.Fatal(err)
	}
	var ri broker.ReportIndex
	_ = e.call(broker.OpReportIndex, broker.IDArgs{ID: "srv-marked"}, &ri)
	if row := decodeIndex(t, ri)[fpMal]; row.State != broker.StateOpen || row.Sev != 3 || strings.Contains(row.Title, "marcado") {
		t.Fatalf("deshecha la marca, el índice vuelve al estado original: %+v", row)
	}
	var fg struct{ Finding rs.Finding }
	_ = e.call(broker.OpFindingGet, broker.FindingArgs{ID: "srv-marked", FP: fpMal}, &fg)
	if fg.Finding.Severity != rs.SeverityHigh || fg.Finding.Evidence["operator_mark"] != nil {
		t.Fatalf("el detalle vuelve al estado original: %+v", fg.Finding)
	}

	// Malware sin sha256: no se puede marcar, y el rechazo queda en el registro.
	r2 := fixtureReport(thisHost, t.TempDir())
	delete(r2.Findings[0].Evidence, "sha256")
	writeReport(t, e.out, "srv-nohash", r2, time.Now().Add(2*time.Hour))
	_ = e.call(broker.OpReportsList, struct{}{}, nil)
	if err := e.call(broker.OpMarkSet, broker.MarkArgs{ID: "srv-nohash", FP: fpMal, Kind: rs.MarkFalsePositive, Reason: "motivo válido"}, nil); code(err) != broker.CodeInvalid {
		t.Fatalf("malware sin hash: %v", err)
	}
	b, _ := os.ReadFile(LogPath(e.data))
	if !strings.Contains(string(b), `"result":"refused"`) {
		t.Fatal("el rechazo de la marca debe quedar en el registro")
	}
}
