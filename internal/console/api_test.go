package console

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"server-analytic/internal/broker"
	rs "server-analytic/pkg/reportschema"
)

func TestReportAPI(t *testing.T) {
	x := newTC(t, nil)
	x.pair(t)
	var l broker.ReportsList
	if st := x.get(t, "/api/reports", &l); st != 200 || len(l.Reports) != 2 {
		t.Fatalf("reports: %d %+v", st, l)
	}
	var rep struct {
		Report broker.ReportInfo
		Fixes  []broker.FixRow
	}
	if st := x.get(t, "/api/report?id=srv-a", &rep); st != 200 || !rep.Report.SameHost || len(rep.Fixes) != 1 {
		t.Fatalf("report: %d %+v", st, rep)
	}
	resp := x.do(t, "GET", "/api/report/index?id=srv-a", "", nil)
	defer func() { _ = resp.Body.Close() }()
	var rows []broker.IndexRow
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil || len(rows) != 2 {
		t.Fatalf("índice (gzip transparente): %v %d", err, len(rows))
	}
	var fg struct {
		Finding rs.Finding
		Fix     *rs.Fix
	}
	if st := x.get(t, "/api/finding?id=srv-a&fp="+tFPDep, &fg); st != 200 || fg.Fix == nil || fg.Fix.ID != "FIX-ABC123" {
		t.Fatalf("finding: %d %+v", st, fg)
	}
	var e map[string]string
	if st := x.get(t, "/api/finding?id=nope&fp="+tFPDep, &e); st != 404 || e["code"] != "not_found" || e["message"] == "" {
		t.Fatalf("id desconocido: %d %v", st, e)
	}
}

func TestMarkAndInspectAPI(t *testing.T) {
	x := newTC(t, nil)
	x.pair(t)
	var e map[string]string
	if st := x.post(t, "/api/mark", `{"id":"srv-b","fp":"`+tFPDep+`","kind":"accepted","reason":"motivo válido"}`, &e); st != 409 || e["command"] == "" {
		t.Fatalf("marca en otro equipo: 409 con el comando para copiar (%d %v)", st, e)
	}
	if st := x.post(t, "/api/mark", `{"id":"srv-a","fp":"`+tFPMal+`","kind":"false_positive","reason":"x"}`, nil); st != 422 {
		t.Fatalf("motivo corto: %d", st)
	}
	if st := x.post(t, "/api/mark", `{"id":"srv-a","fp":"`+tFPMal+`","kind":"false_positive","reason":"binario propio","sha256":"x"}`, nil); st != 400 {
		t.Fatalf("campos desconocidos: %d", st)
	}
	if st := x.post(t, "/api/mark", `{"id":"srv-a","fp":"`+tFPMal+`","kind":"false_positive","reason":"binario propio"}`, nil); st != 200 {
		t.Fatalf("marca: %d", st)
	}
	var live map[string]any
	if st := x.post(t, "/api/inspect", `{"id":"srv-a","fp":"`+tFPMal+`"}`, &live); st != 200 || live["fingerprint"] != tFPMal {
		t.Fatalf("inspect: %d %v", st, live)
	}
	if st := x.post(t, "/api/unmark", `{"id":"srv-a","fp":"`+tFPMal+`"}`, nil); st != 200 {
		t.Fatalf("unmark: %d", st)
	}
	log := readLog(t, x.data)
	for _, ev := range []string{`"event":"mark"`, `"event":"inspect"`, `"event":"unmark"`} {
		if !strings.Contains(log, ev) {
			t.Errorf("falta %s en el registro", ev)
		}
	}
}

// TestActions (US3): la ruta y el comando salen del reporte vía el broker, nunca del cuerpo.
func TestActions(t *testing.T) {
	x := newTC(t, nil)
	x.pair(t)
	if st := x.post(t, "/api/open-terminal", `{"id":"srv-a","fp":"`+tFPDep+`","command":"rm -rf /"}`, nil); st != 400 {
		t.Fatalf("un campo command en el cuerpo se rechaza: %d", st)
	}
	if st := x.post(t, "/api/open-folder", `{"id":"srv-a","fp":"`+tFPDep+`","path":"/etc"}`, nil); st != 422 {
		t.Fatalf("ruta ajena al hallazgo: %d", st)
	}
	var e map[string]string
	if st := x.post(t, "/api/open-folder", `{"id":"srv-b","fp":"`+tFPDep+`"}`, &e); st != 409 || !strings.Contains(e["command"], "npm install") {
		t.Fatalf("otro equipo: %d %v", st, e)
	}
	var res actionResult
	if st := x.post(t, "/api/open-terminal", `{"id":"srv-a","fp":"`+tFPDep+`"}`, &res); st != 200 || !res.Opened {
		t.Fatalf("open-terminal: %d %+v", st, res)
	}
	if st := x.post(t, "/api/open-folder", `{"id":"srv-a","fp":"`+tFPDep+`"}`, &res); st != 200 || !res.Opened {
		t.Fatalf("open-folder: %d %+v", st, res)
	}
	if st := x.post(t, "/api/start-steps", `{"id":"srv-a","fix_id":"FIX-ABC123"}`, &res); st != 200 || !res.Opened {
		t.Fatalf("start-steps: %d %+v", st, res)
	}
	calls := x.l.Calls()
	want := []string{"here|" + x.proj + "|cd '" + x.proj + "' && npm install lodash@4.17.21", "folder|" + x.proj, "steps|FIX-ABC123"}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("llamadas al escritorio:\n%s\nesperadas:\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
	x.l.err = os.ErrNotExist
	if st := x.post(t, "/api/open-folder", `{"id":"srv-a","fp":"`+tFPDep+`"}`, &res); st != 200 || res.Opened || !strings.Contains(res.Message, x.proj) {
		t.Fatalf("error del lanzador: mensaje con la ruta para copiar: %+v", res)
	}
	log := readLog(t, x.data)
	for _, ev := range []string{`"event":"open_terminal"`, `"event":"open_folder"`, `"event":"start_steps"`, `"result":"failed"`, `"result":"refused"`} {
		if !strings.Contains(log, ev) {
			t.Errorf("falta %s en el registro", ev)
		}
	}
}

// TestNoUnsafeDOM: los JS embebidos nunca interpretan HTML, y no hay scripts ni estilos en línea
// ni recursos externos (salvaguarda 10; CSP sin unsafe-inline).
func TestNoUnsafeDOM(t *testing.T) {
	ents, _ := staticFS.ReadDir("static")
	for _, e := range ents {
		b, _ := staticFS.ReadFile("static/" + e.Name())
		s := string(b)
		if strings.HasSuffix(e.Name(), ".js") {
			for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", `setTimeout("`} {
				if strings.Contains(s, bad) {
					t.Errorf("%s usa %s", e.Name(), bad)
				}
			}
		}
		if strings.HasSuffix(e.Name(), ".html") {
			if strings.Contains(s, "style=") || strings.Contains(s, "<style") {
				t.Errorf("%s tiene estilos en línea", e.Name())
			}
			for _, part := range strings.Split(s, "<script")[1:] {
				if !strings.HasPrefix(strings.TrimSpace(part), "src=") || !strings.Contains(part, "></script>") {
					t.Errorf("%s tiene un script en línea", e.Name())
				}
			}
		}
		if strings.Contains(s, "http://") || strings.Contains(s, "https://") {
			for _, l := range strings.Split(s, "\n") {
				if (strings.Contains(l, "http://") || strings.Contains(l, "https://")) && !strings.Contains(l, "www.w3.org/2000/svg") {
					t.Errorf("%s referencia un recurso externo: %s", e.Name(), strings.TrimSpace(l))
				}
			}
		}
	}
}

// TestCSVInjection ejecuta csv.js con node (si está instalado).
func TestCSVInjection(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node no está instalado")
	}
	src, _ := staticFS.ReadFile("static/csv.js")
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "csv.js"), src, 0o600)
	script := `const c=require(process.argv[2]);
const out=c.build(["a","b"],[["=1+1","+x"],["-y","@z"],["\tt","ok"],['di "jo"',"a,b"],["x\ny","fin"]]);
process.stdout.write(out);`
	_ = os.WriteFile(filepath.Join(dir, "t.js"), []byte(script), 0o600)
	out, err := exec.Command(node, filepath.Join(dir, "t.js"), filepath.Join(dir, "csv.js")).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v %s", err, out)
	}
	want := "a,b\r\n'=1+1,'+x\r\n'-y,'@z\r\n'\tt,ok\r\n\"di \"\"jo\"\"\",\"a,b\"\r\n\"x\ny\",fin\r\n"
	if string(out) != want {
		t.Fatalf("CSV:\n%q\nesperado:\n%q", out, want)
	}
}

func TestIdleAndHeartbeat(t *testing.T) {
	now := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	c := &Console{sess: newSession(1, func() time.Time { return now }), idle: 5 * time.Minute}
	if r := c.idleReason(); r != "" {
		t.Fatalf("recién iniciada: %q", r)
	}
	// Con la página abierta, los latidos solos no cuentan como actividad.
	c.sess.spent = true
	for i := 0; i < 5; i++ {
		now = now.Add(time.Minute)
		c.sess.touch(true)
	}
	if r := c.idleReason(); r != "inactividad" {
		t.Fatalf("5 min solo con latidos: %q", r)
	}
	if !background("/api/ai/status") || background("/api/reports") {
		t.Fatal("el sondeo del estado de la IA no cuenta como actividad")
	}
	c.sess.touch(false)
	now = now.Add(3 * time.Minute)
	if r := c.idleReason(); r != "la página se cerró" {
		t.Fatalf("3 min sin latidos: %q", r)
	}
}

func TestLoopbackListen(t *testing.T) {
	l, err := loopbackListen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if !strings.HasPrefix(l.Addr().String(), "127.0.0.1:") && !strings.HasPrefix(l.Addr().String(), "[::1]:") {
		t.Fatalf("escucha fuera de loopback: %s", l.Addr())
	}
	port := l.Addr().String()[strings.LastIndex(l.Addr().String(), ":")+1:]
	var p int
	_ = json.Unmarshal([]byte(port), &p)
	if _, err := loopbackListen(p); err == nil {
		t.Fatal("un puerto fijo ocupado debe fallar")
	}
}

func TestFleetLoad(t *testing.T) {
	x := newTC(t, nil)
	x.pair(t)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	add := func(name string, b []byte) {
		w, _ := mw.CreateFormFile("reports", name)
		_, _ = w.Write(b)
	}
	min, err := os.ReadFile("../../testdata/golden/report-minimal.json")
	if err != nil {
		t.Fatal(err)
	}
	add("srv1/report.json", min)
	add("roto/report.json", []byte("{no"))
	_ = mw.Close()
	req, _ := http.NewRequest("POST", x.base+"/api/fleet/load", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-SA-CSRF", x.csrf)
	req.AddCookie(x.cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("fleet: %v", resp.Status)
	}
	var out struct {
		View struct {
			Inputs struct {
				Processed int
				Rejected  []struct{ File, Reason string }
			}
			Hosts []map[string]any
		}
		Rows []map[string]any
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out.View.Inputs.Processed != 1 || len(out.View.Inputs.Rejected) != 1 || len(out.View.Hosts) != 1 {
		t.Fatalf("vista de flota: %+v", out.View)
	}
	for _, r := range out.Rows {
		if r["same_host"] == true {
			t.Fatal("un reporte de flota de otro equipo no es same_host")
		}
	}
}
