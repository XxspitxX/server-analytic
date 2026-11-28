package console

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func checkHeaders(t *testing.T, resp *http.Response, what string) {
	t.Helper()
	h := resp.Header
	if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("%s: faltan cabeceras de seguridad: %v", what, h)
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Errorf("%s: nunca se responde CORS (%s)", what, k)
		}
	}
}

func status(resp *http.Response) int {
	_ = resp.Body.Close()
	return resp.StatusCode
}

func body(resp *http.Response) string {
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return string(b)
}

// TestConsoleAuth (SC-007): sin sesión, con token reusado, con Host u Origin ajenos o sin CSRF,
// toda petición se rechaza sin devolver datos.
func TestConsoleAuth(t *testing.T) {
	x := newTC(t, nil)
	cases := []struct {
		name   string
		method string
		path   string
		hdr    map[string]string
		want   int
	}{
		{"sin cookie", "GET", "/api/reports", nil, 401},
		{"host ajeno", "GET", "/", map[string]string{"Host": "evil.example"}, 421},
		{"otro puerto", "GET", "/", map[string]string{"Host": "127.0.0.1:1"}, 421},
		{"origin ajeno", "POST", "/pair", map[string]string{"Origin": "http://evil.example"}, 403},
	}
	for _, c := range cases {
		resp := x.do(t, c.method, c.path, "", c.hdr)
		b := body(resp)
		if resp.StatusCode != c.want {
			t.Errorf("%s: estado %d, se esperaba %d", c.name, resp.StatusCode, c.want)
		}
		if strings.Contains(b, "srv-") || strings.Contains(b, "lodash") {
			t.Errorf("%s: devolvió datos: %q", c.name, b)
		}
		checkHeaders(t, resp, c.name)
	}

	// Código incorrecto, luego correcto: después el código y el token ya no valen.
	if r := x.do(t, "POST", "/pair", `{"code":"0000-0000"}`, nil); status(r) != 401 {
		t.Fatalf("código incorrecto: %d", r.StatusCode)
	}
	x.pair(t)
	if r := x.do(t, "POST", "/pair", `{"code":"`+x.c.sess.code+`"}`, nil); status(r) != 401 {
		t.Fatalf("el código vale una sola vez: %d", r.StatusCode)
	}
	saved := x.cookie
	x.cookie = nil
	if r := x.do(t, "GET", "/auth?t="+x.c.sess.token, "", nil); status(r) != 401 {
		t.Fatalf("el token ya no vale tras emparejar: %d", r.StatusCode)
	}
	x.cookie = &http.Cookie{Name: cookieName, Value: "otra"}
	if r := x.do(t, "GET", "/api/reports", "", nil); r.StatusCode != 401 || body(r) != "" {
		t.Fatal("cookie inválida: 401 sin cuerpo")
	}
	x.cookie = saved
	if !saved.HttpOnly || saved.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie sin HttpOnly/SameSite=Strict: %+v", saved)
	}
	// POST sin CSRF o con CSRF incorrecto.
	csrf := x.csrf
	x.csrf = ""
	if r := x.do(t, "POST", "/api/heartbeat", "{}", nil); status(r) != 403 {
		t.Fatalf("POST sin CSRF: %d", r.StatusCode)
	}
	x.csrf = "otro"
	if r := x.do(t, "POST", "/api/heartbeat", "{}", nil); status(r) != 403 {
		t.Fatalf("POST con CSRF incorrecto: %d", r.StatusCode)
	}
	x.csrf = csrf
	if r := x.do(t, "POST", "/api/heartbeat", "{}", nil); status(r) != 200 {
		t.Fatalf("POST válido: %d", r.StatusCode)
	}
	resp := x.do(t, "GET", "/api/reports", "", map[string]string{"Origin": x.base})
	defer func() { _ = resp.Body.Close() }()
	checkHeaders(t, resp, "respuesta válida")
	if resp.StatusCode != 200 {
		t.Fatalf("petición válida con Origin propio: %d", resp.StatusCode)
	}
}

func TestBootstrapTokenOnce(t *testing.T) {
	x := newTC(t, nil)
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", x.base+"/auth?t="+x.c.sess.token, nil)
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || len(resp.Cookies()) == 0 {
		t.Fatalf("token válido: %v", resp.Status)
	}
	resp2, _ := cl.Do(req)
	if resp2.StatusCode != 401 || !strings.Contains(body(resp2), "Enlace vencido") {
		t.Fatalf("token reusado: %d", resp2.StatusCode)
	}
}

func TestPairLockout(t *testing.T) {
	x := newTC(t, nil)
	for i := 0; i < maxPairFails; i++ {
		_ = x.text(t, "POST", "/pair", `{"code":"9999-9999"}`)
	}
	select {
	case reason := <-x.c.stopCh:
		if !strings.Contains(reason, "intentos") {
			t.Fatalf("motivo: %q", reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cinco códigos incorrectos deben cerrar la consola")
	}
}

func TestIndexServesPairPageWithoutSession(t *testing.T) {
	x := newTC(t, nil)
	if b := x.text(t, "GET", "/", ""); !strings.Contains(b, "código de emparejamiento") {
		t.Fatal("sin sesión, / debe mostrar la página de emparejamiento")
	}
	x.pair(t)
	if b := x.text(t, "GET", "/", ""); !strings.Contains(b, "/static/main.js") {
		t.Fatal("con sesión, / debe mostrar la consola")
	}
}
