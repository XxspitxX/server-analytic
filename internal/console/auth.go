package console

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Seguridad de la consola (constitución I, "Consola de análisis local", salvaguardas 2 y 3;
// research R3 y R17):
//   - Sin token en el navegador: la página pide un código de emparejamiento que solo aparece
//     en la terminal de quien inició la consola. También vale la URL /auth?t=<token>, que solo
//     se imprime en esa terminal. Ambos sirven una sola vez.
//   - Después, cookie de sesión HttpOnly + SameSite=Strict, control de Host y Origin
//     (rebinding de DNS), CSRF en cada POST y cabeceras de seguridad en toda respuesta.

const (
	cookieName   = "sa_session"
	maxPairFails = 5
)

// session es el estado de seguridad de una consola.
type session struct {
	mu        sync.Mutex
	port      int
	token     string
	code      string
	spent     bool // el token y el código ya se usaron (una sola sesión)
	pairFails int
	cookie    string
	csrf      string
	id        string
	now       func() time.Time
	activity  time.Time
	heartbeat time.Time
	// abuse se llama cuando hay demasiados intentos de emparejamiento (cierra la consola).
	abuse func(reason string)
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // sin aleatoriedad no hay consola segura
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func randCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(100000000))
	if err != nil {
		panic(err)
	}
	s := fmt.Sprintf("%08d", n.Int64())
	return s[:4] + "-" + s[4:]
}

func newSession(port int, now func() time.Time) *session {
	if now == nil {
		now = time.Now
	}
	t := now()
	return &session{port: port, token: randToken(32), code: randCode(), cookie: randToken(32), csrf: randToken(32),
		id: randToken(16), now: now, activity: t, heartbeat: t}
}

// validHost indica si el Host (o el host de Origin) es uno de los de loopback con este puerto.
func (s *session) validHost(h string) bool {
	p := strconv.Itoa(s.port)
	return h == "127.0.0.1:"+p || h == "[::1]:"+p || h == "localhost:"+p
}

func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *session) hasSession(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spent && eq(c.Value, s.cookie)
}

func (s *session) setCookie(w http.ResponseWriter) {
	// Sin Secure: la consola es http en loopback (no hay TLS que proteger y algunos navegadores
	// descartan cookies Secure en http). HttpOnly + SameSite=Strict + control de Host/Origin.
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.cookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- http solo en loopback, ver comentario
}

func securityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": msg})
}

// public son las rutas que no necesitan sesión (no devuelven datos del reporte).
func public(path string) bool {
	switch path {
	case "/", "/auth", "/pair", "/index.html":
		return true
	}
	return strings.HasPrefix(path, "/static/")
}

// guard aplica, en orden: Host (421), Origin (403), sesión (401) y CSRF en POST (403).
func (s *session) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w)
		if !s.validHost(r.Host) {
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			if !strings.HasPrefix(o, "http://") || !s.validHost(strings.TrimPrefix(o, "http://")) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		if !public(r.URL.Path) {
			if !s.hasSession(r) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead && !eq(r.Header.Get("X-SA-CSRF"), s.csrf) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			// Los sondeos automáticos de la página (latido y estado de la IA) no son actividad del
			// operador: solo renuevan el latido (salvaguarda 4).
			s.touch(background(r.URL.Path))
		}
		next.ServeHTTP(w, r)
	})
}

// background son las rutas que la página consulta sola, sin acción del operador.
func background(path string) bool { return path == "/api/heartbeat" || path == "/api/ai/status" }

func (s *session) touch(heartbeat bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.now()
	s.heartbeat = t
	if !heartbeat {
		s.activity = t
	}
}

// handleAuth atiende /auth?t=<token>: la URL que solo aparece en la terminal.
func (s *session) handleAuth(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("t")
	s.mu.Lock()
	ok := !s.spent && t != "" && eq(t, s.token)
	if ok {
		s.spent = true
	}
	s.mu.Unlock()
	if !ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintln(w, "Enlace vencido: inicie la consola de nuevo.")
		return
	}
	s.setCookie(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handlePair atiende POST /pair {"code":"1234-5678"}.
func (s *session) handlePair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Petición inválida.")
		return
	}
	code := strings.TrimSpace(in.Code)
	if len(code) == 8 {
		code = code[:4] + "-" + code[4:]
	}
	s.mu.Lock()
	if s.spent {
		s.mu.Unlock()
		writeErr(w, http.StatusUnauthorized, "spent", "La consola ya está abierta en otra pestaña o el código venció. Inicie la consola de nuevo.")
		return
	}
	if !eq(code, s.code) {
		s.pairFails++
		fails := s.pairFails
		s.mu.Unlock()
		if fails >= maxPairFails {
			writeErr(w, http.StatusUnauthorized, "locked", "Demasiados intentos: la consola se cerró.")
			if s.abuse != nil {
				go s.abuse("demasiados intentos de emparejamiento")
			}
			return
		}
		writeErr(w, http.StatusUnauthorized, "bad_code", fmt.Sprintf("Código incorrecto. Quedan %d intentos.", maxPairFails-fails))
		return
	}
	s.spent = true
	s.mu.Unlock()
	s.setCookie(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// idle devuelve cuánto hace de la última actividad del operador y del último latido.
func (s *session) idle() (activity, heartbeat time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.now()
	return t.Sub(s.activity), t.Sub(s.heartbeat)
}

// isPaired indica si ya hay una sesión abierta.
func (s *session) isPaired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spent
}

// loopbackListen escucha en 127.0.0.1 (o [::1] si no hay IPv4 de loopback) en port (0 = libre).
// No hay forma de elegir otra dirección (salvaguarda 2).
func loopbackListen(port int) (net.Listener, error) {
	l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err == nil {
		return l, nil
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return nil, fmt.Errorf("el puerto %d de 127.0.0.1 está ocupado", port)
	}
	if l6, err6 := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port))); err6 == nil {
		return l6, nil
	}
	return nil, err
}
